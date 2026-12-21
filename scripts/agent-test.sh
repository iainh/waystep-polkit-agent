#!/bin/sh
# Runs waystep-polkit-agent in a headless WayStep against a fake polkitd
# and a fake polkit-agent-helper-1, and checks its window: a wrong then a
# right password, Escape, a fingerprint scan stopped with Use Password, a
# scan that times out, Aurora's Touch ID reason, a lockout with no prompt
# (no retry loop), requests that queue and polkit cancelling one, and a
# second agent leaving the first alone.
#
# Usage: scripts/agent-test.sh
#
# Nothing here reaches the real polkitd, PAM, pam_faillock or fprintd, so a
# run can never count as a failed login. The test runs in a user and mount
# namespace (unshare) where:
#   - /run/dbus and /run/polkit are empty, so the system bus and polkit's
#     helper socket cannot be reached;
#   - the system and session bus are one private dbus-daemon, on which
#     scripts/fake-polkitd.py is org.freedesktop.PolicyKit1;
#   - scripts/fake-helper.py is mounted over polkit-agent-helper-1, and
#     answers by scenario (the request's cookie) without PAM.
# Each step checks this before the agent starts and stops if it does not
# hold. Needs unshare (util-linux), dbus-run-session, gdbus, Python 3 with
# PyGObject, WayStep built beside this tree (../waystep/zig-out) and the
# agent built (zig build). Captures go to .amp/in/artifacts/agent-*.png.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WS=$(cd "$ROOT/../waystep" && pwd)
ART=$ROOT/.amp/in/artifacts
CTL=$WS/zig-out/bin/waystepctl
AGENT=$ROOT/zig-out/bin/waystep-polkit-agent
HELPER=/usr/lib/polkit-1/polkit-agent-helper-1

case "${1:-}" in
"")
	for f in "$WS/zig-out/bin/waystep" "$CTL" "$AGENT"; do
		[ -x "$f" ] || { echo "missing $f; run zig build" >&2; exit 2; }
	done
	mkdir -p "$ART"
	TMP=$(mktemp -d "$ROOT/.amp/in/agent-test.XXXXXX")
	trap 'rm -rf "${TMP:?}"' EXIT
	mkdir "$TMP/home"
	: >"$TMP/polkit.log"
	: >"$TMP/helper.log"
	AT_TMP="$TMP" AT_UID=$(id -u) unshare -Urm sh "$0" --ns || true
	if [ ! -f "$TMP/result" ]; then
		cat "$TMP/setup.log" 2>/dev/null >&2 || true
		tail -n 30 "$TMP/waystep.log" 2>/dev/null >&2 || true
		echo "the test stopped before its checks finished" >&2
		exit 2
	fi
	cat "$TMP/result"
	grep -q '^FAIL' "$TMP/result" && exit 1
	exit 0
	;;
--ns)
	# ---- in the namespace: hide the real system bus and helper ----
	TMP=${AT_TMP:?}
	exec 2>"$TMP/setup.log"
	for d in /run/dbus /run/polkit; do
		[ -d "$d" ] && mount -t tmpfs none "$d"
	done
	mount --bind "$ROOT/scripts/fake-helper.py" "$HELPER"
	exec dbus-run-session -- sh "$0" --bus
	;;
--bus)
	# ---- on the private bus ----
	TMP=${AT_TMP:?}
	export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
	# Refuse to go on unless nothing real can be reached.
	[ ! -e /run/dbus/system_bus_socket ] || { echo "the real system bus is visible" >&2; exit 2; }
	[ ! -e /run/polkit/agent-helper.socket ] || { echo "polkit's helper socket is visible" >&2; exit 2; }
	[ "$(head -c 2 "$HELPER")" = "#!" ] || { echo "$HELPER is not the fake helper" >&2; exit 2; }
	python3 -I "$ROOT/scripts/fake-polkitd.py" "$DBUS_SESSION_BUS_ADDRESS" "$TMP/polkit.log" "${AT_UID:?}" &
	FAKE=$!
	trap 'kill "$FAKE" 2>/dev/null' EXIT
	i=0
	while [ $i -lt 50 ] && ! grep -q '^ready' "$TMP/polkit.log"; do sleep 0.1; i=$((i + 1)); done
	grep -q '^ready' "$TMP/polkit.log" || { echo "the fake polkitd did not start" >&2; exit 2; }
	unset XDG_CONFIG_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_DATA_HOME
	export XDG_CONFIG_DIRS=/nonexistent
	export WAYSTEP_PKGDATADIR="$WS/zig-out/share/waystep" WAYSTEP_PKGCONFDIR="$WS/zig-out/etc/waystep"
	export XDG_SESSION_ID=test FAKE_HELPER_LOG="$TMP/helper.log"
	env -u DISPLAY -u WAYLAND_DISPLAY HOME="$TMP/home" timeout 150 "$WS/zig-out/bin/waystep" \
		--headless 1024x768 --system-fontconfig --no-xwayland \
		-s "exec sh '$0' --inner" >"$TMP/waystep.log" 2>&1 || true
	exit 0
	;;
--inner) ;;
*)
	echo "usage: $0" >&2
	exit 2
	;;
esac

# ---- inside waystep ----
TMP=${AT_TMP:?}
OUT=$TMP/out
: >"$OUT"
AGENT_PID=
trap '[ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null; cp "$TMP/agent.log" "$ART/agent-test.log" 2>/dev/null; cp "$TMP/helper.log" "$ART/agent-helper.log" 2>/dev/null; "$CTL" quit >/dev/null 2>&1 || true; mv "$OUT" "$TMP/result"' EXIT

check() { # check NAME EXPECTED ACTUAL
	if [ "$2" = "$3" ]; then
		echo "ok   $1" >>"$OUT"
	else
		printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3" >>"$OUT"
	fi
}
ctl() { "$CTL" "$@" >/dev/null; }
running() { if kill -0 "$1" 2>/dev/null; then echo yes; else echo no; fi; }
# count FILE PATTERN: lines of FILE matching PATTERN.
count() { grep -c -- "$2" "$1" || true; }
# await FILE PATTERN [N] [SECONDS]: waits up to SECONDS (5) for N (1)
# lines of FILE to match PATTERN.
await() {
	i=0
	while [ $i -lt $((${4:-5} * 10)) ] && [ "$(count "$1" "$2")" -lt "${3:-1}" ]; do sleep 0.1; i=$((i + 1)); done
}
begin() { gdbus call --session --dest org.freedesktop.PolicyKit1 --object-path /org/freedesktop/PolicyKit1/Authority --method "net.waystep.Test.$1" "$2" >/dev/null; }
result() { sed -n "s/^result $1 //p" "$TMP/polkit.log"; }
type() { for k in $(echo "$1" | sed 's/./& /g'); do ctl key "$k"; done; }

sleep 0.5
"$AGENT" >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!
await "$TMP/polkit.log" '^registered'
check "registers with polkit" 1 "$(count "$TMP/polkit.log" '^registered')"

# A second agent finds the session taken and leaves quietly.
STATUS=0
timeout 10 "$AGENT" >"$TMP/agent2.log" 2>&1 || STATUS=$?
check "a second agent exits 0" 0 "$STATUS"
check "a second agent says why" 1 "$(count "$TMP/agent2.log" 'another authentication agent')"

# A wrong password asks again; the right one authenticates.
begin Begin c1-password
await "$TMP/agent.log" 'prompt: '
sleep 0.3
ctl capture "$ART/agent-prompt.png"
type wrong
ctl key Return
await "$TMP/helper.log" 'start c1-password' 2
sleep 0.5
ctl capture "$ART/agent-wrong.png"
check "a wrong password reaches the helper" 1 "$(count "$TMP/helper.log" 'answer c1-password wrong')"
check "a wrong password asks again" 2 "$(count "$TMP/helper.log" 'start c1-password')"
type right
ctl key Return
await "$TMP/polkit.log" 'result c1-password'
check "the right password authenticates" ok "$(result c1-password)"

# Escape dismisses, and stops the helper rather than failing its
# conversation (which PAM would count as a failed login).
begin Begin c2-password
await "$TMP/agent.log" 'prompt: ' 3
type abc
ctl key Escape
await "$TMP/polkit.log" 'result c2-password'
check "Escape dismisses the request" org.freedesktop.PolicyKit1.Error.Cancelled "$(result c2-password)"
check "dismissing kills the helper" 1 "$(count "$TMP/helper.log" 'killed c2-password')"
check "dismissing sends the helper no answer" 0 "$(count "$TMP/helper.log" 'answer c2-password')"

# A fingerprint scan: its instruction in the field's place, keys type
# nothing, and Use Password stops it for the password.
begin Begin c3-finger
await "$TMP/agent.log" 'info: Place your'
sleep 0.3
type xyz
ctl capture "$ART/agent-touch.png"
# Use Password is the left half of the button row: the 380-pixel window
# is centred on the 1024x768 output.
ctl motion 424 457
ctl button 1 click
await "$TMP/helper.log" 'use-password c3-finger'
check "Use Password stops the scan" 1 "$(count "$TMP/helper.log" 'use-password c3-finger')"
await "$TMP/agent.log" 'prompt: ' 4
sleep 0.3
ctl capture "$ART/agent-switched.png"
type right
ctl key Return
await "$TMP/polkit.log" 'result c3-finger'
check "keys typed during the scan are not sent" 1 "$(count "$TMP/helper.log" 'answer c3-finger right$')"
check "the password after Use Password authenticates" ok "$(result c3-finger)"

# A scan that times out hands over to the password, saying why.
begin Begin c4-finger
await "$TMP/agent.log" 'prompt: ' 5 10
sleep 0.3
ctl capture "$ART/agent-timeout.png"
check "the timeout's message reaches the agent" 1 "$(count "$TMP/agent.log" 'info: Verification timed out')"
ctl key Escape
await "$TMP/polkit.log" 'result c4-finger'

# A failed match, then Aurora's reason the reader needs the password.
begin Begin c5-miss
await "$TMP/agent.log" 'error: Failed to match'
sleep 0.5
ctl capture "$ART/agent-miss.png"
ctl key Escape
await "$TMP/polkit.log" 'result c5-miss'
begin Begin c6-touchid
await "$TMP/agent.log" 'prompt: ' 6
sleep 0.3
ctl capture "$ART/agent-touchid.png"
ctl key Escape
await "$TMP/polkit.log" 'result c6-touchid'

# PAM refusing without a prompt, as for an account locked out, waits for
# Try Again instead of starting the helper over and over.
begin Begin c7-locked
await "$TMP/agent.log" 'refused without a prompt'
sleep 3
ctl capture "$ART/agent-locked.png"
check "a refusal without a prompt is not retried" 1 "$(count "$TMP/helper.log" 'start c7-locked')"
ctl key Return
await "$TMP/helper.log" 'start c7-locked' 2
check "Try Again starts over" 2 "$(count "$TMP/helper.log" 'start c7-locked')"
ctl key Escape
await "$TMP/polkit.log" 'result c7-locked'
check "a refused request can be dismissed" org.freedesktop.PolicyKit1.Error.Cancelled "$(result c7-locked)"

# Two requests: the second waits; polkit cancelling the first shows it.
begin Begin q1-password
await "$TMP/helper.log" 'start q1-password'
begin Begin q2-password
sleep 0.5
check "the second request waits" 0 "$(count "$TMP/helper.log" 'start q2-password')"
begin Cancel q1-password
await "$TMP/polkit.log" 'result q1-password'
check "polkit's cancel ends a request" org.freedesktop.PolicyKit1.Error.Cancelled "$(result q1-password)"
await "$TMP/helper.log" 'start q2-password'
check "the next request is shown" 1 "$(count "$TMP/helper.log" 'start q2-password')"
ctl key Escape
await "$TMP/polkit.log" 'result q2-password'
check "the second request is dismissed too" org.freedesktop.PolicyKit1.Error.Cancelled "$(result q2-password)"

check "the agent is still running" yes "$(running "$AGENT_PID")"
