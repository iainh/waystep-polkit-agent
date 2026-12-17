#!/bin/sh
# Runs waystep-polkit-agent in a headless WayStep against the system's
# polkitd, for the user's graphical session, and checks that requests open
# its window, that Escape dismisses one, that polkit cancelling one closes
# it, that requests queue, and that a second agent leaves the first alone.
#
# Usage: scripts/agent-test.sh
#
# Needs a logged-in graphical session for this user with no other polkit
# agent (the agent registers for it, so real requests reach the headless
# window while this runs, for about half a minute), a built WayStep beside
# this tree (../waystep/zig-out) and a built agent (zig build). It never
# answers a password prompt: wrong answers count towards pam_faillock's
# lockout, and right ones cannot be scripted. Captures go to
# .amp/in/artifacts/agent-*.png.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WS=$(cd "$ROOT/../waystep" && pwd)
ART=$ROOT/.amp/in/artifacts
CTL=$WS/zig-out/bin/waystepctl
AGENT=$ROOT/zig-out/bin/waystep-polkit-agent
# Needs authentication as yourself in an active session.
ACTION=net.reactivated.fprint.device.enroll

if [ "${1:-}" != --inner ]; then
	# Through polkit's helper socket, dismissing a request makes PAM's
	# password conversation fail, which pam_faillock counts as a failed
	# login: this test dismisses several and would lock the account.
	if systemctl is-active -q polkit-agent-helper.socket 2>/dev/null; then
		echo "polkit-agent-helper.socket is active: dismissing requests would count as failed logins; not running" >&2
		exit 2
	fi
	for f in "$WS/zig-out/bin/waystep" "$CTL" "$AGENT"; do
		[ -x "$f" ] || { echo "missing $f; run zig build" >&2; exit 2; }
	done
	mkdir -p "$ART"
	TMP=$(mktemp -d "$ROOT/.amp/in/agent-test.XXXXXX")
	trap 'rm -rf "${TMP:?}"' EXIT
	mkdir "$TMP/home"
	unset XDG_CONFIG_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_DATA_HOME
	export XDG_CONFIG_DIRS=/nonexistent
	export WAYSTEP_PKGDATADIR="$WS/zig-out/share/waystep" WAYSTEP_PKGCONFDIR="$WS/zig-out/etc/waystep"
	env -u DISPLAY -u WAYLAND_DISPLAY HOME="$TMP/home" AT_TMP="$TMP" timeout 120 "$WS/zig-out/bin/waystep" \
		--headless 1024x768 --system-fontconfig --no-xwayland \
		-s "exec sh '$0' --inner" >"$TMP/waystep.log" 2>&1 || true
	if [ ! -f "$TMP/result" ]; then
		tail -n 30 "$TMP/waystep.log" >&2
		echo "waystep stopped before the checks finished" >&2
		exit 2
	fi
	cat "$TMP/result"
	grep -q '^FAIL' "$TMP/result" && exit 1
	exit 0
fi

# ---- inside waystep ----
TMP=${AT_TMP:?}
OUT=$TMP/out
: >"$OUT"
AGENT_PID=
trap '[ -n "$AGENT_PID" ] && kill "$AGENT_PID" 2>/dev/null; cp "$TMP/agent.log" "$ART/agent-test.log" 2>/dev/null; "$CTL" quit >/dev/null 2>&1 || true; mv "$OUT" "$TMP/result"' EXIT

check() { # check NAME EXPECTED ACTUAL
	if [ "$2" = "$3" ]; then
		echo "ok   $1" >>"$OUT"
	else
		printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3" >>"$OUT"
	fi
}
ctl() { "$CTL" "$@" >/dev/null; }
running() { if kill -0 "$1" 2>/dev/null; then echo yes; else echo no; fi; }
logged() { if grep -q "$1" "$TMP/agent.log"; then echo yes; else echo no; fi; }
# await PATTERN [SECONDS]: waits up to SECONDS (5) for the agent to log
# PATTERN.
await() {
	i=0
	while [ $i -lt $((${2:-5} * 10)) ] && ! grep -q "$1" "$TMP/agent.log"; do sleep 0.1; i=$((i + 1)); done
}
# ask PIDFILE STATUSFILE: asks for $ACTION for this shell with pkcheck, in
# the background, writing pkcheck's pid at once and its exit status when
# it ends.
ask() {
	(
		pkcheck --action-id "$ACTION" --process $$ --allow-user-interaction >/dev/null 2>&1 &
		echo $! >"$1"
		s=0
		wait $! || s=$?
		echo $s >"$2"
	) &
	i=0
	while [ $i -lt 20 ] && [ ! -s "$1" ]; do sleep 0.05; i=$((i + 1)); done
}

sleep 0.5
"$AGENT" >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!
await "registered for session"
check "registers for the graphical session" yes "$(logged 'registered for session')"

# A second agent finds the session taken and leaves quietly.
STATUS=0
timeout 10 "$AGENT" >"$TMP/agent2.log" 2>&1 || STATUS=$?
check "a second agent exits 0" 0 "$STATUS"
check "a second agent says why" yes "$(grep -q 'another authentication agent' "$TMP/agent2.log" && echo yes || echo no)"

# A request opens the window with PAM's prompt.
ask "$TMP/p1" "$TMP/s1"
await "$ACTION: authentication requested"
sleep 1.5
ctl capture "$ART/agent-prompt.png"
check "a request reaches the agent" yes "$(logged "$ACTION: authentication requested")"
check "the asker waits" yes "$(running "$(cat "$TMP/p1")")"

# With fingerprints enrolled, pam_fprintd (first in polkit-1) scans first:
# its instruction shows in the prompt's place, the keys type nothing, and
# when its 30 seconds pass untouched the password prompt follows.
if fprintd-list "$(id -un)" 2>/dev/null | grep -q '^ - #'; then
	await "info: Place your"
	check "the fingerprint instruction reaches the agent" yes "$(logged 'info: Place your')"
	check "no prompt while the scan runs" no "$(logged 'prompt: ')"
	for k in x y z; do ctl key "$k"; done
	sleep 0.3
	ctl capture "$ART/agent-touch.png"
	await "prompt: " 40
	check "the password prompt follows the scan's timeout" yes "$(logged 'prompt: ')"
	sleep 0.3
	ctl capture "$ART/agent-timeout.png"
fi

# Typing shows placeholders; Escape dismisses without an answer.
for k in s e c r e t; do ctl key "$k"; done
sleep 0.3
ctl capture "$ART/agent-typed.png"
ctl key Escape
sleep 1
check "Escape dismisses the request" yes "$(logged "$ACTION: dismissed")"
# pkcheck exits 3 when the request was dismissed.
check "the asker is told it was dismissed" 3 "$(cat "$TMP/s1" 2>/dev/null || echo none)"
ctl capture "$ART/agent-closed.png"

# Two requests: the second waits for the first.
BEFORE=$(grep -c "$ACTION: authentication requested" "$TMP/agent.log")
ask "$TMP/p2" "$TMP/s2"
await "$ACTION: authentication requested"
sleep 0.5
ask "$TMP/p3" "$TMP/s3"
sleep 1
check "two requests both reach the agent" 2 "$(($(grep -c "$ACTION: authentication requested" "$TMP/agent.log") - BEFORE))"
# polkit cancels a request whose asker has gone.
kill "$(cat "$TMP/p2")"
sleep 2
check "polkit's cancel ends a request" yes "$(logged "$ACTION: cancelled by polkit")"
check "the next request is shown" yes "$(running "$(cat "$TMP/p3")")"
ctl capture "$ART/agent-next.png"
ctl key Escape
sleep 1
check "the second request is dismissed too" 3 "$(cat "$TMP/s3" 2>/dev/null || echo none)"

check "the agent is still running" yes "$(running "$AGENT_PID")"
