#!/usr/bin/python3 -I
# A stand-in for polkit-agent-helper-1, for scripts/agent-test.sh: it
# speaks the helper's line protocol to the agent but runs no PAM, so a
# test never touches the real user's password, pam_faillock or the
# fingerprint reader. agent-test.sh mounts it over the real helper in a
# user namespace.
#
# The cookie, which the agent writes on stdin, names the scenario after
# its last "-". Each event goes to $FAKE_HELPER_LOG as one line.
import os
import signal
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

LOG = os.environ["FAKE_HELPER_LOG"]
TOKEN = "0123456789abcdef0123456789abcdef"
PLACE = "Place your right index finger on the fingerprint reader"


def log(*words):
    with open(LOG, "a") as f:
        f.write(" ".join(words) + "\n")


def say(kind, text=""):
    sys.stdout.write(f"{kind} {text}\n" if text else f"{kind}\n")
    sys.stdout.flush()


cookie = sys.stdin.readline().strip()
scenario = cookie.rsplit("-", 1)[-1]
signal.signal(signal.SIGTERM, lambda *_: (log("killed", cookie), sys.exit(1)))
log("start", cookie)


def ask(prompt="Password: "):
    """A prompt and its answer; None when the agent closed the stream,
    which with the real helper would fail PAM's conversation."""
    say("PAM_PROMPT_ECHO_OFF", prompt)
    line = sys.stdin.readline()
    if not line:
        log("eof", cookie)
        sys.exit(1)
    answer = line.rstrip("\n")
    log("answer", cookie, answer)
    return answer


def password():
    if ask() == "right":
        say("SUCCESS")
    else:
        say("FAILURE")


def scan(seconds):
    """A fingerprint scan with Aurora's password switch: waits for the
    agent's UsePassword for the token, or `seconds`. True when the agent
    used it."""
    bus = Gio.DBusConnection.new_for_address_sync(
        os.environ["DBUS_SYSTEM_BUS_ADDRESS"],
        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
        None, None)
    loop = GLib.MainLoop()
    used = []

    def on_signal(*_):
        used.append(True)
        loop.quit()

    bus.signal_subscribe(None, "net.reactivated.Fprint.PasswordSwitch", "UsePassword",
                         "/net/reactivated/Fprint/PasswordSwitch/" + TOKEN, None,
                         Gio.DBusSignalFlags.NONE, on_signal)
    say("PAM_TEXT_INFO", "fprintd:password-switch:" + TOKEN)
    say("PAM_TEXT_INFO", PLACE)
    GLib.timeout_add(int(seconds * 1000), loop.quit)
    loop.run()
    return bool(used)


if scenario == "password":
    password()
elif scenario == "finger":
    # A scan that Use Password stops, else that times out.
    if scan(6):
        log("use-password", cookie)
    else:
        say("PAM_TEXT_INFO", "Verification timed out")
    password()
elif scenario == "miss":
    # A finger that does not match, then a scan that waits.
    say("PAM_TEXT_INFO", PLACE)
    say("PAM_ERROR_MSG", "Failed to match fingerprint")
    scan(30)
    password()
elif scenario == "touchid":
    # Aurora's reason the reader needs the password.
    say("PAM_ERROR_MSG", "Your password is required to enable Touch ID.")
    password()
elif scenario == "locked":
    # pam_faillock's lockout: no prompt at all.
    say("PAM_TEXT_INFO", "The account is locked due to 3 failed logins.")
    say("PAM_TEXT_INFO", "(10 minutes left to unlock)")
    say("FAILURE")
else:
    log("unknown", cookie)
    say("FAILURE")
log("end", cookie)
