#!/usr/bin/python3 -I
# A stand-in for polkitd on a private bus, for scripts/agent-test.sh. It
# takes one authentication agent per session, as polkitd does, and lets
# the test start and cancel requests through net.waystep.Test:
#
#   Begin(s cookie)   BeginAuthentication on the agent; the answer goes to
#                     the log as "result COOKIE ok" or "result COOKIE ERROR"
#   Cancel(s cookie)  CancelAuthentication
#
# CheckAuthorization, as pam_waystep_sudo calls it, logs the subject,
# action, flags and command as "check KIND UID ACTION FLAGS COMMAND",
# and with user interaction and an agent begins authentication with the
# message of the action's policy (data/org.waystep.sudo.policy); it
# answers authorised when the agent succeeds, else dismissed.
# CancelCheckAuthorization cancels that authentication.
#
# Usage: fake-polkitd.py BUS_ADDRESS LOG UID
import os
import re
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

ADDRESS, LOG, UID = sys.argv[1], sys.argv[2], int(sys.argv[3])
POLICY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "org.waystep.sudo.policy")
with open(POLICY) as f:
    SUDO_MESSAGE = re.search(r"<message>(.*)</message>", f.read()).group(1)

XML = """
<node>
  <interface name="org.freedesktop.PolicyKit1.Authority">
    <method name="RegisterAuthenticationAgent">
      <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
    </method>
    <method name="RegisterAuthenticationAgentWithOptions">
      <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/>
      <arg type="a{sv}" direction="in"/>
    </method>
    <method name="CheckAuthorization">
      <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/><arg type="a{ss}" direction="in"/>
      <arg type="u" direction="in"/><arg type="s" direction="in"/><arg type="(bba{ss})" direction="out"/>
    </method>
    <method name="CancelCheckAuthorization"><arg type="s" direction="in"/></method>
    <method name="UnregisterAuthenticationAgent">
      <arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/>
    </method>
    <property name="BackendName" type="s" access="read"/>
    <property name="BackendVersion" type="s" access="read"/>
    <property name="BackendFeatures" type="u" access="read"/>
    <signal name="Changed"/>
  </interface>
  <interface name="net.waystep.Test">
    <method name="Begin"><arg type="s" direction="in"/></method>
    <method name="Cancel"><arg type="s" direction="in"/></method>
  </interface>
</node>
"""

# The registered agent: (unique bus name, object path).
agent = None
# CheckAuthorization's authentications: cancellation id -> cookie.
checks = {}


def log(*words):
    with open(LOG, "a") as f:
        f.write(" ".join(words) + "\n")


def on_call(conn, sender, path, iface, method, params, inv):
    global agent
    if method in ("RegisterAuthenticationAgent", "RegisterAuthenticationAgentWithOptions"):
        if agent is not None:
            inv.return_dbus_error("org.freedesktop.PolicyKit1.Error.Failed",
                                  "An authentication agent already exists for the given subject")
            return
        agent = (sender, params[2])
        log("registered", sender, params[0][0])

        def vanished(*_):
            global agent
            if agent and agent[0] == sender:
                agent = None
                log("unregistered", sender)

        Gio.bus_watch_name_on_connection(conn, sender, Gio.BusNameWatcherFlags.NONE, None, vanished)
        inv.return_value(None)
    elif method == "UnregisterAuthenticationAgent":
        if agent and agent[0] == sender:
            agent = None
            log("unregistered", sender)
        inv.return_value(None)
    elif method == "Begin":
        cookie = params[0]
        if agent is None:
            inv.return_dbus_error("net.waystep.Test.NoAgent", "no agent")
            return
        identity = ("unix-user", {"uid": GLib.Variant("u", UID)})
        args = GLib.Variant("(sssa{ss}sa(sa{sv}))", (
            "net.waystep.test.action", "Authentication is needed to test the agent",
            "", {}, cookie, [identity]))

        def done(c, res):
            try:
                c.call_finish(res)
                log("result", cookie, "ok")
            except GLib.Error as e:
                log("result", cookie, Gio.DBusError.get_remote_error(e) or e.message)

        conn.call(agent[0], agent[1], "org.freedesktop.PolicyKit1.AuthenticationAgent",
                  "BeginAuthentication", args, None, Gio.DBusCallFlags.NONE, GLib.MAXINT, None, done)
        inv.return_value(None)
    elif method == "CheckAuthorization":
        (kind, subject), action, details, flags, cancel_id = params.unpack()
        command = details.get("command", "")
        log("check", kind, str(subject.get("uid")), action, str(flags), command)
        if agent is None or not flags & 1:
            inv.return_value(GLib.Variant("((bba{ss}))", ((False, True, {}),)))
            return
        cookie = f"sudo{len(checks) + 1}-password"
        checks[cancel_id] = cookie
        identity = ("unix-user", {"uid": GLib.Variant("u", subject["uid"])})
        args = GLib.Variant("(sssa{ss}sa(sa{sv}))", (
            action, SUDO_MESSAGE.replace("$(command)", command), "", {}, cookie, [identity]))

        def answered(c, res):
            try:
                c.call_finish(res)
                log("result", cookie, "ok")
                inv.return_value(GLib.Variant("((bba{ss}))", ((True, False, {}),)))
            except GLib.Error as e:
                log("result", cookie, Gio.DBusError.get_remote_error(e) or e.message)
                inv.return_value(GLib.Variant("((bba{ss}))", ((False, False, {"polkit.dismissed": "true"}),)))

        conn.call(agent[0], agent[1], "org.freedesktop.PolicyKit1.AuthenticationAgent",
                  "BeginAuthentication", args, None, Gio.DBusCallFlags.NONE, GLib.MAXINT, None, answered)
    elif method == "CancelCheckAuthorization":
        cookie = checks.get(params[0])
        if agent is not None and cookie:
            conn.call(agent[0], agent[1], "org.freedesktop.PolicyKit1.AuthenticationAgent",
                      "CancelAuthentication", GLib.Variant("(s)", (cookie,)), None,
                      Gio.DBusCallFlags.NONE, -1, None, None)
        inv.return_value(None)
    elif method == "Cancel":
        if agent is not None:
            conn.call(agent[0], agent[1], "org.freedesktop.PolicyKit1.AuthenticationAgent",
                      "CancelAuthentication", GLib.Variant("(s)", (params[0],)), None,
                      Gio.DBusCallFlags.NONE, -1, None, None)
        inv.return_value(None)


def on_get(conn, sender, path, iface, prop):
    return {"BackendName": GLib.Variant("s", "fake"), "BackendVersion": GLib.Variant("s", "128"),
            "BackendFeatures": GLib.Variant("u", 0)}[prop]


conn = Gio.DBusConnection.new_for_address_sync(
    ADDRESS, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
    None, None)
node = Gio.DBusNodeInfo.new_for_xml(XML)
for iface in node.interfaces:
    conn.register_object("/org/freedesktop/PolicyKit1/Authority", iface, on_call, on_get, None)
Gio.bus_own_name_on_connection(conn, "org.freedesktop.PolicyKit1", Gio.BusNameOwnerFlags.NONE,
                               lambda *_: log("ready"), None)
GLib.MainLoop().run()
