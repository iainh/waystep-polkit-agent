#!/usr/bin/python3 -I
# A stand-in for polkitd on a private bus, for scripts/agent-test.sh. It
# takes one authentication agent per session, as polkitd does, and lets
# the test start and cancel requests through net.waystep.Test:
#
#   Begin(s cookie)   BeginAuthentication on the agent; the answer goes to
#                     the log as "result COOKIE ok" or "result COOKIE ERROR"
#   Cancel(s cookie)  CancelAuthentication
#
# Usage: fake-polkitd.py BUS_ADDRESS LOG UID
import sys

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

ADDRESS, LOG, UID = sys.argv[1], sys.argv[2], int(sys.argv[3])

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
