//! Aurora fprintd's password switch: an opt-in way for the agent to stop
//! a fingerprint scan so that PAM asks for the password at once, instead
//! of after pam_fprintd's timeout or failed tries.
//!
//! The agent says it supports the switch by owning the system-bus name
//! net.reactivated.Fprint.PasswordSwitch.Agent.p<PID> from the process
//! that opens polkit's helper socket. pam_fprintd, when its polkit-1 line
//! has the `polkit-password-switch` option, checks that the name's owner
//! is the socket's peer and then sends, as an info message, a token for
//! the scan: "fprintd:password-switch:<32 hex digits>". The agent stops
//! the scan with an empty UsePassword signal on the path
//! /net/reactivated/Fprint/PasswordSwitch/<token>, interface
//! net.reactivated.Fprint.PasswordSwitch, from the same process.
//!
//! Owning the name needs a system-bus policy that allows it
//! (data/waystep-polkit-agent.conf). Without the policy, the PAM option or
//! polkit's helper socket, no token arrives and nothing changes.

const std = @import("std");
const c = @import("c");

const log = std.log.scoped(.password_switch);

const name_prefix = "net.reactivated.Fprint.PasswordSwitch.Agent.p";
const path_prefix = "/net/reactivated/Fprint/PasswordSwitch/";
const interface = "net.reactivated.Fprint.PasswordSwitch";
const offer_prefix = "fprintd:password-switch:";

pub const Token = [32]u8;

/// The token in a PAM info message that offers the switch, or null for
/// any other message.
pub fn offer(text: []const u8) ?Token {
    if (!std.mem.startsWith(u8, text, offer_prefix)) return null;
    const t = std.mem.trimEnd(u8, text[offer_prefix.len..], "\n");
    if (t.len != 32) return null;
    for (t) |ch| switch (ch) {
        '0'...'9', 'a'...'f' => {},
        else => return null,
    };
    return t[0..32].*;
}

/// Whether `text` belongs to the switch protocol, so it is never shown,
/// even malformed.
pub fn isProtocol(text: []const u8) bool {
    return std.mem.startsWith(u8, text, offer_prefix);
}

pub const Switch = struct {
    bus: ?*c.GDBusConnection = null,
    owner_id: c.guint = 0,
    /// The name is ours: pam_fprintd may offer tokens.
    owned: bool = false,

    /// Asks for the name; `owned` follows once the bus answers.
    pub fn start(s: *Switch) void {
        var err: ?*c.GError = null;
        s.bus = c.g_bus_get_sync(c.G_BUS_TYPE_SYSTEM, null, &err) orelse {
            if (err) |e| c.g_error_free(e);
            return;
        };
        var buf: [name_prefix.len + 24]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&buf, "{s}{d}", .{ name_prefix, c.getpid() }, 0) catch return;
        s.owner_id = c.g_bus_own_name_on_connection(s.bus, name.ptr, c.G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE, @ptrCast(&acquired), @ptrCast(&lost), s, null);
    }

    fn acquired(conn: ?*c.GDBusConnection, name: [*c]const c.gchar, ctx: ?*anyopaque) callconv(.c) void {
        _ = conn;
        const s: *Switch = @ptrCast(@alignCast(ctx));
        s.owned = true;
        log.info("owns {s}: Use Password can stop a fingerprint scan", .{std.mem.span(name)});
    }

    fn lost(conn: ?*c.GDBusConnection, name: [*c]const c.gchar, ctx: ?*anyopaque) callconv(.c) void {
        _ = conn;
        const s: *Switch = @ptrCast(@alignCast(ctx));
        if (s.owned) log.info("lost {s}", .{std.mem.span(name)}) else log.debug("cannot own {s}; no system-bus policy allows it", .{std.mem.span(name)});
        s.owned = false;
    }

    /// Stops the fingerprint scan that offered `token`.
    pub fn usePassword(s: *Switch, token: Token) bool {
        const bus = s.bus orelse return false;
        if (!s.owned) return false;
        var buf: [path_prefix.len + 33]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buf, "{s}{s}", .{ path_prefix, &token }, 0) catch return false;
        var err: ?*c.GError = null;
        if (c.g_dbus_connection_emit_signal(bus, null, path.ptr, interface, "UsePassword", null, &err) == 0) {
            if (err) |e| {
                log.err("UsePassword: {s}", .{std.mem.span(e.message)});
                c.g_error_free(e);
            }
            return false;
        }
        _ = c.g_dbus_connection_flush_sync(bus, null, null);
        return true;
    }
};

test offer {
    const t = offer("fprintd:password-switch:0123456789abcdef0123456789abcdef").?;
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", &t);
    // A token that is not 32 lower-case hex digits is not one.
    try std.testing.expect(offer("fprintd:password-switch:0123456789ABCDEF0123456789abcdef") == null);
    try std.testing.expect(offer("fprintd:password-switch:abc") == null);
    try std.testing.expect(offer("Place your finger on the fingerprint reader") == null);
    try std.testing.expect(isProtocol("fprintd:password-switch:abc"));
}
