//! waystep-polkit-agent: WayStep's polkit authentication agent. It
//! registers with polkitd for the user's graphical session and, when a
//! program there asks for something that needs authentication, such as
//! mounting a disk, enrolling a fingerprint or pkexec, opens a window that
//! asks for the password (see agent.zig).

const std = @import("std");
const c = @import("c");
const toolkit = @import("toolkit");
const build_options = @import("build_options");
const ui = toolkit.ui;
const client = toolkit.client;
const Agent = @import("agent.zig").Agent;
const Art = @import("panel.zig").Art;
const GLibLoop = @import("glib_loop.zig").GLibLoop;

const gpa = std.heap.c_allocator;
const log = std.log.scoped(.waystep_polkit_agent);

const object_path = "/org/waystep/PolicyKit1/AuthenticationAgent";

fn usage(code: u8) u8 {
    std.debug.print(
        \\Usage: waystep-polkit-agent
        \\
        \\Asks for passwords when programs in this session need polkit's
        \\authorization, such as for mounting disks or pkexec.
        \\
        \\  -v, --version     Print the version.
        \\  -h, --help        Print this help.
        \\
    , .{});
    return code;
}

pub fn main(init: std.process.Init) u8 {
    const args = init.minimal.args.toSlice(init.arena.allocator()) catch return 1;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "-v") or std.mem.eql(u8, a, "--version")) {
            std.debug.print("waystep-polkit-agent {s}\n", .{build_options.version});
            return 0;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            return usage(0);
        } else return usage(1);
    }
    if (c.getuid() != c.geteuid() or c.getgid() != c.getegid()) {
        std.debug.print("waystep-polkit-agent: refusing to run setuid or setgid\n", .{});
        return 1;
    }
    return run(init) catch |e| {
        std.debug.print("waystep-polkit-agent: {t}\n", .{e});
        return 1;
    };
}

fn run(init: std.process.Init) !u8 {
    const env = init.environ_map;
    const home = env.get("HOME") orelse "/";
    const disp = try client.Display.connect();
    var loop: GLibLoop = undefined;
    try loop.attach(disp);

    const lib = try gpa.create(toolkit.font.Library);
    lib.* = try toolkit.font.Library.init(gpa, .{});
    const config = toolkit.gtk_settings.fontConfig(gpa, init.io, env, home) orelse ui.FontConfig{};
    const agent = try gpa.create(Agent);
    try agent.init(disp, lib, config, ui.readAccent(gpa, init.io, env), loadArt());

    const id = sessionId(env.get("XDG_SESSION_ID")) orelse {
        log.err("cannot find this user's graphical session", .{});
        return 1;
    };
    defer c.g_free(id);
    const subject = c.polkit_unix_session_new(id);
    defer c.g_object_unref(subject);

    const listener = c.ws_listener_new(Agent.begin, agent);
    var err: ?*c.GError = null;
    const handle = c.polkit_agent_listener_register(listener, c.POLKIT_AGENT_REGISTER_FLAGS_NONE, subject, object_path, null, &err);
    if (handle == null) {
        const msg = if (err) |e| std.mem.span(e.message) else "unknown error";
        // polkitd allows one agent per session: another desktop's agent
        // already serves it, which is not a failure to restart for.
        if (std.mem.indexOf(u8, msg, "already exists") != null) {
            log.info("another authentication agent serves session {s}", .{std.mem.span(id)});
            return 0;
        }
        log.err("cannot register with polkit: {s}", .{msg});
        return 1;
    }
    log.info("registered for session {s}", .{std.mem.span(id)});
    disp.run();
    c.polkit_agent_listener_unregister(handle);
    return 0;
}

/// The pictures at the top of the window, from where the build
/// installed them; a missing one is left out.
fn loadArt() Art {
    return .{ .fingerprint = picture("fingerprint.svg"), .padlock = picture("padlock.svg") };
}

fn picture(name: []const u8) ?*toolkit.raster.Image {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&buf, "{s}/{s}", .{ build_options.pkgdatadir, name }, 0) catch return null;
    // Large enough to stay sharp on a 3x output.
    return toolkit.raster.loadImage(gpa, path, .{ .svg_size = 256 }) catch |e| {
        log.warn("cannot load {s}: {t}", .{ path, e });
        return null;
    };
}

/// The session to serve: $XDG_SESSION_ID when the session started us,
/// else the one logind's "auto" names: our own session, or the user's
/// graphical session when we run in the systemd user manager, outside any
/// session. Freed with g_free.
fn sessionId(from_env: ?[]const u8) ?[*:0]u8 {
    if (from_env) |s| if (s.len > 0) return c.g_strndup(s.ptr, s.len);
    var err: ?*c.GError = null;
    const bus = c.g_bus_get_sync(c.G_BUS_TYPE_SYSTEM, null, &err) orelse return null;
    defer c.g_object_unref(bus);
    const reply = c.g_dbus_connection_call_sync(bus, "org.freedesktop.login1", "/org/freedesktop/login1/session/auto", "org.freedesktop.DBus.Properties", "Get", c.g_variant_new("(ss)", "org.freedesktop.login1.Session", "Id"), null, c.G_DBUS_CALL_FLAGS_NONE, 5000, null, &err) orelse {
        if (err) |e| log.err("logind: {s}", .{std.mem.span(e.message)});
        return null;
    };
    defer c.g_variant_unref(reply);
    const boxed = c.g_variant_get_child_value(reply, 0);
    defer c.g_variant_unref(boxed);
    const value = c.g_variant_get_variant(boxed);
    defer c.g_variant_unref(value);
    return c.g_variant_dup_string(value, null);
}

test {
    _ = @import("panel.zig");
    _ = @import("agent.zig");
    _ = @import("password_switch.zig");
}
