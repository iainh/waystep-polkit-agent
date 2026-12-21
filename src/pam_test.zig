//! Tests of pam_waystep_sudo's reading of sudo's command line: which
//! options mean no window, and the command shown in it.

const std = @import("std");

extern fn wants_no_window(args: [*]const u8, len: usize) bool;
extern fn command_text(out: [*]u8, size: usize, args: [*]const u8, len: usize) void;

/// sudo's arguments after its name, as /proc/self/cmdline has them.
fn noWindow(comptime args: []const []const u8) bool {
    var buf: [256]u8 = undefined;
    var n: usize = 0;
    inline for (args) |a| {
        @memcpy(buf[n..][0..a.len], a);
        buf[n + a.len] = 0;
        n += a.len + 1;
    }
    return wants_no_window(&buf, n);
}

test "sudo -n, -S and -A open no window, however they are written" {
    try std.testing.expect(noWindow(&.{ "-n", "true" }));
    try std.testing.expect(noWindow(&.{ "-nu", "root", "true" }));
    try std.testing.expect(noWindow(&.{ "-u", "root", "-S", "true" }));
    try std.testing.expect(noWindow(&.{ "-uroot", "-A", "true" }));
    try std.testing.expect(noWindow(&.{ "--chdir", "/tmp", "-n", "true" }));
    try std.testing.expect(noWindow(&.{ "--user=bob", "--stdin", "true" }));
    // getopt_long takes an unambiguous prefix.
    try std.testing.expect(noWindow(&.{ "--non", "true" }));
}

test "options after the command, or values of other options, are not sudo's" {
    try std.testing.expect(!noWindow(&.{ "ls", "-n" }));
    try std.testing.expect(!noWindow(&.{ "--", "-n" }));
    try std.testing.expect(!noWindow(&.{ "-u", "-n", "true" }));
    try std.testing.expect(!noWindow(&.{ "--user", "-S", "true" }));
    try std.testing.expect(!noWindow(&.{ "-D", "-A", "true" }));
    // -h's host is the rest of its argument.
    try std.testing.expect(!noWindow(&.{ "-hn", "true" }));
    try std.testing.expect(!noWindow(&.{ "-E", "emerge", "-av", "foo" }));
}

test "the command shows with spaces, safe characters and a visible cut" {
    var out: [16]u8 = undefined;
    const args = "sudo\x00emerge\x00-av\x00";
    command_text(&out, out.len, args, args.len);
    try std.testing.expectEqualStrings("sudo emerge -av", std.mem.sliceTo(&out, 0));

    const odd = "sudo\x00a\x1bb\x00";
    command_text(&out, out.len, odd, odd.len);
    try std.testing.expectEqualStrings("sudo a?b", std.mem.sliceTo(&out, 0));

    const long = "sudo\x00emerge\x00--ask\x00--verbose\x00";
    command_text(&out, out.len, long, long.len);
    try std.testing.expectEqualStrings("sudo emerge ...", std.mem.sliceTo(&out, 0));
}
