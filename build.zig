const std = @import("std");
const wstk_build = @import("wstk");

/// Libraries the agent links (pkg-config) beyond wstk's: polkit's agent
/// library, which pulls in polkit-gobject-1, GIO and GLib.
const system_libs = [_][]const u8{
    "polkit-agent-1",
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const wstk = b.dependency("wstk", .{ .target = target, .optimize = optimize, .svg = true });
    const datadir = b.option([]const u8, "datadir", "Data directory, relative to the prefix (default: share)") orelse "share";

    // One "c" module for the agent and the toolkit, so both see the same
    // C types.
    const tc = b.addTranslateC(.{
        .root_source_file = b.path("src/c.h"),
        .target = target,
        .optimize = optimize,
    });
    wstk_build.addIncludes(wstk, tc);
    tc.addIncludePath(b.path("src"));
    for (system_libs) |lib| tc.linkSystemLibrary(lib, .{});
    const c_mod = tc.createModule();

    const build_options = subst(b, b.path("src/build_options.zig.in"), "build_options.zig", &.{
        .{ "@version@", .{ .text = zon.version } },
        .{ "@pkgdatadir@", deployed(b, b.fmt("{s}/waystep-polkit-agent", .{datadir})) },
    });
    const build_options_mod = b.createModule(.{ .root_source_file = build_options });

    const toolkit = wstk.module("wstk");
    toolkit.addImport("c", c_mod);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "c", .module = c_mod },
            .{ .name = "build_options", .module = build_options_mod },
            .{ .name = "toolkit", .module = toolkit },
        },
    });
    for (system_libs) |lib| mod.linkSystemLibrary(lib, .{});
    // The PolkitAgentListener subclass.
    mod.addIncludePath(b.path("src"));
    mod.addCSourceFile(.{ .file = b.path("src/listener.c"), .flags = &.{ "-Wall", "-Wextra" } });
    const exe = b.addExecutable(.{ .name = "waystep-polkit-agent", .root_module = mod });
    b.installArtifact(exe);

    // The systemd user unit, which WayStep's session target starts.
    const unit = subst(b, b.path("data/waystep-polkit-agent.service.in"), "waystep-polkit-agent.service", &.{
        .{ "@bindir@", deployed(b, "bin") },
    });
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(unit, .{ .custom = datadir }, "systemd/user/waystep-polkit-agent.service").step);
    // The system-bus policy that lets the agent offer Use Password for
    // Aurora fprintd's password switch.
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(b.path("data/waystep-polkit-agent.conf"), .{ .custom = datadir }, "dbus-1/system.d/waystep-polkit-agent.conf").step);

    // The window's pictures: the fingerprint and the padlock.
    for ([_][]const u8{ "fingerprint.svg", "padlock.svg" }) |name| {
        b.getInstallStep().dependOn(&b.addInstallFileWithDir(b.path(b.fmt("data/{s}", .{name})), .{ .custom = datadir }, b.fmt("waystep-polkit-agent/{s}", .{name})).step);
    }

    // pam_waystep_sudo, which opens this agent's window for sudo, and the
    // polkit action it asks for.
    const pam_mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
    pam_mod.addCSourceFile(.{ .file = b.path("src/pam_waystep_sudo.c"), .flags = &.{ "-Wall", "-Wextra", "-fvisibility=hidden" } });
    for ([_][]const u8{ "libsystemd", "pam" }) |lib| pam_mod.linkSystemLibrary(lib, .{});
    const pam_lib = b.addLibrary(.{ .name = "pam_waystep_sudo", .linkage = .dynamic, .root_module = pam_mod });
    const pamdir = b.option([]const u8, "pamdir", "PAM module directory, relative to the prefix (default: lib/security)") orelse "lib/security";
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(pam_lib.getEmittedBin(), .{ .custom = pamdir }, "pam_waystep_sudo.so").step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(b.path("data/org.waystep.sudo.policy"), .{ .custom = datadir }, "polkit-1/actions/org.waystep.sudo.policy").step);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.addPassthruArgs();
    b.step("run", "Run the agent").dependOn(&run_cmd.step);

    const tests = b.addTest(.{ .root_module = mod });
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(tests).step);
    // The PAM module's reading of sudo's command line.
    const pam_test_mod = b.createModule(.{ .root_source_file = b.path("src/pam_test.zig"), .target = target, .optimize = optimize, .link_libc = true });
    pam_test_mod.addCSourceFile(.{ .file = b.path("src/pam_waystep_sudo.c"), .flags = &.{ "-Wall", "-Wextra" } });
    for ([_][]const u8{ "libsystemd", "pam" }) |lib| pam_test_mod.linkSystemLibrary(lib, .{});
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = pam_test_mod })).step);
}

const zon = @import("build.zig.zon");

/// A replacement for `subst`: fixed text, or a path under the deployed
/// prefix.
const Value = union(enum) { text: []const u8, path: std.Build.LazyPath };
const Replacement = struct { []const u8, Value };

fn deployed(b: *std.Build, sub_path: []const u8) Value {
    return .{ .path = b.graph.path(.deployed_prefix, sub_path) };
}

/// `sed -e s:PLACEHOLDER:VALUE:` over `source`, as WayStep's build fills
/// in its build options: a path has its "DIR/../" parts removed.
fn subst(b: *std.Build, source: std.Build.LazyPath, basename: []const u8, replacements: []const Replacement) std.Build.LazyPath {
    const sed = b.addSystemCommand(&.{"sed"});
    for (replacements, 0..) |r, i| switch (r[1]) {
        .text => |text| sed.addArgs(&.{ "-e", b.fmt("s|{s}|{s}|", .{ r[0], text }) }),
        .path => |path| {
            sed.addArg("-e");
            sed.addDirectoryArg2(path, .{
                .prefix = b.fmt("/{s}/{{s|{s}|", .{ r[0], r[0] }),
                .suffix = b.fmt("|;:p{d};s|/[^/][^/]*/\\.\\./|/|;tp{d};}}", .{ i, i }),
                .make_absolute = true,
            });
        },
    };
    sed.addFileArg(source);
    return sed.captureStdOut(.{ .basename = basename });
}
