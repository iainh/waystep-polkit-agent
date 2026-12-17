//! GLib's default main context, run inside the toolkit's event loop
//! (`client.Display.setHook`): WebKit's UI process lives on it, with its
//! IPC sockets and timers.

const std = @import("std");
const c = @import("c");
const toolkit = @import("toolkit");
const client = toolkit.client;

const gpa = std.heap.c_allocator;

pub const GLibLoop = struct {
    context: *c.GMainContext,
    /// The descriptors GLib asked for this iteration; GPollFD and pollfd
    /// are laid out alike on Linux.
    fds: std.ArrayList(c.GPollFD) = .empty,
    priority: c.gint = 0,

    comptime {
        std.debug.assert(@sizeOf(c.GPollFD) == @sizeOf(c.struct_pollfd));
        std.debug.assert(@offsetOf(c.GPollFD, "revents") == @offsetOf(c.struct_pollfd, "revents"));
    }

    /// Runs the default main context from `disp`'s loop; `self` must stay
    /// where it is.
    pub fn attach(self: *GLibLoop, disp: *client.Display) !void {
        self.* = .{ .context = c.g_main_context_default() orelse return error.NoMainContext };
        if (c.g_main_context_acquire(self.context) == 0) return error.MainContextBusy;
        disp.setHook(.{ .ctx = self, .prepare = prepare, .dispatch = dispatch });
    }

    fn prepare(ctx: *anyopaque, timeout: *i32) []const c.struct_pollfd {
        const self: *GLibLoop = @ptrCast(@alignCast(ctx));
        // A source ready now makes the poll return at once.
        if (c.g_main_context_prepare(self.context, &self.priority) != 0) timeout.* = 0;
        var wait: c.gint = -1;
        while (true) {
            const cap: c.gint = @intCast(self.fds.capacity);
            const n = c.g_main_context_query(self.context, self.priority, &wait, self.fds.items.ptr, cap);
            if (n <= cap) {
                self.fds.items.len = @intCast(n);
                break;
            }
            self.fds.ensureTotalCapacity(gpa, @intCast(n)) catch {
                self.fds.items.len = 0;
                break;
            };
        }
        if (wait >= 0 and (timeout.* < 0 or wait < timeout.*)) timeout.* = wait;
        return @ptrCast(self.fds.items);
    }

    fn dispatch(ctx: *anyopaque, fds: []const c.struct_pollfd) void {
        const self: *GLibLoop = @ptrCast(@alignCast(ctx));
        // The loop polled a copy of the descriptors `prepare` gave.
        for (self.fds.items, 0..) |*f, i| f.revents = if (i < fds.len) @bitCast(fds[i].revents) else 0;
        if (c.g_main_context_check(self.context, self.priority, self.fds.items.ptr, @intCast(self.fds.items.len)) != 0)
            c.g_main_context_dispatch(self.context);
    }
};
