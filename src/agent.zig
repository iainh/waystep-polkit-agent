//! The authentication agent: polkitd's requests, one window at a time.
//!
//! polkitd sends a request (BeginAuthentication) when a program in this
//! session asks for an action that needs authentication. The agent opens
//! a window for it and runs a polkit session for the chosen identity: a
//! PolkitAgentSession starts polkit's helper (polkit-agent-helper-1,
//! through its socket or setuid), which runs the polkit-1 PAM stack and
//! tells polkitd the outcome itself. The agent only relays PAM's prompts
//! and messages and the answers typed. A wrong answer starts the session
//! again; Cancel, closing the window, Escape, or polkitd cancelling the
//! request ends it as dismissed. Requests that arrive meanwhile wait
//! their turn.

const std = @import("std");
const c = @import("c");
const toolkit = @import("toolkit");
const ui = toolkit.ui;
const client = toolkit.client;
const Password = toolkit.lock.password.Password;
const panel_mod = @import("panel.zig");
const Panel = panel_mod.Panel;
const password_switch_mod = @import("password_switch.zig");
const Switch = password_switch_mod.Switch;

const gpa = std.heap.c_allocator;
const log = std.log.scoped(.agent);

const Request = struct {
    task: *c.GTask,
    cancellable: ?*c.GCancellable,
    cancel_handler: c.gulong = 0,
    action_id: []u8,
    message: []u8,
    cookie: [:0]u8,
    identities: []*c.PolkitIdentity,
    names: [][]u8,
    selected: usize,
    /// Ended by Cancel or by polkitd: answered as dismissed once its
    /// session has gone.
    dismissed: bool = false,
    /// Another identity was chosen: the session starts again for it.
    switching: bool = false,

    fn free(r: *Request) void {
        if (r.cancellable) |cl| {
            if (r.cancel_handler != 0) c.g_cancellable_disconnect(cl, r.cancel_handler);
            c.g_object_unref(cl);
        }
        for (r.identities) |i| c.g_object_unref(i);
        gpa.free(r.identities);
        for (r.names) |n| gpa.free(n);
        gpa.free(r.names);
        gpa.free(r.action_id);
        gpa.free(r.message);
        gpa.free(r.cookie);
        gpa.destroy(r);
    }
};

pub const Agent = struct {
    disp: *client.Display,
    panel: Panel,
    pw: Password,
    queue: std.ArrayList(*Request) = .empty,
    win: ?*client.Surface = null,
    session: ?*c.PolkitAgentSession = null,
    /// PAM answered the last answer with an error message of its own,
    /// such as an account locked out, which the status line keeps.
    answer_error: bool = false,
    /// An idle callback is due to act on a finished session.
    after_pending: bool = false,
    gained: bool = false,
    password_switch: Switch = .{},
    /// The running fingerprint scan's switch token (Use Password).
    token: ?password_switch_mod.Token = null,
    /// The running session's answer has been sent: a failure is a wrong
    /// answer, not PAM refusing before it asked anything.
    answered: bool = false,
    /// The running session has shown information in the status line.
    session_info: bool = false,

    pub fn init(a: *Agent, disp: *client.Display, lib: *toolkit.font.Library, config: ui.FontConfig, accent: ui.Palette.Accent, art: panel_mod.Art) !void {
        a.* = .{ .disp = disp, .panel = try Panel.init(lib, config), .pw = try Password.init() };
        a.panel.ui.theme.palette = .withAccent(accent);
        a.panel.art = art;
        a.password_switch.start();
    }

    // ---- requests from polkitd (listener.c) ----

    pub fn begin(ctx: ?*anyopaque, task: ?*c.GTask, action_id: [*c]const c.gchar, message: [*c]const c.gchar, icon_name: [*c]const c.gchar, cookie: [*c]const c.gchar, identities: ?*c.GList, cancellable: ?*c.GCancellable) callconv(.c) void {
        _ = icon_name;
        const a: *Agent = @ptrCast(@alignCast(ctx));
        const r = newRequest(task.?, span(action_id), span(message), span(cookie), identities, cancellable) catch {
            log.err("out of memory for a request", .{});
            return c.ws_task_finish(task, 1);
        };
        log.info("{s}: authentication requested", .{r.action_id});
        a.queue.append(gpa, r) catch {
            r.free();
            return c.ws_task_finish(task, 1);
        };
        if (cancellable) |cl| r.cancel_handler = c.g_cancellable_connect(cl, @ptrCast(&onCancelled), a, null);
        if (a.queue.items.len == 1) a.show();
    }

    fn newRequest(task: *c.GTask, action_id: []const u8, message: []const u8, cookie: []const u8, identities: ?*c.GList, cancellable: ?*c.GCancellable) !*Request {
        var ids: std.ArrayList(*c.PolkitIdentity) = .empty;
        errdefer {
            for (ids.items) |i| c.g_object_unref(i);
            ids.deinit(gpa);
        }
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| gpa.free(n);
            names.deinit(gpa);
        }
        var selected: usize = 0;
        var l = identities;
        while (l) |node| : (l = node.next) {
            const id: *c.PolkitIdentity = @ptrCast(@alignCast(node.data orelse continue));
            try ids.append(gpa, @ptrCast(@alignCast(c.g_object_ref(id))));
            const uid = identityUid(id);
            // The user at the keyboard first, as other agents choose.
            if (uid != null and uid.? == c.getuid()) selected = ids.items.len - 1;
            try names.append(gpa, try displayName(id, uid));
        }
        if (ids.items.len == 0) return error.NoIdentities;
        const r = try gpa.create(Request);
        r.* = .{
            .task = task,
            .cancellable = if (cancellable) |cl| @ptrCast(@alignCast(c.g_object_ref(cl))) else null,
            .action_id = try gpa.dupe(u8, action_id),
            .message = try gpa.dupe(u8, message),
            .cookie = try gpa.dupeSentinel(u8, cookie, 0),
            .identities = try ids.toOwnedSlice(gpa),
            .names = try names.toOwnedSlice(gpa),
            .selected = selected,
        };
        return r;
    }

    /// polkitd's CancelAuthentication, such as when the program that
    /// asked has gone. GLib forbids disconnecting from inside this
    /// callback, so the request ends from an idle callback.
    fn onCancelled(cl: *c.GCancellable, ctx: ?*anyopaque) callconv(.c) void {
        _ = cl;
        _ = c.g_idle_add(@ptrCast(&cancelLater), ctx);
    }

    fn cancelLater(ctx: ?*anyopaque) callconv(.c) c.gboolean {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        var i: usize = 0;
        while (i < a.queue.items.len) {
            const r = a.queue.items[i];
            const cancelled = if (r.cancellable) |cl| c.g_cancellable_is_cancelled(cl) != 0 else false;
            if (!cancelled or r.dismissed) {
                i += 1;
                continue;
            }
            log.info("{s}: cancelled by polkit", .{r.action_id});
            if (i == 0) {
                a.dismiss();
                i += 1;
            } else {
                _ = a.queue.orderedRemove(i);
                c.ws_task_finish(r.task, 1);
                r.free();
            }
        }
        return 0;
    }

    // ---- the window ----

    /// Shows the request at the head of the queue and starts its session.
    fn show(a: *Agent) void {
        const r = a.queue.items[0];
        const p = &a.panel;
        p.message = r.message;
        p.action_id = r.action_id;
        p.names = @ptrCast(r.names);
        p.selected = r.selected;
        p.status = "";
        p.status_is_error = false;
        p.prompt = null;
        p.checking = false;
        p.fingerprint = false;
        a.pw.clear();
        p.sync(&a.pw);
        const sz = p.size();
        if (a.win) |w| {
            w.resize(sz[0], sz[1]);
            w.redraw();
        } else {
            const handler: client.Handler = .{
                .ctx = a,
                .paint = paint,
                .overlay = overlay,
                .ui = &a.panel.ui,
                .input = input,
                .close = onClose,
            };
            // Over everything in the middle of the screen, or an ordinary
            // window on a compositor without layer shell.
            const over: ?*client.Surface = a.disp.overlay(handler, "authentication", sz[0], sz[1]) catch null;
            p.edge = over != null;
            const w = over orelse a.disp.window(handler, "Authenticate", "waystep-polkit-agent", sz[0], sz[1]) catch |e| {
                log.err("cannot open a window: {t}", .{e});
                return a.finishHead(false);
            };
            w.setFixed();
            a.win = w;
        }
        a.startSession();
    }

    fn startSession(a: *Agent) void {
        const r = a.queue.items[0];
        const s = c.polkit_agent_session_new(r.identities[r.selected], r.cookie.ptr) orelse {
            log.err("cannot start a polkit session", .{});
            return a.finishHead(false);
        };
        a.session = s;
        a.answer_error = false;
        a.answered = false;
        a.session_info = false;
        a.panel.stopped = false;
        a.endScan();
        connect(s, "request", @ptrCast(&onRequest), a);
        connect(s, "show-info", @ptrCast(&onShowInfo), a);
        connect(s, "show-error", @ptrCast(&onShowError), a);
        connect(s, "completed", @ptrCast(&onCompleted), a);
        c.polkit_agent_session_initiate(s);
    }

    fn connect(s: *c.PolkitAgentSession, signal: [*:0]const u8, handler: c.GCallback, a: *Agent) void {
        _ = c.g_signal_connect_data(s, signal, handler, a, null, 0);
    }

    fn redraw(a: *Agent) void {
        const w = a.win orelse return;
        const sz = a.panel.size();
        w.resize(sz[0], sz[1]);
        w.redraw();
    }

    // ---- the session's signals ----

    fn onRequest(s: *c.PolkitAgentSession, prompt: [*c]const c.gchar, echo_on: c.gboolean, ctx: ?*anyopaque) callconv(.c) void {
        _ = s;
        const a: *Agent = @ptrCast(@alignCast(ctx));
        const p = &a.panel;
        log.debug("prompt: {s}", .{span(prompt)});
        // Any fingerprint scan has ended: PAM moved on to the next module.
        // What it said before the prompt, such as why the password is
        // needed or "Verification timed out", stays in the status line.
        a.endScan();
        setText(&p.prompt, span(prompt));
        p.echo = echo_on != 0;
        p.checking = false;
        a.pw.clear();
        p.sync(&a.pw);
        a.redraw();
    }

    /// PAM's information. Before any prompt that is a fingerprint
    /// module's instruction, which takes the prompt's place; the switch
    /// protocol's token is never shown.
    fn onShowInfo(s: *c.PolkitAgentSession, text: [*c]const c.gchar, ctx: ?*anyopaque) callconv(.c) void {
        _ = s;
        const a: *Agent = @ptrCast(@alignCast(ctx));
        const t = span(text);
        log.debug("info: {s}", .{t});
        const p = &a.panel;
        if (password_switch_mod.isProtocol(t)) {
            a.token = password_switch_mod.offer(t);
            p.can_switch = a.token != null and a.password_switch.owned;
        } else if (p.prompt == null and !p.checking and fingerprintInstruction(t)) {
            setTouch(p, t);
        } else {
            // Other information, such as pam_faillock's lockout, which
            // comes in two lines, goes in the status line, joined.
            if (a.session_info and !p.status_is_error and p.status.len > 0) appendStatus(p, t) else setStatus(p, t, false);
            a.session_info = true;
        }
        a.redraw();
    }

    /// PAM's errors: a fingerprint that did not match, which stays while
    /// the next try's instruction shows, a reason the reader needs the
    /// password, shown plainly above the password, or the answer's own
    /// failure.
    fn onShowError(s: *c.PolkitAgentSession, text: [*c]const c.gchar, ctx: ?*anyopaque) callconv(.c) void {
        _ = s;
        const a: *Agent = @ptrCast(@alignCast(ctx));
        const t = span(text);
        log.debug("error: {s}", .{t});
        if (a.panel.checking) a.answer_error = true;
        const needed = passwordNeeded(t);
        // The password is asked for in Touch ID's place: the fingerprint
        // stays at the top.
        if (needed) a.panel.fingerprint = true;
        setStatus(&a.panel, t, !needed);
        a.redraw();
    }

    /// The scan is over, or never started: no instruction or Use Password.
    fn endScan(a: *Agent) void {
        a.panel.touch = null;
        a.panel.can_switch = false;
        a.token = null;
    }

    /// Use Password: stops the fingerprint scan; PAM then asks for the
    /// password.
    fn usePassword(a: *Agent) void {
        const token = a.token orelse return;
        if (!a.password_switch.usePassword(token)) return;
        log.info("stopped the fingerprint scan for the password", .{});
        a.endScan();
        a.redraw();
    }

    /// The helper has finished. The session is dropped, and the next
    /// step taken, from an idle callback: not inside its own signal.
    fn onCompleted(s: *c.PolkitAgentSession, gained: c.gboolean, ctx: ?*anyopaque) callconv(.c) void {
        _ = s;
        const a: *Agent = @ptrCast(@alignCast(ctx));
        a.gained = gained != 0;
        if (!a.after_pending) {
            a.after_pending = true;
            _ = c.g_idle_add(@ptrCast(&afterCompleted), a);
        }
    }

    fn afterCompleted(ctx: ?*anyopaque) callconv(.c) c.gboolean {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        a.after_pending = false;
        a.dropSession();
        if (a.queue.items.len == 0) return 0;
        const r = a.queue.items[0];
        const p = &a.panel;
        p.prompt = null;
        p.checking = false;
        if (a.gained) {
            log.info("{s}: authenticated", .{r.action_id});
            a.finishHead(true);
        } else if (r.dismissed) {
            log.info("{s}: dismissed", .{r.action_id});
            a.finishHead(false);
        } else if (r.switching) {
            r.switching = false;
            setStatus(p, "", false);
            a.startSession();
            a.redraw();
        } else if (!a.answered) {
            // PAM refused before asking anything, such as for an account
            // locked out. Starting again would only fail again, at once,
            // so the window waits for Try Again.
            log.info("{s}: refused without a prompt", .{r.action_id});
            a.endScan();
            if (p.status.len == 0) setStatus(p, "Authentication is not possible right now.", true);
            // PAM's own reason came as information, but nothing worked.
            p.status_is_error = true;
            p.stopped = true;
            a.redraw();
        } else {
            // A wrong answer, or PAM's own refusal, which it explained.
            if (!a.answer_error) setStatus(p, "Sorry, that didn\u{2019}t work. Please try again.", true);
            a.startSession();
            a.redraw();
        }
        return 0;
    }

    fn dropSession(a: *Agent) void {
        const s = a.session orelse return;
        a.session = null;
        _ = c.g_signal_handlers_disconnect_matched(s, c.G_SIGNAL_MATCH_DATA, 0, 0, null, null, a);
        c.g_object_unref(s);
    }

    /// Answers the request at the head of the queue and shows the next,
    /// or closes the window.
    fn finishHead(a: *Agent, ok: bool) void {
        const r = a.queue.orderedRemove(0);
        c.ws_task_finish(r.task, @intFromBool(!ok));
        r.free();
        a.pw.clear();
        a.panel.prompt = null;
        a.panel.names = &.{};
        if (a.queue.items.len > 0) return a.show();
        if (a.win) |w| {
            a.win = null;
            w.destroy();
        }
    }

    /// Ends the request at the head of the queue as dismissed.
    fn dismiss(a: *Agent) void {
        if (a.queue.items.len == 0) return;
        const r = a.queue.items[0];
        r.dismissed = true;
        a.pw.clear();
        // Cancelling makes the session complete, which ends the request.
        if (a.session) |s| c.polkit_agent_session_cancel(s) else a.finishHead(false);
    }

    fn submit(a: *Agent) void {
        const p = &a.panel;
        if (!p.canSubmit()) return;
        const s = a.session orelse return;
        p.checking = true;
        p.prompt = null;
        a.answer_error = false;
        a.answered = true;
        setStatus(p, "", false);
        // The helper gets the answer with its zero; the copies are
        // cleared at once.
        c.polkit_agent_session_response(s, @ptrCast(a.pw.withZero().ptr));
        a.pw.clear();
        p.sync(&a.pw);
        a.redraw();
    }

    /// Try Again, after PAM refused without asking.
    fn retry(a: *Agent) void {
        if (!a.panel.stopped or a.queue.items.len == 0) return;
        setStatus(&a.panel, "", false);
        a.startSession();
        a.redraw();
    }

    fn chooseIdentity(a: *Agent, i: usize) void {
        const r = a.queue.items[0];
        if (i == r.selected or i >= r.identities.len) return;
        r.selected = i;
        a.panel.selected = i;
        r.switching = true;
        a.pw.clear();
        a.panel.prompt = null;
        a.panel.sync(&a.pw);
        if (a.session) |s| c.polkit_agent_session_cancel(s);
    }

    // ---- the window's handler ----

    fn paint(ctx: *anyopaque, pt: *ui.Paint) ?ui.Rect {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        const u = &a.panel.ui;
        u.begin(.none, pt.surface());
        _ = a.panel.pass();
        u.end();
        u.changed = false;
        return null;
    }

    fn overlay(ctx: *anyopaque, pt: *ui.Paint) ?ui.Rect {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        return a.panel.ui.overlay(pt.surface());
    }

    fn key(a: *Agent, sym: u32, mods: client.Mods, utf8: []const u8) void {
        const pw = &a.pw;
        switch (sym) {
            c.XKB_KEY_Return, c.XKB_KEY_KP_Enter => return if (a.panel.stopped) a.retry() else a.submit(),
            c.XKB_KEY_Escape => return a.dismiss(),
            else => {},
        }
        if (!a.panel.canSubmit()) return;
        switch (sym) {
            c.XKB_KEY_BackSpace => if (mods.ctrl) pw.clear() else pw.backspace(),
            c.XKB_KEY_Delete, c.XKB_KEY_KP_Delete => pw.deleteForward(),
            c.XKB_KEY_Left, c.XKB_KEY_KP_Left => pw.left(),
            c.XKB_KEY_Right, c.XKB_KEY_KP_Right => pw.right(),
            c.XKB_KEY_Home, c.XKB_KEY_KP_Home => pw.home(),
            c.XKB_KEY_End, c.XKB_KEY_KP_End => pw.end(),
            else => {
                if (mods.ctrl) {
                    if (sym == c.XKB_KEY_u or sym == c.XKB_KEY_U) pw.clear() else return;
                } else {
                    if (utf8.len == 0 or utf8[0] < 0x20 or utf8[0] == 0x7f) return;
                    pw.insert(utf8);
                }
            },
        }
        // Typing again takes away the last try's complaint.
        if (a.panel.status_is_error and !a.answer_error) setStatus(&a.panel, "", false);
        a.panel.sync(pw);
        a.redraw();
    }

    fn input(ctx: *anyopaque, ev: client.Input) void {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        if (ev == .key) {
            // An open pop-up menu takes the keys itself.
            if (a.panel.ui.menu == null) return a.key(ev.key.sym, ev.key.mods, ev.key.utf8);
        }
        const u = &a.panel.ui;
        const e = client.uiEvent(u, ev) orelse return;
        u.begin(e, null);
        const action = a.panel.pass();
        u.end();
        switch (action) {
            .none => {},
            .submit => a.submit(),
            .cancel => a.dismiss(),
            .use_password => a.usePassword(),
            .retry => a.retry(),
            .identity => |i| a.chooseIdentity(i),
            .place_cursor => |i| {
                a.pw.setCursorChar(i);
                a.panel.sync(&a.pw);
            },
        }
        if (a.win) |w| w.redrawAfter(u, e);
    }

    fn onClose(ctx: *anyopaque) void {
        const a: *Agent = @ptrCast(@alignCast(ctx));
        a.dismiss();
    }
};

fn span(s: [*c]const u8) []const u8 {
    return if (s == null) "" else std.mem.span(s);
}

/// Text the panel shows, kept in one buffer per field so that it outlives
/// the signal that gave it.
var prompt_buf: [256]u8 = undefined;
var status_buf: [512]u8 = undefined;
var touch_buf: [256]u8 = undefined;

fn appendStatus(p: *Panel, s: []const u8) void {
    const t = std.mem.trimEnd(u8, s, "\n ");
    const start = p.status.len;
    if (start + 1 + t.len > status_buf.len) return;
    status_buf[start] = ' ';
    @memcpy(status_buf[start + 1 ..][0..t.len], t);
    p.status = status_buf[0 .. start + 1 + t.len];
}

/// A fingerprint module's instruction, such as fprintd's "Place your
/// right index finger on the fingerprint reader" or "Swipe your finger
/// again", as other agents tell them from PAM's other information.
fn fingerprintInstruction(s: []const u8) bool {
    for ([_][]const u8{ "finger", "swipe", "thumb" }) |w| if (std.ascii.findIgnoreCase(s, w) != null) return true;
    return false;
}

test fingerprintInstruction {
    try std.testing.expect(fingerprintInstruction("Place your right index finger on the fingerprint reader"));
    try std.testing.expect(fingerprintInstruction("Swipe your left thumb across the fingerprint reader"));
    // pam_faillock's lockout and fprintd's timeout are not instructions.
    try std.testing.expect(!fingerprintInstruction("The account is locked due to 3 failed logins."));
    try std.testing.expect(!fingerprintInstruction("Verification timed out"));
}

fn setTouch(p: *Panel, s: []const u8) void {
    const t = std.mem.trimEnd(u8, s, "\n ");
    const n = @min(t.len, touch_buf.len);
    @memcpy(touch_buf[0..n], t[0..n]);
    p.touch = touch_buf[0..n];
    p.fingerprint = true;
}

/// Aurora fprintd's reasons a reader will not take a finger until the
/// password is typed: sent as errors, but they explain the password
/// prompt that follows rather than report a failure. They have no
/// translations.
fn passwordNeeded(s: []const u8) bool {
    const reasons = [_][]const u8{
        "Too many failed fingerprint attempts. Use your password.",
        "Your password is required to enable Touch ID.",
        "Your password is required to use Touch ID.",
    };
    const t = std.mem.trimEnd(u8, s, "\n ");
    for (reasons) |r| if (std.mem.eql(u8, t, r)) return true;
    return false;
}

test passwordNeeded {
    try std.testing.expect(passwordNeeded("Your password is required to enable Touch ID.\n"));
    try std.testing.expect(passwordNeeded("Too many failed fingerprint attempts. Use your password."));
    // A failed match is a failure, shown as one.
    try std.testing.expect(!passwordNeeded("Failed to match fingerprint"));
}

fn setText(dst: *?[]const u8, s: []const u8) void {
    const n = @min(s.len, prompt_buf.len);
    @memcpy(prompt_buf[0..n], s[0..n]);
    dst.* = prompt_buf[0..n];
}

fn setStatus(p: *Panel, s: []const u8, is_error: bool) void {
    const t = std.mem.trimEnd(u8, s, "\n ");
    const n = @min(t.len, status_buf.len);
    @memcpy(status_buf[0..n], t[0..n]);
    p.status = status_buf[0..n];
    p.status_is_error = is_error;
}

fn identityUid(id: *c.PolkitIdentity) ?c.uid_t {
    const t = c.polkit_unix_user_get_type();
    if (c.g_type_check_instance_is_a(@ptrCast(@alignCast(id)), t) == 0) return null;
    return @intCast(c.polkit_unix_user_get_uid(@ptrCast(id)));
}

/// "Full Name (login)" for a user, else polkit's own name for the
/// identity, such as "unix-group:wheel".
fn displayName(id: *c.PolkitIdentity, uid: ?c.uid_t) ![]u8 {
    if (uid) |u| if (c.getpwuid(u)) |pwd| {
        const login = std.mem.span(pwd.*.pw_name);
        const gecos: []const u8 = if (pwd.*.pw_gecos != null) std.mem.span(pwd.*.pw_gecos) else "";
        const full = gecos[0 .. std.mem.indexOfScalar(u8, gecos, ',') orelse gecos.len];
        return fullName(full, login);
    };
    const s = c.polkit_identity_to_string(id);
    defer c.g_free(s);
    return gpa.dupe(u8, span(s));
}

fn fullName(full: []const u8, login: []const u8) ![]u8 {
    if (full.len == 0 or std.mem.eql(u8, full, login)) return gpa.dupe(u8, login);
    return std.fmt.allocPrint(gpa, "{s} ({s})", .{ full, login });
}

test fullName {
    const a = try fullName("Iain H", "iheggie");
    defer gpa.free(a);
    try std.testing.expectEqualStrings("Iain H (iheggie)", a);
    const b = try fullName("", "root");
    defer gpa.free(b);
    try std.testing.expectEqualStrings("root", b);
}
