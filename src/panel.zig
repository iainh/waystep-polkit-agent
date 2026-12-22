//! The authentication window's contents, laid out as macOS lays out its
//! authorisation and Touch ID prompts: a picture at the top (the
//! fingerprint while one is asked for, else a padlock), polkit's message
//! in bold, who is authenticating, one line saying what to do, the
//! password field, a status line for PAM's messages, and the buttons, tall
//! and stacked at full width. Drawn with WayStep's toolkit widgets.
//!
//! PAM asks one thing at a time, so the field shows only while a prompt
//! waits, or while an answer is checked. A fingerprint module
//! (pam_fprintd) first sends an instruction, "Place your finger on the
//! reader", and waits with no prompt: the instruction is the line saying
//! what to do, and no field shows until the password is asked for.
//!
//! The field on screen holds one placeholder byte per character of a
//! secret answer, never the answer itself, as waystep-lock's does; the
//! keys edit the `Password` and the field is set to match. A prompt that
//! echoes, such as a user name, shows the text.

const std = @import("std");
const toolkit = @import("toolkit");
const ui = toolkit.ui;
const raster = toolkit.raster;
const Password = toolkit.lock.password.Password;

const gpa = std.heap.c_allocator;
const Rect = ui.Rect;
const Id = ui.Id;

const pad = 20;
const gap = 8;
/// Text that matters less than the rest: darker than the palette's
/// dimmed text, which is hard to read on the window's grey.
const quiet: ui.Color = .gray(0x58);
const field_id = Id.of("answer", 0);
const identity_id = Id.of("identity", 0);
const cancel_id = Id.of("cancel", 0);
const ok_id = Id.of("authenticate", 0);
const switch_id = Id.of("use-password", 0);

/// The pictures at the top of the window.
pub const Art = struct {
    fingerprint: ?*raster.Image = null,
    padlock: ?*raster.Image = null,
};

pub const Panel = struct {
    ui: ui.Context,
    field: ui.TextField,
    art: Art = .{},
    /// polkit's message for the action, such as "Authentication is
    /// needed to enroll fingerprints".
    message: []const u8 = "",
    /// The action, such as net.reactivated.fprint.device.enroll.
    action_id: []const u8 = "",
    /// Who can authenticate, by full name; a pop-up when more than one.
    names: []const []const u8 = &.{},
    selected: usize = 0,
    /// PAM's prompt, while one waits for an answer.
    prompt: ?[]const u8 = null,
    /// The prompt's answer shows as typed.
    echo: bool = false,
    /// A fingerprint module's instruction, such as "Place your right index
    /// finger on the fingerprint reader", shown while it scans and no
    /// prompt waits.
    touch: ?[]const u8 = null,
    /// This request has asked for a finger: the fingerprint stays at the
    /// top when the password follows.
    fingerprint: bool = false,
    /// The scan can be stopped for the password (Use Password).
    can_switch: bool = false,
    /// PAM's last message, or why the last try failed.
    status: []const u8 = "",
    status_is_error: bool = false,
    /// An answer is being checked.
    checking: bool = false,
    /// PAM refused without asking anything: Try Again starts over.
    stopped: bool = false,
    /// Shown as an overlay, which has no frame from the compositor: the
    /// panel draws its own edge.
    edge: bool = false,

    pub fn init(lib: *toolkit.font.Library, config: ui.FontConfig) !Panel {
        const u = try ui.Context.init(gpa, lib, config);
        var field = ui.TextField.init(u.theme.fonts.normal, .{ .h = u.theme.metrics.field_height });
        field.secure = true;
        return .{ .ui = u, .field = field };
    }

    pub fn deinit(p: *Panel) void {
        p.field.deinit(gpa);
        p.ui.deinit();
    }

    /// `n` pixels at the 20-pixel row the window was drawn for, scaled
    /// with the fonts.
    fn scaled(p: *const Panel, n: i32) i32 {
        return @divTrunc(n * p.ui.theme.metrics.row_height, 20);
    }

    fn width(p: *const Panel) i32 {
        return p.scaled(280);
    }

    fn heading(p: *const Panel) []const u8 {
        return if (p.message.len > 0) p.message else "Authentication Required";
    }

    /// PAM's prompt, trimmed of spaces and its colon, such as "Password".
    fn promptText(p: *const Panel) []const u8 {
        const s = std.mem.trimEnd(u8, std.mem.trim(u8, p.prompt orelse "", " "), ":");
        return if (s.len > 0) s else "Password";
    }

    /// The prompt asks for a password (or there is none yet), so the
    /// window says so in words; any other prompt is shown as PAM gave it.
    fn asksPassword(p: *const Panel) bool {
        return std.ascii.findIgnoreCase(p.promptText(), "password") != null;
    }

    /// The line saying what to do: the fingerprint's instruction while
    /// it scans, else what the field is for.
    fn hint(p: *const Panel) []const u8 {
        if (p.scanning()) return p.touch.?;
        if (p.stopped) return "";
        if (p.echo or !p.asksPassword()) return p.promptText();
        return "Enter your password to allow this.";
    }

    /// The status line's text: PAM's message, or that an answer is being
    /// checked.
    fn statusText(p: *const Panel) []const u8 {
        return if (p.checking and p.status.len == 0) "Checking\u{2026}" else p.status;
    }

    /// The field shows while PAM asks, or checks an answer, or before it
    /// has said anything: not while a finger is wanted.
    fn showsField(p: *const Panel) bool {
        return !p.scanning() and !p.stopped;
    }

    fn buttonHeight(p: *const Panel) i32 {
        return p.scaled(32);
    }

    /// The height of a centred label's text. Labels are 4 pixels wider
    /// than the text on each side.
    fn textHeight(p: *const Panel, f: ?*toolkit.font.WMFont, s: []const u8) i32 {
        return p.ui.wrapHeight(f, p.width() - 2 * pad + 8, s);
    }

    /// The narrowest centred label at `y` that shows `s` in the lines
    /// `textHeight` counts without breaking a word: its lines come out
    /// about as long as each other, and none is left with one word.
    fn evenRect(p: *const Panel, y: i32, h: i32, f: ?*toolkit.font.WMFont, s: []const u8) Rect {
        var w = p.width() - 2 * pad + 8;
        if (h > p.textHeight(f, "x")) {
            var least: i32 = 0;
            var words = std.mem.tokenizeAny(u8, s, " \n");
            while (words.next()) |word| least = @max(least, p.ui.labelWidth(f, word));
            while (w - 4 >= least and p.ui.wrapHeight(f, w - 4, s) == h) w -= 4;
        }
        return .{ .x = @divTrunc(p.width() - w, 2), .y = y, .w = w, .h = h };
    }

    /// The action's name, in `buf` with a line break when it is wider
    /// than the window: after the dot, else the hyphen, that leaves the
    /// two lines nearest in length.
    fn actionText(p: *const Panel, buf: *[256]u8) []const u8 {
        const s = p.action_id;
        const max = p.width() - 2 * pad;
        const f = p.ui.theme.small;
        if (s.len >= buf.len or p.ui.textWidth(f, s) <= max) return s;
        for (".-") |mark| {
            var best: ?usize = null;
            var best_w: i32 = max + 1;
            for (s[0 .. s.len - 1], 1..) |ch, i| {
                if (ch != mark) continue;
                const w = @max(p.ui.textWidth(f, s[0..i]), p.ui.textWidth(f, s[i..]));
                if (w < best_w) {
                    best = i;
                    best_w = w;
                }
            }
            const i = best orelse continue;
            return std.fmt.bufPrint(buf, "{s}\n{s}", .{ s[0..i], s[i..] }) catch s;
        }
        return s;
    }

    const Places = struct {
        art: Rect,
        heading_h: i32,
        identity: Rect,
        hint_y: i32,
        hint_h: i32,
        field: Rect,
        status_y: i32,
        status_h: i32,
        action_y: i32,
        action_h: i32,
        buttons_y: i32,
        h: i32,
    };

    fn places(p: *const Panel) Places {
        const t = &p.ui.theme;
        const m = t.metrics;
        const w = p.width();
        const inner = w - 2 * pad;
        var y: i32 = pad;
        const art_h = p.scaled(64);
        const art: Rect = .{ .x = @divTrunc(w - art_h, 2), .y = y, .w = art_h, .h = art_h };
        y += art_h + 14;
        const heading_h = p.textHeight(t.fonts.bold, p.heading());
        y += heading_h + 4;
        // A pop-up only when there is a choice.
        const id_h = if (p.names.len == 1) @max(m.line_height, p.textHeight(null, p.names[0])) else m.field_height;
        const identity: Rect = .{ .x = pad, .y = y, .w = inner, .h = if (p.names.len > 0) id_h else 0 };
        y += identity.h + 10;
        const hint_y = y;
        const h = p.hint();
        const hint_h = if (h.len > 0) p.textHeight(null, h) else 0;
        if (hint_h > 0) y += hint_h + 10;
        const field: Rect = .{ .x = pad, .y = y, .w = inner, .h = m.field_height };
        if (p.showsField()) y += m.field_height + gap;
        const status_y = y;
        // Only as tall as the message: none, one line, or as many as a
        // long one from fprintd or pam_faillock wraps to.
        const st = p.statusText();
        const status_h = if (st.len > 0) p.textHeight(null, st) else 0;
        if (status_h > 0) y += status_h + gap;
        const action_y = y;
        // Many actions' names are wider than the window.
        var id_buf: [256]u8 = undefined;
        const action_h = @max(m.small_height, p.textHeight(t.small, p.actionText(&id_buf)));
        y += action_h + 12;
        var buf: [2]Button = undefined;
        const n: i32 = @intCast(p.buttons(&buf).len);
        const buttons_h = n * p.buttonHeight() + (n - 1) * gap;
        return .{ .art = art, .heading_h = heading_h, .identity = identity, .hint_y = hint_y, .hint_h = hint_h, .field = field, .status_y = status_y, .status_h = status_h, .action_y = action_y, .action_h = action_h, .buttons_y = y, .h = y + buttons_h + pad };
    }

    /// The window's size in logical pixels, from the fonts and the text.
    pub fn size(p: *const Panel) [2]i32 {
        return .{ p.width(), p.places().h };
    }

    /// Sets the field to show `pw`: placeholders for a secret, else the
    /// text, cursor included.
    pub fn sync(p: *Panel, pw: *const Password) void {
        p.field.rect = p.places().field;
        p.field.secure = !p.echo;
        if (p.echo) {
            p.field.setText(gpa, pw.bytes()) catch {};
        } else {
            var buf: [Password.max_chars]u8 = undefined;
            const n = @min(pw.chars(), buf.len);
            @memset(buf[0..n], 'x');
            p.field.setText(gpa, buf[0..n]) catch {};
        }
        const cur = pw.cursorChar();
        p.field.select(cur, cur);
    }

    pub fn canSubmit(p: *const Panel) bool {
        return p.prompt != null and !p.checking;
    }

    /// A fingerprint scan is running: its instruction shows instead of
    /// the field.
    pub fn scanning(p: *const Panel) bool {
        return p.prompt == null and p.touch != null;
    }

    pub const Action = union(enum) { none, submit, cancel, use_password, retry, identity: usize, place_cursor: usize };

    /// `default`: Return presses it, and it has the focus-coloured ring.
    const Button = struct { id: Id, label: []const u8, enabled: bool = true, default: bool = false, action: Action };

    /// The buttons, top to bottom, Cancel last, as macOS stacks them.
    fn buttons(p: *const Panel, buf: *[2]Button) []const Button {
        const cancel: Button = .{ .id = cancel_id, .label = "Cancel", .action = .cancel };
        if (p.scanning()) {
            if (!p.can_switch) {
                buf[0] = cancel;
                return buf[0..1];
            }
            buf.* = .{ .{ .id = switch_id, .label = "Use Password\u{2026}", .action = .use_password }, cancel };
        } else if (p.stopped) {
            buf.* = .{ .{ .id = ok_id, .label = "Try Again", .default = true, .action = .retry }, cancel };
        } else {
            buf.* = .{ .{ .id = ok_id, .label = "Authenticate", .enabled = p.canSubmit(), .default = true, .action = .submit }, cancel };
        }
        return buf[0..2];
    }

    /// One pass of the immediate-mode widgets: handles the pass's pointer
    /// event (the caller handles keys) and paints when painting.
    pub fn pass(p: *Panel) Action {
        const u = &p.ui;
        const t = &u.theme;
        const pal = &t.palette;
        var action: Action = .none;
        const w = p.width();
        const inner = w - 2 * pad;
        const at = p.places();
        u.fill(.{ .w = w, .h = at.h }, pal.gray);
        if (p.edge and u.painting()) {
            u.relief(.{ .x = 1, .y = 1, .w = w - 2, .h = at.h - 2 }, .raised);
            u.canvas().outline(.{ .w = w, .h = at.h }, pal.black);
        }

        // The picture, centred in its square at its own proportions.
        const pic = if (p.fingerprint or p.scanning()) p.art.fingerprint else p.art.padlock;
        if (pic) |img| {
            const iw = @divTrunc(at.art.h * @as(i32, @intCast(img.width)), @as(i32, @intCast(@max(1, img.height))));
            u.image(img, .{ .x = at.art.x + @divTrunc(at.art.w - iw, 2), .y = at.art.y, .w = iw, .h = at.art.h });
        }

        const hy = at.art.y + at.art.h + 14;
        u.label(p.evenRect(hy, at.heading_h, t.fonts.bold, p.heading()), p.heading(), .{ .font = t.fonts.bold, .alignment = .center, .wrap = true });

        // Who: a pop-up when there is a choice.
        if (p.names.len > 1) {
            var sel = p.selected;
            const pw = @min(inner, u.popUpWidth(p.names, 160));
            const r: Rect = .{ .x = @divTrunc(w - pw, 2), .y = at.identity.y, .w = pw, .h = at.identity.h };
            if (u.popUp(identity_id, r, &sel, .{ .items = p.names, .enabled = !p.checking }) catch false) action = .{ .identity = sel };
        } else if (p.names.len == 1) {
            u.label(.{ .x = pad - 4, .y = at.identity.y, .w = inner + 8, .h = at.identity.h }, p.names[0], .{ .alignment = .center, .wrap = true, .color = quiet });
        }

        if (at.hint_h > 0) u.label(p.evenRect(at.hint_y, at.hint_h, null, p.hint()), p.hint(), .{ .alignment = .center, .wrap = true });

        const enabled = p.canSubmit();
        if (enabled) {
            // The field has the keyboard whenever it takes an answer; a
            // click in it moves the cursor.
            u.focus = field_id;
            const before = p.field.cursor;
            _ = u.textField(field_id, &p.field, at.field, .{}) catch {};
            if (p.field.cursor != before or p.field.anchor != p.field.cursor) action = .{ .place_cursor = p.field.cursor };
            // The field always has the keyboard, so it says what it is
            // for itself, where the toolkit shows a placeholder only in a
            // field without it.
            if (p.field.text.items.len == 0 and !std.mem.eql(u8, p.hint(), p.promptText())) {
                const o = p.field.offsetWidth();
                u.text(t.fonts.normal, at.field.x + o + 6, at.field.y + o, pal.dark_gray, p.promptText());
            }
        } else {
            u.focus = null;
            if (p.showsField() and u.painting()) {
                const cv = u.canvas();
                const corners = ui.look.Corners.save(cv, at.field.x, at.field.y, at.field.w, at.field.h);
                cv.outline(at.field, pal.shade);
                corners.round(cv, pal.shade);
            }
        }

        var id_buf: [256]u8 = undefined;
        const red: ui.Color = .{ .r = 0xb0, .g = 0x10, .b = 0x10 };
        if (at.status_h > 0) u.label(p.evenRect(at.status_y, at.status_h, null, p.statusText()), p.statusText(), .{ .alignment = .center, .wrap = true, .color = if (p.status_is_error) red else pal.black });
        u.label(.{ .x = pad - 4, .y = at.action_y, .w = inner + 8, .h = at.action_h }, p.actionText(&id_buf), .{ .font = t.small, .alignment = .center, .wrap = true, .color = quiet });

        var buf: [2]Button = undefined;
        const bh = p.buttonHeight();
        for (p.buttons(&buf), 0..) |b, i| {
            const r: Rect = .{ .x = pad, .y = at.buttons_y + @as(i32, @intCast(i)) * (bh + gap), .w = inner, .h = bh };
            if (u.button(b.id, r, b.label, .{ .enabled = b.enabled })) action = b.action;
            if (b.default and b.enabled and u.painting()) ui.look.button(u.canvas(), t, r, .{ .enabled = b.enabled, .pressed = u.pushed(b.id, r), .default = true }, b.label);
        }
        return action;
    }
};

test "a secret answer shows only placeholders, and an echoed one shows the text" {
    var lib = try toolkit.font.Library.init(gpa, .{});
    defer lib.deinit();
    var p = try Panel.init(&lib, .{});
    defer p.deinit();
    var pw = try Password.init();
    defer pw.deinit();
    pw.insert("abc");
    p.prompt = "Password: ";
    p.sync(&pw);
    var buf: [256]u8 = undefined;
    const shown = p.field.shown(p.field.view_position, p.field.text.items.len, &buf);
    try std.testing.expectEqual(@as(usize, 3), try std.unicode.utf8CountCodepoints(shown));
    try std.testing.expect(std.mem.indexOfAny(u8, p.field.text.items, "abc") == null);

    p.echo = true;
    p.sync(&pw);
    try std.testing.expectEqualStrings("abc", p.field.text.items);
}

test "the field takes an answer only while PAM's prompt waits" {
    var lib = try toolkit.font.Library.init(gpa, .{});
    defer lib.deinit();
    var p = try Panel.init(&lib, .{});
    defer p.deinit();
    // A fingerprint module's message, with no prompt yet.
    p.status = "Place your finger on the fingerprint reader";
    try std.testing.expect(!p.canSubmit());
    p.prompt = "Password: ";
    try std.testing.expect(p.canSubmit());
    p.checking = true;
    try std.testing.expect(!p.canSubmit());
}

test "the window says what to type: a password in words, another prompt as PAM gave it" {
    var lib = try toolkit.font.Library.init(gpa, .{});
    defer lib.deinit();
    var p = try Panel.init(&lib, .{});
    defer p.deinit();
    p.prompt = "Password: ";
    try std.testing.expectEqualStrings("Enter your password to allow this.", p.hint());
    try std.testing.expectEqualStrings("Password", p.promptText());
    p.prompt = "Verification code: ";
    try std.testing.expectEqualStrings("Verification code", p.hint());
    // While a finger is wanted, its instruction, and no field.
    p.prompt = null;
    p.touch = "Place your right index finger on the fingerprint reader";
    try std.testing.expectEqualStrings(p.touch.?, p.hint());
    try std.testing.expect(!p.showsField());
}
