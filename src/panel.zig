//! The authentication window's contents: what needs authenticating, who
//! to authenticate as, PAM's prompt and a field for the answer, a status
//! line for PAM's messages, and Cancel and Authenticate, drawn with
//! WayStep's toolkit widgets.
//!
//! PAM asks one thing at a time, so the field is enabled only while a
//! prompt is waiting. A fingerprint module (pam_fprintd) first sends a
//! message, "Place your finger on the reader", and waits with no prompt;
//! the status line shows that, and the password prompt follows if the
//! finger is not accepted.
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

const pad = 16;
const field_id = Id.of("answer", 0);
const identity_id = Id.of("identity", 0);
const cancel_id = Id.of("cancel", 0);
const ok_id = Id.of("authenticate", 0);
const switch_id = Id.of("use-password", 0);

pub const Panel = struct {
    ui: ui.Context,
    field: ui.TextField,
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
    /// finger on the fingerprint reader", shown in the prompt's place
    /// while it scans and no prompt waits.
    touch: ?[]const u8 = null,
    /// Drawn beside `touch`: the icon theme's fingerprint.
    touch_icon: ?*raster.Image = null,
    /// The scan can be stopped for the password (Use Password).
    can_switch: bool = false,
    /// PAM's last message, or why the last try failed.
    status: []const u8 = "",
    status_is_error: bool = false,
    /// An answer is being checked.
    checking: bool = false,
    /// PAM refused without asking anything: Try Again starts over.
    stopped: bool = false,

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

    fn width(p: *const Panel) i32 {
        // 440 at the 20-pixel row dialogs were drawn for.
        return @divTrunc(440 * p.ui.theme.metrics.row_height, 20);
    }

    /// The prompt's label: PAM's own, such as "Password: ", trimmed.
    fn promptLabel(p: *const Panel) []const u8 {
        const s = std.mem.trim(u8, p.prompt orelse "Password:", " ");
        return if (s.len > 0) s else "Password:";
    }

    const Places = struct {
        message_h: i32,
        identity_y: i32,
        field: Rect,
        status_y: i32,
        action_y: i32,
        buttons_y: i32,
        h: i32,
    };

    fn places(p: *const Panel) Places {
        const t = &p.ui.theme;
        const m = t.metrics;
        const w = p.width();
        var y: i32 = pad + @as(i32, @intCast(t.title.height)) + 8;
        const message_h = p.ui.wrapHeight(null, w - 2 * pad, p.message);
        y += message_h + 12;
        const identity_y = y;
        y += m.field_height + 8;
        const lw = p.ui.textWidth(null, p.promptLabel()) + 8;
        const field: Rect = .{ .x = pad + lw, .y = y, .w = w - 2 * pad - lw, .h = m.field_height };
        y += m.field_height + 8;
        const status_y = y;
        // Two lines: fprintd's messages can be long.
        y += 2 * m.line_height + 8;
        const action_y = y;
        y += m.small_height + 12;
        return .{ .message_h = message_h, .identity_y = identity_y, .field = field, .status_y = status_y, .action_y = action_y, .buttons_y = y, .h = y + m.button_height + pad };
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
    /// the prompt.
    pub fn scanning(p: *const Panel) bool {
        return p.prompt == null and p.touch != null;
    }

    pub const Action = union(enum) { none, submit, cancel, use_password, retry, identity: usize, place_cursor: usize };

    /// One pass of the immediate-mode widgets: handles the pass's pointer
    /// event (the caller handles keys) and paints when painting.
    pub fn pass(p: *Panel) Action {
        const u = &p.ui;
        const t = &u.theme;
        const m = t.metrics;
        const pal = &t.palette;
        var action: Action = .none;
        const w = p.width();
        const at = p.places();
        u.fill(.{ .w = w, .h = at.h }, pal.gray);

        u.text(t.title, pad, pad, pal.black, "Authentication Required");
        const y0 = pad + @as(i32, @intCast(t.title.height)) + 8;
        u.label(.{ .x = pad - 4, .y = y0, .w = w - 2 * pad + 8, .h = at.message_h }, p.message, .{ .wrap = true });

        // Who: a pop-up when there is a choice.
        const who = "Authenticate as";
        if (p.names.len > 1) {
            const lw = u.textWidth(null, who) + 8;
            u.label(.{ .x = pad - 4, .y = at.identity_y, .w = lw, .h = m.field_height }, who, .{});
            var sel = p.selected;
            const r: Rect = .{ .x = pad + lw, .y = at.identity_y, .w = w - 2 * pad - lw, .h = m.field_height };
            if (u.popUp(identity_id, r, &sel, .{ .items = p.names, .enabled = !p.checking }) catch false) action = .{ .identity = sel };
        } else if (p.names.len == 1) {
            var buf: [256]u8 = undefined;
            const s = std.fmt.bufPrint(&buf, "{s} {s}", .{ who, p.names[0] }) catch who;
            u.label(.{ .x = pad - 4, .y = at.identity_y, .w = w - 2 * pad + 8, .h = m.field_height }, s, .{});
        }

        const enabled = p.canSubmit();
        if (p.scanning()) {
            // The fingerprint's instruction in the prompt's place.
            const sz = m.field_height;
            var x: i32 = pad;
            if (p.touch_icon) |img| {
                u.image(img, .{ .x = x, .y = at.field.y, .w = sz, .h = sz });
                x += sz + 8;
            }
            u.label(.{ .x = x - 4, .y = at.field.y, .w = w - pad - x + 8, .h = sz }, p.touch.?, .{});
            u.focus = null;
        } else if (enabled) {
            u.label(.{ .x = pad - 4, .y = at.field.y, .w = at.field.x - pad, .h = m.field_height }, p.promptLabel(), .{});
            // The field has the keyboard whenever it takes an answer; a
            // click in it moves the cursor.
            u.focus = field_id;
            const before = p.field.cursor;
            _ = u.textField(field_id, &p.field, at.field, .{}) catch {};
            if (p.field.cursor != before or p.field.anchor != p.field.cursor) action = .{ .place_cursor = p.field.cursor };
        } else {
            u.focus = null;
            u.label(.{ .x = pad - 4, .y = at.field.y, .w = at.field.x - pad, .h = m.field_height }, p.promptLabel(), .{ .color = pal.disabled });
            if (u.painting()) {
                u.fill(at.field, pal.gray);
                u.canvas().outline(at.field, pal.shade);
            }
        }

        const status = if (p.checking and p.status.len == 0) "Checking\u{2026}" else p.status;
        const red: ui.Color = .{ .r = 0xb0, .g = 0x10, .b = 0x10 };
        u.label(.{ .x = pad - 4, .y = at.status_y, .w = w - 2 * pad + 8, .h = 2 * m.line_height }, status, .{ .wrap = true, .color = if (p.status_is_error) red else pal.black });
        u.text(t.small, pad, at.action_y, pal.dark_gray, p.action_id);

        const bh = m.button_height;
        const ok_w = u.buttonWidth("Authenticate", 84);
        const cancel_w = u.buttonWidth("Cancel", 84);
        const ok_r: Rect = .{ .x = w - pad - ok_w, .y = at.buttons_y, .w = ok_w, .h = bh };
        if (p.stopped) {
            if (u.button(ok_id, ok_r, "Try Again", .{})) action = .retry;
        } else if (u.button(ok_id, ok_r, "Authenticate", .{ .enabled = enabled })) action = .submit;
        if (u.button(cancel_id, .{ .x = ok_r.x - 8 - cancel_w, .y = at.buttons_y, .w = cancel_w, .h = bh }, "Cancel", .{})) action = .cancel;
        if (p.scanning() and p.can_switch) {
            const sw = u.buttonWidth("Use Password", 84);
            if (u.button(switch_id, .{ .x = pad, .y = at.buttons_y, .w = sw, .h = bh }, "Use Password", .{})) action = .use_password;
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
