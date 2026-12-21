/* pam_waystep_sudo: asks for sudo's authentication in a window, as macOS
 * does for sudo with Touch ID.
 *
 * Placed first in /etc/pam.d/sudo as
 *
 *     -auth  sufficient  pam_waystep_sudo.so
 *
 * it asks polkitd whether the sudo process may run the action
 * org.waystep.sudo, which needs the user's own password (auth_self) in an
 * active local session. polkitd hands that to the session's
 * authentication agent, waystep-polkit-agent, whose window takes a finger
 * or the password through the polkit-1 PAM stack, and answers. A yes
 * authenticates sudo. Anything else, including Cancel in the window, no
 * agent in the session (a text console), a remote session (ssh), or
 * polkitd not running, returns PAM_IGNORE, so the rest of the stack asks
 * in the terminal as before. It never asks twice in one sudo.
 *
 * It stays out of the way of sudo -n, -S and -A, which must not open a
 * window, and never authenticates root, whom polkit treats as always
 * authorised.
 *
 * sudo runs it as root with the user's environment, so it talks to the
 * system bus at its fixed address, never one the environment names, and
 * uses sd-bus, which starts no threads in sudo. */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <systemd/sd-bus.h>
#include <syslog.h>

#define EXPORT __attribute__((visibility("default")))

static const char bus_address[] = "unix:path=/run/dbus/system_bus_socket";
static const char action_id[] = "org.waystep.sudo";
static const char tried_key[] = "pam_waystep_sudo.tried";
/* How long the window may wait for an answer: sudo's own default
 * passwd_timeout. */
static const uint64_t answer_usec = 5ULL * 60 * 1000000;

enum { allow_user_interaction = 1 << 0, always_check = 1 << 1 };

/* Whether the long option `arg` (after "--", up to any "=") can be one of
 * `names`, as getopt_long takes any unambiguous prefix. */
static bool long_is(const char *arg, const char *const *names)
{
	size_t n = strcspn(arg, "=");
	if (n == 0)
		return false;
	for (; *names; names++)
		if (strncmp(arg, *names, n) == 0)
			return true;
	return false;
}

/* Whether sudo's arguments (argv[1] on, NUL-separated) ask for no
 * window: -n (non-interactive), -S (password from stdin) or -A (askpass).
 * Options stop at the first argument that is not one, as sudo's "+"
 * option string has them stop. When in doubt, it says yes. */
bool wants_no_window(const char *args, size_t len)
{
	static const char *const none[] = { "non-interactive", "stdin", "askpass", NULL };
	/* Long options that take the next argument when not given "=". */
	static const char *const with_arg[] = {
		"other-user", "auth-type", "close-from", "login-class", "chdir", "group", "host",
		"prompt", "chroot", "role", "command-timeout", "type", "user", NULL,
	};
	const char *end = args + len;
	const char *a = args;
	while (a < end) {
		const char *next = a + strnlen(a, (size_t)(end - a)) + 1;
		if (a[0] != '-' || a[1] == '\0')
			return false; /* the command */
		if (strcmp(a, "--") == 0)
			return false;
		if (a[1] == '-') {
			if (long_is(a + 2, none))
				return true;
			if (!strchr(a, '=') && long_is(a + 2, with_arg))
				next = next < end ? next + strnlen(next, (size_t)(end - next)) + 1 : next;
		} else {
			for (const char *c = a + 1; *c; c++) {
				if (strchr("nSA", *c))
					return true;
				if (strchr("aCcDgpRrTtUu", *c)) {
					/* Its argument is the rest, or the next one. */
					if (c[1] == '\0' && next < end)
						next += strnlen(next, (size_t)(end - next)) + 1;
					break;
				}
				if (*c == 'h') /* -h[host]: the rest is the host */
					break;
			}
		}
		a = next;
	}
	return false;
}

/* The command line, `args` joined with spaces into `out`: control
 * characters shown as "?", and the end cut with "..." when it is long. */
void command_text(char *out, size_t size, const char *args, size_t len)
{
	size_t o = 0;
	bool cut = false;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)args[i];
		if (ch == '\0')
			ch = i + 1 < len ? ' ' : '\0';
		else if (ch < 0x20 || ch == 0x7f)
			ch = '?';
		if (ch == '\0')
			break;
		if (o + 1 >= size) {
			cut = true;
			break;
		}
		out[o++] = (char)ch;
	}
	out[o] = '\0';
	if (cut && size > 4)
		memcpy(out + size - 4, "...", 4);
}

static ssize_t read_cmdline(char *buf, size_t size)
{
	int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	size_t n = 0;
	while (n < size) {
		ssize_t r = read(fd, buf + n, size - n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		n += (size_t)r;
	}
	close(fd);
	return (ssize_t)n;
}

/* Asks polkitd. Returns 1 when authorised, 0 when not, -1 on an error. */
static int check(pam_handle_t *pamh, uid_t uid, const char *command)
{
	sd_bus *bus = NULL;
	sd_bus_message *m = NULL, *reply = NULL;
	sd_bus_error err = SD_BUS_ERROR_NULL;
	int ret = -1;
	char cancel_id[64];
	snprintf(cancel_id, sizeof cancel_id, "pam_waystep_sudo-%d", (int)getpid());

	int r = sd_bus_new(&bus);
	if (r >= 0)
		r = sd_bus_set_address(bus, bus_address);
	if (r >= 0)
		r = sd_bus_set_bus_client(bus, 1);
	if (r >= 0)
		r = sd_bus_start(bus);
	if (r < 0) {
		pam_syslog(pamh, LOG_DEBUG, "cannot reach the system bus: %s", strerror(-r));
		goto out;
	}
	/* The subject is this sudo process, as the user: polkitd finds its
	 * session, and the start time itself. */
	r = sd_bus_message_new_method_call(bus, &m, "org.freedesktop.PolicyKit1",
					   "/org/freedesktop/PolicyKit1/Authority",
					   "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization");
	if (r >= 0)
		r = sd_bus_message_append(m, "(sa{sv})sa{ss}us", "unix-process", 3,
					  "pid", "u", (uint32_t)getpid(),
					  "start-time", "t", (uint64_t)0,
					  "uid", "i", (int32_t)uid,
					  action_id, 1, "command", command,
					  (uint32_t)(allow_user_interaction | always_check), cancel_id);
	if (r < 0)
		goto out;
	r = sd_bus_call(bus, m, answer_usec, &err, &reply);
	if (r < 0) {
		pam_syslog(pamh, LOG_DEBUG, "polkit: %s", err.message ? err.message : strerror(-r));
		/* Close the window if it is still open, as on a timeout. */
		sd_bus_call_method(bus, "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
				   "org.freedesktop.PolicyKit1.Authority", "CancelCheckAuthorization",
				   NULL, NULL, "s", cancel_id);
		goto out;
	}
	int authorized = 0, challenge = 0;
	r = sd_bus_message_enter_container(reply, 'r', "bba{ss}");
	if (r >= 0)
		r = sd_bus_message_read(reply, "bb", &authorized, &challenge);
	if (r < 0)
		goto out;
	ret = authorized ? 1 : 0;
out:
	sd_bus_error_free(&err);
	sd_bus_message_unref(reply);
	sd_bus_message_unref(m);
	sd_bus_flush_close_unref(bus);
	return ret;
}

EXPORT int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	(void)argc;
	(void)argv;
	/* Once per sudo: after Cancel or a failure, sudo's retries are the
	 * terminal's. */
	const void *tried = NULL;
	if (pam_get_data(pamh, tried_key, &tried) == PAM_SUCCESS)
		return PAM_IGNORE;
	pam_set_data(pamh, tried_key, (void *)1, NULL);

	const char *user = NULL;
	if (pam_get_item(pamh, PAM_USER, (const void **)&user) != PAM_SUCCESS || user == NULL)
		return PAM_IGNORE;
	struct passwd pwbuf, *pw = NULL;
	char buf[4096];
	if (getpwnam_r(user, &pwbuf, buf, sizeof buf, &pw) != 0 || pw == NULL || pw->pw_uid == 0)
		return PAM_IGNORE;

	char args[4096];
	ssize_t n = read_cmdline(args, sizeof args);
	if (n <= 0)
		return PAM_IGNORE;
	size_t len = (size_t)n;
	size_t first = strnlen(args, len) + 1;
	/* A command line longer than the buffer may hide -n: no window. */
	if (len == sizeof args || (first < len && wants_no_window(args + first, len - first)))
		return PAM_IGNORE;
	/* sudo's name without its directory, then its arguments. */
	const char *base = memrchr(args, '/', first - 1);
	base = base ? base + 1 : args;
	char command[160];
	command_text(command, sizeof command, base, len - (size_t)(base - args));

	return check(pamh, pw->pw_uid, command) == 1 ? PAM_SUCCESS : PAM_IGNORE;
}

EXPORT int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_IGNORE;
}
