# waystep-polkit-agent

`waystep-polkit-agent` is WayStep's polkit authentication agent. When a
program in your session asks for something polkit only allows after you
authenticate, such as mounting a disk, changing a network connection,
enrolling a fingerprint or running `pkexec`, it opens a window that says
what needs authorising and asks for your finger or your password, drawn
with WayStep's toolkit in the same look as its panels. With
`pam_waystep_sudo`, `sudo` asks in the same window (see
[sudo in a window](#sudo-in-a-window)).

The window is laid out as macOS lays out its authorisation and Touch ID
prompts: a fingerprint at the top while a finger is wanted (a padlock
when only the password is), what needs authorising in bold, who is
authenticating, one line saying what to do, such as "Enter your password
to allow this.", the password field, and Authenticate above Cancel.

It opens in the middle of the display the pointer is on, over every
window, fullscreen ones included, and has the keyboard until it is
answered or dismissed. It cannot be moved aside. This uses wlr-layer-shell;
on a compositor without it, the agent opens an ordinary window.

Without an agent those requests fail at once, with errors such as
"Not Authorized" or "Request dismissed".

## How it works

The agent registers with polkitd for your graphical session. For each
request it starts polkit's own helper, `polkit-agent-helper-1`, which runs
the `polkit-1` PAM service (`/etc/pam.d/polkit-1`) and tells polkitd the
result itself; the agent only shows PAM's prompts and messages and passes
on what you type. A wrong password asks again; Cancel, Escape or closing
the window dismisses the request. Requests that arrive while one is open
wait their turn.

PAM asks one thing at a time, so the password field is enabled only while
PAM is waiting for an answer. Actions that need an administrator offer the
identities polkit allows; with more than one, a pop-up chooses between
them.

## Fingerprints and Touch ID

With `pam_fprintd` in `/etc/pam.d/polkit-1` (Aurora puts it first, as
`-auth sufficient pam_fprintd.so`), a request scans for a finger before it
asks for the password. While the scan runs, the window shows the
fingerprint and fprintd's instruction, such as "Place your right index
finger on the fingerprint reader", and no password field. A finger that
does not match shows "Failed to match fingerprint" under it while the
next try waits. When fprintd gives up (after 30 seconds or three tries by
default) the password field appears under "Enter your password to allow
this.", with the reason, such as "Verification timed out", below it, and
the fingerprint stays at the top.

Aurora's fprintd also says when Touch ID will not take a finger until the
password is typed: "Too many failed fingerprint attempts. Use your
password.", "Your password is required to enable Touch ID." after a
restart, and "Your password is required to use Touch ID." These show
plainly under the password field, with the fingerprint at the top, rather
than as errors, and the password then re-arms Touch ID.

### Use Password

Aurora's fprintd can let an agent stop the scan, so that the password can
be typed at once. When it is set up, a **Use Password** button shows while
the scan runs. It needs three changes as root, all opt-in:

```sh
# polkit's helper through its socket, so pam_fprintd can identify the agent
systemctl enable --now polkit-agent-helper.socket
# the system-bus policy that lets the agent offer the switch
install -m 644 data/waystep-polkit-agent.conf /usr/share/dbus-1/system.d/
# the PAM option, on the existing pam_fprintd line only
sed -i 's/^\(-\?auth[[:space:]]\+sufficient[[:space:]]\+pam_fprintd\.so\)/\1 polkit-password-switch/' /etc/pam.d/polkit-1
```

**Through the socket, Cancel counts as a failed login.** polkit's
socket-activated helper is a root service the agent cannot stop, so
dismissing a password prompt closes its connection, PAM's conversation
fails, and `pam_faillock` in `system-auth` counts it: three cancelled
prompts in 15 minutes lock the account everywhere. This is so for any
agent, not this one alone. Through the setuid helper (the socket
disabled, polkit's default here) the agent stops the helper instead and
nothing is counted, but there is then no Use Password.

Then restart the agent (`systemctl --user restart
waystep-polkit-agent.service`). It logs "owns
net.reactivated.Fprint.PasswordSwitch.Agent.p…" once the policy allows
the name. The name alone grants nothing: pam_fprintd sends the token that
stops a scan only to the process that is also the peer of polkit's helper
socket. Remove the PAM option before switching to an agent that does not
support it; another agent simply never gets the token. Without any of the
three, nothing changes and no button shows.

polkitd allows one agent per session. If another desktop's agent already
serves the session, `waystep-polkit-agent` logs that and exits 0.

## sudo in a window

`pam_waystep_sudo` makes `sudo` in a terminal ask in this agent's window,
as macOS's sudo asks for Touch ID in a window. The module asks polkitd
whether the sudo process may run `org.waystep.sudo`, which needs your own
password in an active local session; polkitd hands that to the agent,
whose window shows what sudo will run, such as "Authentication is needed
to run “sudo emerge --sync”", and takes a finger or the password through
the `polkit-1` PAM stack, as for any other request.

It only opens a window when one can be answered. Over ssh, on a text
console, with no agent in the session, or when polkitd is not running, it
steps aside and sudo asks in the terminal as before. So does Cancel in the
window, as cancelling Touch ID does on macOS, and sudo's later tries.
`sudo -n`, `sudo -S` and `sudo -A` never open a window, and it never
authenticates root.

`zig build install` puts the module in `PREFIX/lib/security` (`-Dpamdir`
changes that) and the action in `PREFIX/share/polkit-1/actions`. To use
it, as root:

```sh
# the polkit action, where polkitd reads actions
install -m 644 data/org.waystep.sudo.policy /usr/share/polkit-1/actions/
# the module, where PAM reads modules (Gentoo: /lib64/security)
install -m 755 zig-out/lib/security/pam_waystep_sudo.so /lib64/security/
# first in sudo's auth stack, before pam_fprintd; "-auth" skips it if
# the module is ever removed
sed -i '0,/^-\?auth/s//-auth      sufficient   pam_waystep_sudo.so\n&/' /etc/pam.d/sudo
```

Keep a root shell open while you try it. The window's password counts
towards `pam_faillock` as sudo's own does, through `system-auth` in the
`polkit-1` stack.

## Using it

`zig build install` puts a systemd user unit in
`PREFIX/share/systemd/user/waystep-polkit-agent.service`. WayStep starts
`waystep-session.target` when it runs on real hardware, so enable the
agent once and it starts with every WayStep session:

```sh
systemctl --user enable waystep-polkit-agent.service
```

It finds the session to serve from `$XDG_SESSION_ID`, or else asks logind
for your graphical session, so it also works started from WayStep's
`autostart` script on systems without a systemd user manager:

```sh
waystep-polkit-agent &
```

| Option | What it does |
| --- | --- |
| `-v`, `--version` | Prints the version |
| `-h`, `--help` | Prints the options |

## Building

It builds against [wstk](https://github.com/iainh/wstk), the WayStep
Toolkit, which `zig build` fetches at the version `build.zig.zon` pins
(`zig build --fork=../wstk` uses a checkout instead). Beyond wstk's
requirements it needs polkit's agent library, `polkit-agent-1`, which
brings GLib and GIO; GLib's main loop runs inside the toolkit's.
`pam_waystep_sudo` needs `libsystemd` (sd-bus) and PAM's headers.

```sh
zig build -Doptimize=ReleaseSafe --prefix /usr/local install
```

## Testing

`zig build test` runs the unit tests. `scripts/agent-test.sh` runs the
agent in a headless WayStep against a fake polkitd and a fake
`polkit-agent-helper-1` that answers by scenario without PAM: a wrong then
a right password, Escape, a fingerprint scan stopped with Use Password, a
scan that times out, a failed match, Aurora's Touch ID reason, a lockout
that must wait for Try Again rather than retry, queued requests, polkit
cancelling one, a second agent, and `pam_waystep_sudo` opening the
window for sudo, stepping aside on Cancel, and staying out of `sudo -n`
and root's way. It runs in a user and mount namespace
where the real system bus and polkit's helper socket are hidden and the
fake helper is mounted over the real one, so it never reaches the real
polkitd, PAM, `pam_faillock` or the fingerprint reader, and checks that
before it starts. It needs `unshare`, `dbus-run-session`, `gdbus`, Python
3 with PyGObject, a C compiler (`cc`) with Linux-PAM 1.4 or newer, and
WayStep built in `../waystep/zig-out`. The real
password and a real finger can only be checked by hand.
