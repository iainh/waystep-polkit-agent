# waystep-polkit-agent

`waystep-polkit-agent` is WayStep's polkit authentication agent. When a
program in your session asks for something polkit only allows after you
authenticate, such as mounting a disk, changing a network connection,
enrolling a fingerprint or running `pkexec`, it opens a window that says
what needs authorising and asks for your password, drawn with WayStep's
toolkit in the same look as its panels.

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
PAM is waiting for an answer. A fingerprint module such as `pam_fprintd`
first shows its message ("Place your finger on the fingerprint reader")
with the field disabled, and the password prompt follows if the finger is
not accepted. Actions that need an administrator offer the identities
polkit allows; with more than one, a pop-up chooses between them.

polkitd allows one agent per session. If another desktop's agent already
serves the session, `waystep-polkit-agent` logs that and exits 0.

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

```sh
zig build -Doptimize=ReleaseSafe --prefix /usr/local install
```

## Testing

`zig build test` runs the unit tests. `scripts/agent-test.sh` runs the
agent in a headless WayStep against the system's polkitd: it registers
for your graphical session, opens requests with `pkcheck`, types into the
window and dismisses it with Escape, checks that polkit cancelling a
request closes it and shows the next, and that a second agent leaves the
first alone. It needs a logged-in graphical session with no other agent,
and WayStep built in `../waystep/zig-out`. It never answers a password
prompt, since wrong answers count towards `pam_faillock`'s lockout; the
right password can only be checked by hand.
