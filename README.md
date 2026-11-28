# fero-core

*Secure connections. Forged in Rust.*

Shared core library used by [FeroShell](https://github.com/jkobierczynski/feroshell)
(cross-platform) and [FeroSSH](https://github.com/jkobierczynski/FeroSSH)
(Windows, Win32, AppContainer).

> **Status:** phase 0 (project setup). No API yet.

## Planned modules

| Module     | Purpose                                                    |
|------------|------------------------------------------------------------|
| `ssh`      | russh-based connections, auth, channels, port forwarding   |
| `sftp`     | russh-sftp, transfers with resume and progress             |
| `term`     | VT parsing and screen grid (alacritty_terminal)            |
| `tmux`     | tmux control-mode client                                   |
| `hostkeys` | `known_hosts` handling, strict verification                |
| `config`   | session/profile model (serde)                              |
| `traits`   | storage, secrets, agent, connector and clock abstractions  |

## Hard requirements

`fero-core` must remain usable from FeroSSH inside a **Windows AppContainer**:

1. No UI dependencies and no dependency on any GUI toolkit.
2. No hard-coded filesystem paths. Config, `known_hosts`, keys and logs go
   through traits implemented by the application.
3. No spawning of processes or external binaries.
4. SSH agent access only through an abstraction; implementations live in the
   application, not in the core.
5. Networking only through a caller-provided connector trait.
6. Pure-Rust crypto backend; no C or C++ build dependencies without approval.
7. No `unsafe` without a written justification in the code and the PR.

Any PR that touches this repository must explain how it affects FeroSSH.

## Supported platforms

Windows 10 22H2+, macOS 13+, Ubuntu 22.04+ (plus FeroSSH's AppContainer).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
