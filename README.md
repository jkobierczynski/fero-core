# fero-core

*Secure connections. Forged in Rust.*

Shared core library used by [FeroShell](https://github.com/jkobierczynski/FeroShell)
(cross-platform) and [FeroSSH](https://github.com/jkobierczynski/FeroSSH)
(Windows, Win32, AppContainer).

> **Status:** phase 8. SSH connections, authentication, host key
> verification, PTY/exec channels, the terminal grid, SFTP, tmux control
> mode, jump hosts, port forwarding and `~/.ssh/config` hosts work. Pre-release: the API will still change.

## Modules

| Module     | Purpose                                                    | Status  |
|------------|------------------------------------------------------------|---------|
| `ssh`      | russh-based connections, auth, channels; tunnels (`direct-tcpip`), jump hosts (`Session::connect_via`) and remote forwards (`tcpip-forward`) | phase 1, 6, 7 |
| `hostkeys` | `known_hosts` handling, strict verification                | phase 1 |
| `term`     | VT parsing and screen grid (alacritty_terminal)            | phase 1 |
| `traits`   | storage, secrets, network connector and agent abstractions | phase 1, 3 |
| `sanitize` | cleaning untrusted server strings for display              | phase 1 |
| `sftp`     | russh-sftp: browsing, transfers with progress and resume  | phase 4 |
| `tmux`     | tmux control mode (`tmux -CC`, tmux 3.0+): windows, layouts, panes | phase 5 |
| `config`   | session/profile model (serde), jump host routes             | phase 3, 6 |
| `forward`  | port forward model, SOCKS 4/5 handshake, stream copying    | phase 7 |
| `ssh_config` | OpenSSH `ssh_config` (Host, Match, Include, ProxyJump, forwards) as profiles; ported from FeroSSH | phase 8 |


## Security defaults

- Key exchange: `mlkem768x25519-sha256` (post-quantum hybrid),
  `curve25519-sha256`. Strict KEX (Terrapin countermeasure) is always on.
- Host keys: ed25519, ECDSA. Ciphers: chacha20-poly1305, AES-256/128-GCM.
- RSA is off. A profile can opt in to `rsa-sha2-512`/`rsa-sha2-256` for
  older servers (`AlgorithmPolicy::with_rsa_sha2`). `ssh-rsa` (SHA-1), CBC,
  CTR, Diffie-Hellman groups and compression are never offered.
- Host keys: unknown keys go to the application's `HostKeyPolicy` with
  their SHA-256 fingerprint. A changed key (any recorded key for the host
  that does not match, including other key types) or an `@revoked` key
  blocks the connection; the core offers no way around it.
- New `known_hosts` entries are hashed by default.
- Server strings (banner, keyboard-interactive prompts, titles) are stripped
  of control and bidi characters before they reach the UI. OSC 52 clipboard
  writes are off by default; clipboard reads are never answered.
- Crypto backend: ring (via russh, `default-features = false`,
  `features = ["ring", "rsa"]`, same as FeroSSH). `cargo deny` bans
  aws-lc and OpenSSL crates.

## Example

`examples/headless.rs` connects, runs a command in a PTY and prints the
rendered screen grid:

```sh
cargo run --example headless -- --host example.com --user me --agent \
    --known-hosts ./known_hosts --command "uname -a"
```

`scripts/run-example.sh` does the same against a throw-away, unprivileged
local `sshd` (used in CI).

## Tests

```sh
cargo test --workspace
```

- Unit tests for `known_hosts` parsing (plain, hashed, wildcards,
  negation, `@revoked`), algorithm policy, sanitising and the terminal.
- `tests/openssh.rs` starts an unprivileged OpenSSH `sshd` on a free port
  (the system one on Linux/macOS, Git for Windows' on Windows) and tests key
  and agent auth, host key accept/reject/changed/revoked, PTY shell with
  window change, exec, colours in the grid, and the RSA opt-in. Without an
  `sshd` these tests are skipped; `FERO_REQUIRE_SSHD=1` (set in CI) makes
  that a failure. `FERO_TEST_SSHD` points at a specific `sshd`.
- `tests/auth_methods.rs` tests password and keyboard-interactive auth
  against an in-process russh server, since an unprivileged `sshd` cannot
  check passwords.

Test code spawns `sshd`, `ssh-keygen`, `ssh-agent` and `ssh-add`; the
library itself never spawns processes.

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
