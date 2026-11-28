# Contributing to fero-core

## Workflow

- `main` is protected. Work on a branch (`hermes/<topic>` for the Hermes agent,
  any descriptive name otherwise) and open a pull request.
- Keep commits small, with clear messages (`area: what changed`).
- Every PR description states **what** changed, **why**, **how it was tested**, and **what it means for FeroSSH**.
  Read the hard requirements in the README before changing anything.

## Before you push

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit --deny warnings
cargo deny --locked check
```

CI runs the same checks on Linux (Ubuntu latest and 22.04), macOS and Windows.

## Rules

- **Licence:** contributions are accepted under the Apache License 2.0.
  Every Rust source file starts with:

  ```rust
  // SPDX-License-Identifier: Apache-2.0
  ```

- **Dependencies:** keep the count low. Justify every new crate in its PR
  (what it does, why it is needed, maintenance status, licence). Ask first for
  anything that needs a C/C++ toolchain or pulls in a large tree.
  Allowed licences are listed in `deny.toml`; no GPL, LGPL or AGPL.
- **`unsafe`:** denied workspace-wide. If it is truly needed, add a local
  `#[allow(unsafe_code)]` with a `// SAFETY:` comment explaining why it is
  sound, and explain it in the PR.
- **No telemetry** of any kind.
