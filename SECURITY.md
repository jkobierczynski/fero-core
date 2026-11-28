# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report vulnerabilities privately through GitHub:
**Security → Report a vulnerability** on the fero-core repository
(GitHub private vulnerability reporting). Include a description, affected
version or commit, and steps to reproduce if you have them.

You should receive an acknowledgement within a few days. Fixes are developed
privately and disclosed once a release is available.

## Supported versions

fero-core is pre-release. Only the latest commit on `main` receives security fixes.

## Security design

- Modern cryptography only; legacy algorithms (ssh-rsa/SHA-1, CBC, DH group1)
  are off by default.
- Strict host key verification: unknown keys require confirmation of the
  fingerprint; changed keys block the connection.
- No stored passwords; secrets go to the OS keychain and are zeroised after use
  where practical.
- Terminal output and server-provided strings are treated as untrusted.
- Dependencies are checked in CI with `cargo audit` and `cargo deny`.
- No telemetry.
