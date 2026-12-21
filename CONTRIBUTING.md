# Contributing

## Prerequisites

- Linux with `systemd-journald` (`journalctl` on PATH) for running the
  collector; unit tests do not need journal access.
- Rust stable (see `rust-toolchain.toml`; code requires ≥ 1.87 features).
  A user-local rustup install is sufficient — no root needed.

## Build and verify (must pass before submitting)

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

CI (`.github/workflows/ci.yml`) runs the same commands plus `cargo audit`
on every push and pull request.

## Rules for changes

- Custom application code is Rust only. No Python collectors/detectors.
- Never commit credentials, API keys, private keys/certs, real machine-ids,
  or unredacted sensitive logs. Local telemetry lives in `data/` (git-ignored).
- Synthetic test events belong in isolated test copies (`/tmp`, fixtures
  under `crates/*/tests/fixtures/`), never in the production buffer, and
  must be labelled as synthetic.
- Do not enable system services, change firewall/audit/SSH policy, or
  install system packages as part of a code change — those are operator
  decisions (see `scripts/install-sensors.sh`).
- New detections need: rule ID, MITRE mapping, positive + negative tests,
  and false-positive notes (see `docs/DETECTIONS.md`).
- Use meaningful commits, e.g. `feat(detection): …`, `fix(buffer): …`.
