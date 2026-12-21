# Changelog

Format follows Keep a Changelog loosely; versions are pre-1.0.

## [Unreleased]

### Added
- Detection rules: SSH success-after-failures (T1078), password spray
  (T1110), sensitive sudo commands (T1548), off-hours SSH success (T1078/1110).
- Collector supervision (journalctl restart with bounded backoff),
  exclusive single-instance locks (collector/detector), shared alerts
  lock for `socctl` transitions vs detector appends.
- Buffer rotation (`max_buffer_bytes`, one `.1` generation), `0600`
  permissions on buffer/checkpoint/alerts/state files.
- Visible corruption recovery for detector state (`state.json.corrupt`
  backup) and journal checkpoint (validated cursor format).
- Detector partial-line safety and rotation detection (inode + head
  fingerprint).
- GitHub Actions CI (fmt/check/clippy `-D warnings`/test/release +
  cargo audit), Dependabot, MIT LICENSE, CONTRIBUTING/SECURITY docs,
  sanitized journal fixtures with integration tests.

## [0.1.0] - 2026-12-21

### Added
- Rust workspace: journald authentication collector → ECS normalization
  → durable NDJSON buffer with checkpointing (`soc-collector`).
- Detection engine over the buffer (SSH brute force T1110, sudo failure
  burst + non-allowlisted sudo T1548, cross-host auth T1021) with
  suppression and persisted state (`soc-detect`).
- Alert lifecycle ack/resolve/reopen with append-only history (`socctl`).
- Phase Zero environment report and detection documentation.
