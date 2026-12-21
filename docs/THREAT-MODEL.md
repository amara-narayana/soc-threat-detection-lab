# Threat model

Scope: the local Rust platform (collector → ECS buffer → detector →
alerts file → `socctl`). Elasticsearch/Kibana are not yet integrated.

## Assets

- Integrity/availability of the event buffer, checkpoint, detector
  state, and alerts file under `data/` (mode `0600`).
- Confidentiality of recorded authentication metadata (usernames,
  source IPs, sudo commands, journal originals).
- Correctness of detection windows and suppression state.

## Trust boundaries

- **journald → collector:** journal contents are produced by trusted
  system services but individual lines are untrusted input: malformed
  JSON is counted and skipped, oversized lines (> `max_line_bytes`)
  are skipped, normalization rejects records without timestamp/message.
- **Buffer file → detector:** the detector only advances its offset
  past complete newline-terminated records; partial writes (collector
  mid-append) are retried, never consumed. Malformed lines are skipped
  and counted. Rotation/replacement is detected by inode + head
  fingerprint, not size alone.
- **State/checkpoint files:** corrupt JSON/cursor is surfaced (error
  log; detector state moved to `state.json.corrupt`) and recovered
  from a safe default instead of crashing or silently trusting it.
- **Cooperating local processes:** collector, detector, and `socctl`
  transitions serialize through advisory file locks (single instance,
  shared alerts lock). Stale locks from dead PIDs are stolen.

## Out of scope / residual risk

- A malicious process running **as the same user** can read or tamper
  with `data/` regardless of locks/permissions; the locks and `0600`
  mode protect against accidents and other users, not against the
  account owner. Host compromise is out of scope.
- Alerts are indicators, not proof of compromise. Correlate with host
  evidence before concluding intrusion (see `docs/DETECTIONS.md`).
- The future remote-SIEM boundary (TLS, API keys from environment,
  retry/backoff) is designed-for but not yet implemented.
