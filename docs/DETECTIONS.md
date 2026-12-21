# Detections

Implemented in `soc-detection` (`soc-detect`), evaluated as a stream over
the collector's normalized ECS buffer (`data/buffer/auth-events.ndjson`).
Configuration: `config/detection.toml` (`socctl rules list|validate`).
Fired alerts append to `data/alerts/alerts.ndjson` (`socctl alerts list|show`).
An alert is an **indicator with evidence**, never a confirmed compromise.

## Rules

| Rule ID | MITRE | Condition (defaults) | Severity / confidence |
|---|---|---|---|
| `ssh-brute-force` | T1110 Credential Access | ≥5 sshd `authentication_failure` from same source IP in 300s; evidence notes a subsequent successful sshd login from that source inside the window when observed | high / medium |
| `priv-esc.sudo-failure-burst` | T1548 Privilege Escalation | ≥3 sudo `authentication_failure` by same user in 300s | medium / medium |
| `priv-esc.sudo-nonallowlisted` | T1548 Privilege Escalation | `sudo_command` by a user not in `sudo_allowlisted_users` (rule off when list is empty) | medium / low |
| `lateral-movement.cross-host-auth` | T1021 Lateral Movement | Same user `authentication_success` on ≥2 distinct hosts in 3600s | high / low |

Mechanics: per-key sliding windows, suppression per key after firing
(window cleared), byte-offset + suppression state persisted atomically
(`data/detection/state.json`), so restarts are idempotent. Alert IDs are
deterministic: `rule:key:first_seen_epoch`.

Alert lifecycle (`socctl alerts ack|resolve|reopen <ID> --by <user> --note <text>`):
`open → acknowledged → resolved`, plus `resolved → open` (reopen);
same-state and other transitions are rejected. The alerts file is
append-only: each transition appends a new version of the alert (same
ID) whose `history` extends the previous one, and readers use the
latest version — original evidence versions are never rewritten.
Verified live on the T1548 test alert (ack → resolve with analyst note
confirming authorized test activity; invalid resolved→acknowledged
rejected; detector reruns do not resurrect resolved alerts).

## Test evidence (2026-12-21, this host)

- Genuine: 3+ rapid `sudo -n true` failures (5 in ~3 min total incl.
  earlier tests) fired `priv-esc.sudo-failure-burst` on the production
  buffer — the only production alert so far.
- Genuine: a loopback-only test sshd (user unit, 127.0.0.1:2222, stopped
  after the test) produced 4 genuine `Failed password` events; sshd's
  own penalty limiter cut off further attempts. 4 < threshold 5, so
  T1110 correctly did **not** fire on production data.
- Isolated: on a `/tmp` copy of the buffer with 2 appended synthetic
  failures (labelled `SYNTHETIC-ISOLATED-TEST`), T1110 fired at the 5th
  failure. Production buffer/alerts were verified untouched.
- Lateral movement cannot fire on this single-host lab by design; it
  needs a second authorized host emitting into the same buffer.

## Known limitations

- Detection runs over the local buffer until Elasticsearch storage
  exists; queries/dashboards in Kibana are not yet available.
- SSH success path untested live: the unprivileged test sshd cannot
  complete PAM/password logins (no shadow access), so `Accepted`
  events are covered by unit tests only.
- A filtered journal line (`xfce4-screensaver` pam `account` failure)
  becomes an `auth_event`/`unknown` record; rules ignore it.
