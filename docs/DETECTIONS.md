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
| `ssh.success-after-failures` | T1078 Initial Access | ≥3 sshd failures from a source in 300s followed by a successful sshd login from that source | high / low |
| `ssh.password-spray` | T1110 Credential Access | Failures for ≥3 distinct users from one source in 300s (checked after brute force, so same-user bursts report as brute force at the higher threshold) | medium / medium |
| `priv-esc.sensitive-sudo` | T1548 Privilege Escalation | `sudo_command` whose executable basename is in the configurable sensitive list (shells, editors, account/package tools), for any user including allowlisted admins | medium / low |
| `ssh.off-hours-success` | T1078 Initial Access | Successful sshd login outside the configured local-time window (`utc_offset_minutes`, allowed start/end; lab defaults UTC+05:30, 06:00–23:00) | low / low |

Mechanics: per-key sliding windows, suppression per key after firing
(window cleared), byte-offset + suppression state persisted atomically
(`data/detection/state.json`), so restarts are idempotent. Alert IDs are
deterministic: `rule:key:first_seen_epoch`.

Reliability (audit Phase 1, verified live): the detector only advances
its offset past complete newline-terminated records (partial writes are
retried next pass); buffer rotation/replacement — including same-size
replacement — is detected via inode + head fingerprint and restarts
from offset 0; corrupt state JSON is moved to `state.json.corrupt` and
reported; collector/detector/`socctl` writers serialize via advisory
file locks; telemetry files are `0600`; the collector supervises
`journalctl` with bounded restart backoff and validates checkpoint
cursors before trusting them.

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
- Genuine (same loopback test sshd, later the same day): publickey
  login works unprivileged, so 3 rapid failures for distinct invalid
  users (`alice`/`bob`/`carol`) followed by a real `Accepted publickey`
  fired both `ssh.password-spray` (T1110) and
  `ssh.success-after-failures` (T1078) on the production buffer; both
  were then acked/resolved with the authorized-test analyst note.
  Off-hours correctly did not fire (daytime IST).
- `priv-esc.sensitive-sudo` and `ssh.off-hours-success` are covered by
  unit tests only so far: a genuine sudo *success* needs the operator
  password (unavailable to the agent), and off-hours needs a night-time
  login.

## Known limitations

- Detection runs over the local buffer until Elasticsearch storage
  exists; queries/dashboards in Kibana are not yet available.
- SSH *password* success path untested live: the unprivileged test
  sshd cannot verify passwords (no shadow access). Publickey success
  is tested live (above); password `Accepted` events rely on unit
  tests until the system sshd is enabled via the install script.
- A filtered journal line (`xfce4-screensaver` pam `account` failure)
  becomes an `auth_event`/`unknown` record; rules ignore it.
