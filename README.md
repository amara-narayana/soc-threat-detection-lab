# SOC Threat Detection Lab (Rust)

A Linux SOC telemetry and detection platform built in Rust: genuine
host telemetry is collected, normalized to Elastic Common Schema (ECS),
buffered durably, and — once an Elasticsearch endpoint is provisioned —
indexed for detection and Kibana investigation.

**Status: Phase 2 implemented.** A real journald authentication adapter,
ECS normalizer, durable local buffer, detection engine, and operator
CLI exist and are tested against live journal records (genuine sudo
failure burst, SSH password-spray, and success-after-failures alerts
fired on authorized test activity and were acknowledged/resolved).
Phase 1 reliability (post-audit): supervised `journalctl` restart with
backoff, single-instance locks, buffer rotation, partial-line-safe
detector offsets, corrupt state/checkpoint recovery, `0600` telemetry
files, CI + fixture tests — see `docs/THREAT-MODEL.md`.
Elasticsearch storage, dashboards, and the auditd/Zeek/nftables
adapters are **planned, not implemented** — see `docs/PHASE-ZERO.md`
and `docs/DETECTIONS.md`. Nothing here uses simulated telemetry or
hardcoded alerts.

## Architecture

```
systemd journal (sshd, sudo, PAM, systemd-logind, su)
        │  journalctl --output=json (streamed)
        ▼
soc-collector ── filter/validate ──► ECS normalization ──► durable NDJSON buffer
   (follow live, checkpoint resume)      (event.original = full source record)
        │
socctl ─ health · collector status/sources · events search (reads buffer)
```

Crates (only what exists today):

| Crate | Responsibility |
|---|---|
| `soc-common` | ECS event model, collector configuration |
| `soc-collector` | journald source adapter, normalization, durable buffer + checkpoint (`soc-collector` binary) |
| `soc-detection` | streaming rules over the ECS buffer → alerts (`soc-detect` binary) |
| `soc-cli` | operator CLI (`socctl` binary) |

## Build

Requires a stable Rust toolchain and `journalctl` on PATH.

```sh
cargo build --workspace
cargo test --workspace
```

## Run

From the repository root (paths in `config/collector.toml` are relative):

```sh
# One bounded pass over recent real journal records (verification):
cargo run -p soc-collector -- replay --config config/collector.toml --since "-30 minutes" --limit 50

# Follow the journal live (Ctrl-C to stop cleanly):
cargo run -p soc-collector -- run --config config/collector.toml

# Operator checks against the resulting local state:
cargo run -p soc-cli -- health
cargo run -p soc-cli -- collector status
cargo run -p soc-cli -- collector sources
cargo run -p soc-cli -- events search --outcome failure --limit 20
cargo run -p soc-cli -- events search --user narayana --query sudo

# Detection: evaluate the buffer once (or poll continuously), then inspect alerts:
cargo run -p soc-detection -- --once
cargo run -p soc-detection --            # poll loop, Ctrl-C to stop cleanly
cargo run -p soc-cli -- rules list
cargo run -p soc-cli -- rules validate
cargo run -p soc-cli -- alerts list --technique T1548
cargo run -p soc-cli -- alerts show <ALERT_ID>
cargo run -p soc-cli -- alerts ack <ALERT_ID> --by <user> --note "investigating"
cargo run -p soc-cli -- alerts resolve <ALERT_ID> --by <user> --note "conclusion"
```

Buffer, checkpoint, and pidfile live under `data/buffer/` (git-ignored;
treat as sensitive telemetry).

## Event normalization

Journal authentication records (PAM sessions, sshd password/publickey
results, sudo commands, logind sessions) become ECS events:
`@timestamp` (UTC), `event.{id=journal cursor,kind,category,type,action,outcome,original}`,
`host.{name,id}`, `user.{name,id?}`, `source.{ip,port}` (sshd only),
`process.{name,executable,pid}`, `observer`, `data_stream.dataset`,
plus extracted `sudo.{target_user,tty,pwd,command}` when present.
Fields a source did not emit are omitted, never invented; the complete
original journal line is preserved in `event.original`.
Actions: `authentication_failure`, `authentication_success`,
`session_opened`, `session_closed`, `sudo_command`, `auth_event`.

## Detection roadmap (not yet implemented)

1. Elasticsearch storage (bulk, TLS, API key) against a remote endpoint — local ES+Kibana are infeasible in the 3 GB guest (see Phase Zero report).
2. Alert lifecycle sync into Elasticsearch once storage exists (local ack/resolve/reopen over the alerts file is implemented).
3. Kibana dashboards over real indices once Elasticsearch storage exists.
4. auditd, Zeek (`conn/dns/ssh/notice.log`), and nftables log adapters.

## Documentation

- `docs/PHASE-ZERO.md` — verified environment, dependency, feasibility, architecture, installation plan, security considerations.
- `docs/DETECTIONS.md` — rules, MITRE mapping, thresholds, test evidence, limitations.
- `docs/THREAT-MODEL.md` — trust boundaries, corruption/rotation handling, residual risks.
- `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md` — development, disclosure, and release notes.
- `scripts/install-sensors.sh` — sudo-gated auditd/Zeek/sshd installation for a terminal (not executed by the agent; see Phase Zero).

## License

MIT
