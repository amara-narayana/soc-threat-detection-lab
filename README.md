# SOC Threat Detection Lab

[![CI](https://github.com/amara-narayana/soc-threat-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/amara-narayana/soc-threat-detection-lab/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg)](rust-toolchain.toml)

A lightweight, Rust-native Security Operations Center (SOC) platform for Linux.
It collects genuine host authentication telemetry, normalizes it to the
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html),
buffers it durably, evaluates streaming detections mapped to MITRE ATT&CK, and
manages evidence-backed alerts through an analyst CLI — with **no simulated
telemetry, no mock alerts, and no hardcoded results**.

> **Status:** collector, normalizer, detection engine, and alert lifecycle are
> implemented and verified against live journal records on a constrained
> Kali VM (2 vCPU / 3 GB RAM). Elasticsearch storage, Kibana dashboards, and
> the auditd/Zeek/nftables adapters are designed-for but **not yet
> implemented** — see [Roadmap](#roadmap). Everything claimed below is tested.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Detections](#detections)
- [Event Normalization (ECS)](#event-normalization-ecs)
- [Configuration](#configuration)
- [Repository Layout](#repository-layout)
- [Reliability & Security](#reliability--security)
- [Development & Testing](#development--testing)
- [Deployment Notes](#deployment-notes)
- [Roadmap](#roadmap)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Real telemetry collection** — streams `systemd-journal` records
  (sshd, sudo, PAM, `systemd-logind`, `su`) via `journalctl --output=json`.
- **ECS normalization** — typed events with source provenance; the complete
  original record is preserved in `event.original`; missing fields are
  omitted, never fabricated.
- **Durable local buffering** — append-only NDJSON with per-event `sync_data`,
  journal-cursor checkpointing (temp-file + atomic rename), size-based
  rotation with one retained generation, and `0600` file permissions.
- **Supervised collection** — single-instance locking, bounded `journalctl`
  restart with exponential backoff, corrupt-checkpoint detection.
- **Streaming detection engine** — eight configurable threshold/window rules
  with per-key suppression, persisted offsets, partial-line-safe reads, and
  rotation detection (inode + head fingerprint).
- **Alert lifecycle** — `open → acknowledged → resolved` (+ reopen) with
  append-only, evidence-preserving version history; concurrent writers are
  serialized through a shared lock.
- **Operator CLI (`socctl`)** — health, collector status, event search,
  rule inspection/validation, and alert list/show/ack/resolve/reopen.
- **MITRE ATT&CK mapping** on every rule (T1078, T1110, T1021, T1548).

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Linux host telemetry"]
        J["systemd journal<br/>sshd · sudo · PAM · logind"]
    end
    subgraph PLATFORM["Rust platform (this repo)"]
        C["soc-collector<br/>filter · validate · normalize<br/>checkpoint + supervision"]
        B[("ECS buffer<br/>data/buffer/*.ndjson")]
        D["soc-detect<br/>rules · windows · suppression"]
        A[("Alerts<br/>data/alerts/*.ndjson")]
        CLI["socctl<br/>health · search · alerts"]
    end
    J -->|"journalctl --output=json"| C
    C --> B
    B --> D
    D --> A
    B --> CLI
    A --> CLI
    CLI -. "ack / resolve / reopen (append new version)" .-> A
```

| Component | Responsibility |
|---|---|
| `soc-common` | ECS event & alert models, configuration, file-lock and permission helpers |
| `soc-collector` | journald adapter, normalization, durable buffer + checkpoint (`soc-collector` binary) |
| `soc-detection` | streaming rules over the ECS buffer → alerts (`soc-detect` binary) |
| `soc-cli` | operator CLI (`socctl` binary) |

Components are deliberately decoupled: the collector keeps working if the
detector is stopped, and both operate independently of any future SIEM backend.

## Quick Start

**Prerequisites:** Linux with `systemd-journald` (`journalctl` on PATH) and a
stable Rust toolchain (≥ 1.87; see [`rust-toolchain.toml`](rust-toolchain.toml)).
A user-local `rustup` install is sufficient — no root required.

```sh
git clone https://github.com/amara-narayana/soc-threat-detection-lab.git
cd soc-threat-detection-lab

# Option A — one-shot: collect → detect → show health + alerts
./scripts/run.sh once

# Option B — live: collector (follow) + detector (poll loop); Ctrl-C stops both
./scripts/run.sh live
```

`scripts/run.sh` builds release binaries automatically on first use.
Manual equivalent:

```sh
cargo build --release

# Collect recent journal auth events into the buffer
./target/release/soc-collector replay \
  --config config/collector.toml --since "-30 minutes" \
  --use-checkpoint --update-checkpoint

# Evaluate detections once
./target/release/soc-detect --once

# Inspect
./target/release/socctl health
./target/release/socctl alerts list
```

> Run binaries from the repository root: paths in `config/*.toml` are relative.
> State lives under `data/` (git-ignored; treat as sensitive telemetry).

## Usage

### Collector (`soc-collector`)

```sh
# Follow the journal live; resumes from checkpoint, supervised restart
soc-collector run --config config/collector.toml

# One bounded historical pass, then exit
soc-collector replay --config config/collector.toml \
  --since "-2 hours" [--limit N] [--use-checkpoint] [--update-checkpoint]
```

### Detector (`soc-detect`)

```sh
soc-detect --once     # single pass over new buffer events, then exit
soc-detect            # poll loop (poll_seconds from config); Ctrl-C stops cleanly
```

Both accept `--buffer/--alerts/--state` overrides (detector), which is how
isolated tests run against copies without touching production state.

### Operator CLI (`socctl`)

```sh
socctl health                                        # prerequisites + local state
socctl collector status                              # running? checkpoint age? buffer size?
socctl collector sources                             # configured telemetry sources

socctl events search --outcome failure --limit 20
socctl events search --user narayana --query sudo
socctl events search --action authentication_failure

socctl rules list                                    # effective rules + thresholds
socctl rules validate                                # parse + validate detection.toml

socctl alerts list [--severity high] [--technique T1110] [--status open]
socctl alerts show <ALERT_ID>
socctl alerts ack     <ALERT_ID> --by <user> --note "investigating"
socctl alerts resolve <ALERT_ID> --by <user> --note "analyst conclusion"
socctl alerts reopen  <ALERT_ID> --by <user> --note "reason"
```

Alert lifecycle: `open → acknowledged → resolved`, plus `resolved → open`
(reopen). Each transition appends a new alert *version* (same ID) extending
its embedded history — original evidence versions are never rewritten.

## Detections

All rules are configurable in [`config/detection.toml`](config/detection.toml);
full semantics, evidence, and false-positive notes are in
[`docs/DETECTIONS.md`](docs/DETECTIONS.md).

| Rule | MITRE | Condition (defaults) | Sev. |
|---|---|---|---|
| `ssh-brute-force` | T1110 Credential Access | ≥5 sshd failures / source / 300s | high |
| `ssh.password-spray` | T1110 Credential Access | failures for ≥3 distinct users / source / 300s | medium |
| `ssh.success-after-failures` | T1078 Initial Access | ≥3 sshd failures then a success from same source / 300s | high |
| `ssh.off-hours-success` | T1078 Initial Access | successful sshd login outside configured local window | low |
| `priv-esc.sudo-failure-burst` | T1548 Privilege Escalation | ≥3 sudo failures / user / 300s | medium |
| `priv-esc.sudo-nonallowlisted` | T1548 Privilege Escalation | `sudo_command` by a user not in `sudo_allowlisted_users` | medium |
| `priv-esc.sensitive-sudo` | T1548 Privilege Escalation | sudo of a sensitive command (shells, editors, account/package tools) | medium |
| `lateral-movement.cross-host-auth` | T1021 Lateral Movement | same user authenticates successfully on ≥2 hosts / 3600s | high |

Alerts are **indicators with linked evidence** (`event.id` journal cursors),
never assertions of confirmed compromise. The lateral-movement rule cannot
fire on a single host by design; it requires a second authorized endpoint.

## Event Normalization (ECS)

Journal authentication records become ECS events:

| ECS field | Source |
|---|---|
| `@timestamp` | journal `__REALTIME_TIMESTAMP` → UTC RFC 3339 |
| `event.id` | journal `__CURSOR` (stable, unique) |
| `event.action` / `event.outcome` | derived (see below) |
| `event.original` | complete original journal JSON line |
| `host.name` / `host.id` | `_HOSTNAME` / `_MACHINE_ID` |
| `user.name` (+`id`) | PAM/sshd/sudo message parsing; UID only when logged |
| `source.ip` / `source.port` | sshd failure/success lines |
| `process.*` | emitting program (for sudo: the command run) |
| `sudo.*` | extracted target user, TTY, PWD, command |
| `data_stream.dataset` | `linux.auth.journald` (configurable) |

Actions: `authentication_failure`, `authentication_success`,
`session_opened`, `session_closed`, `sudo_command`, `auth_event`.

## Configuration

| File | Purpose |
|---|---|
| [`config/collector.toml`](config/collector.toml) | journalctl path, buffer/checkpoint/pidfile paths, dataset name, line-size cap, sync cadence, `max_buffer_bytes` rotation |
| [`config/detection.toml`](config/detection.toml) | buffer/alerts/state paths, poll interval, per-rule thresholds/windows, sudo allowlist, sensitive-command list, off-hours window |
| [`config/audit/99-soc.rules`](config/audit/99-soc.rules) | narrow auditd rules (used by the sensor install script) |

## Repository Layout

```
soc-threat-detection-lab/
├── crates/
│   ├── soc-common/        # ECS/alert models, config, locks, fs helpers
│   ├── soc-collector/     # journald adapter → ECS → durable buffer
│   ├── soc-detection/     # rule engine (soc-detect)
│   └── soc-cli/           # socctl operator CLI
├── config/                # collector.toml, detection.toml, audit rules
├── docs/                  # PHASE-ZERO, DETECTIONS, THREAT-MODEL
├── scripts/
│   ├── run.sh             # one-shot / live runner
│   └── install-sensors.sh # sudo-gated auditd+Zeek+sshd installer (manual)
├── .github/workflows/     # CI: fmt/check/clippy/test/release + cargo audit
└── data/                  # local state (git-ignored, 0600)
```

## Reliability & Security

Implemented and live-verified (see [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md)):

- **Supervision:** killed `journalctl` is restarted with bounded exponential
  backoff and cursor resume; spawn/write failures are surfaced, never silent.
- **Single-instance locks** for collector and detector; shared alerts lock
  between detector and `socctl`; stale locks from dead PIDs are recovered.
- **Corruption handling:** detector state JSON and journal checkpoints are
  validated; corrupt state is moved to `state.json.corrupt` for inspection,
  corrupt checkpoints fall back visibly — neither crashes nor silently trusts.
- **Offset safety:** the detector only commits offsets past complete,
  newline-terminated records; rotation/replacement (including same-size) is
  detected via inode + head fingerprint.
- **Permissions & retention:** telemetry files are created `0600`; buffer
  rotation bounds growth (clock-based retention is a roadmap item).
- **Least privilege:** everything runs unprivileged; journal access comes
  from existing group membership. No secrets in the repo; future SIEM
  credentials must come from the environment.
- **Honest telemetry:** synthetic test data is confined to isolated copies
  and labelled fixtures — never presented as genuine events.

## Development & Testing

```sh
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

CI runs exactly these commands plus `cargo audit` on every push/PR.
Tests include unit tests per parser/normalizer/rule, sanitized journal
fixtures (`crates/soc-collector/tests/fixtures/`), and recovery tests for
locks, rotation, and corrupt state. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Deployment Notes

- **Sizing:** designed for constrained VMs (≈3 GB RAM / 2 vCPU). The Rust
  components stream with bounded buffers; a local Elasticsearch+Kibana stack
  is intentionally *not* required (infeasible at this size — see
  [`docs/PHASE-ZERO.md`](docs/PHASE-ZERO.md)). Point `soc-detect`/storage at a
  remote endpoint when one is provisioned.
- **Optional system sensors:** `sudo bash scripts/install-sensors.sh`
  installs auditd (narrow rules), Zeek, and enables sshd. Review it first;
  it is never executed automatically.
- **Running as a user service (example):**
  `systemd-run --user -p Restart=on-failure soc-collector run --config …`
  equivalents work; the collector already supervises its `journalctl` child.
- **Cleanup:** stop processes, delete `data/`, and optionally `cargo clean`.

## Roadmap

1. Remote Elasticsearch storage (bulk indexing, TLS, API key from environment,
   retries/backoff, index templates) — local buffer remains the fallback.
2. auditd adapter (account/privilege/process telemetry), Zeek log ingestion
   (`conn/dns/ssh/notice.log`), nftables firewall-log adapter — each ECS-normalized.
3. Kibana dashboards over real indices; alert ownership/tags/export and
   false-positive measurement per rule.
4. Multi-host validation of the lateral-movement rule with a second endpoint.

## Documentation

- [`docs/PHASE-ZERO.md`](docs/PHASE-ZERO.md) — verified environment snapshot, feasibility, installation plan
- [`docs/DETECTIONS.md`](docs/DETECTIONS.md) — rule semantics, MITRE mapping, live test evidence, limitations
- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) — trust boundaries and residual risks
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

## Contributing

Issues and PRs are welcome — please read [`CONTRIBUTING.md`](CONTRIBUTING.md)
first (build/test commands, telemetry-data rules, detection requirements).
For vulnerabilities, follow [`SECURITY.md`](SECURITY.md) (private reporting).

## License

[MIT](LICENSE)
