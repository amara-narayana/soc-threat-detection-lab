# Phase Zero — Environment Inspection Report

Verified live on the guest VM on 2026-12-21. Nothing was installed or
reconfigured system-wide during this phase beyond a user-local Rust
toolchain (rustup, `~/.cargo`).

## 1. Environment report

| Item | Observed |
|---|---|
| Host | amar (VirtualBox guest), user `narayana` (uid 1000; groups include `adm`, `sudo`, `wireshark`) |
| OS / kernel | Kali GNU/Linux Rolling 2026.4 (`VERSION_ID=2026.4`), kernel `7.2.15+kali-amd64` x86_64 |
| CPU | 2 vCPU (host i5-1135G7) — matches the 2-core guest allocation |
| RAM | 2.9 GiB total, **1.7 GiB available**, 2.6 GiB swap (unused) |
| Disk | 50 GB virtual disk; root ext4 47 GB, **21 GB free (54% used)** — not empty |
| Network | `eth0` 10.1.245.38/23 (VirtualBox NAT-style), default route via 10.1.245.254, `lo` only otherwise |
| Init | systemd 262, system running; NetworkManager active |
| Journal | systemd-journald active, persistent journal in `/var/log/journal` (~297 MB). Historical PAM/sudo/logind records are present and readable by this user (member of `adm`) |
| Listening ports | Only the agent's own loopback port. **Port 22 is not listening** |
| Pre-existing agents | **Wazuh agent is installed and running (~400 MiB peak RSS)** — relevant to RAM budget and to avoiding duplicate collection later |

## 2. Dependency report

| Component | Status | Evidence |
|---|---|---|
| Rust / Cargo | Was **missing**; installed user-local via rustup (stable 1.100.1) | `rustc --version` after install |
| Git / GitHub CLI | Present (git 2.53.0, gh 2.107.0) | repo reachable, HTTPS 200 |
| systemd journald | Present, active | `journalctl --output=json` verified |
| OpenSSH server | Package installed (10.6p2), host keys present, **service inactive/disabled, nothing on :22** | `systemctl is-active ssh` → inactive |
| sudo / PAM | Working; genuine sudo and pam_unix records in journal (e.g. Dec 14) | `journalctl` grep |
| auditd | **Missing** (no binaries, no service). Kali candidate `auditd 4.2.1-1.3` | `apt-cache policy` |
| nftables | Binary present (1.1.7-3), service inactive/disabled; ruleset unreadable without root | `nft` present, `nft list ruleset` → EPERM |
| Zeek | **Missing**. Kali candidate `zeek 5.1.1-0kali3` (old; prefer upstream Zeek package if pursued) | `apt-cache policy` |
| Elasticsearch / Kibana | **Not installed anywhere on this guest** | no binaries, packages, or ports |
| Docker | Not relied upon (per constraints) | — |
| sudo for the agent | **Password required** (`sudo -n` fails) — package installs and service changes must be run by the user in a terminal, or approved explicitly | verified |

## 3. Resource feasibility report

- Available RAM is 1.7 GiB with the desktop and Wazuh agent already
  running. A local Elasticsearch (≥1 GiB heap is its practical floor on
  modern versions, plus JVM overhead) **plus** Kibana (~1 GiB+) would
  exceed the guest and induce swap/OOM. Local full-stack SIEM is
  therefore **not feasible** in this VM, independent of disk.
- The Rust collector/detection components are lightweight (streaming,
  bounded buffers, no whole-file loads) and fit comfortably.
- **Decision (user-approved): defer Elasticsearch.** Phase 1 delivers a
  durable local NDJSON buffer; Elasticsearch storage + Kibana are added
  when an authorized remote endpoint (URL, TLS, API key via environment)
  is provided. A local single-node ES for dev-only testing remains an
  explicitly time-boxed option, not the default.

## 4. Proposed deployment architecture (as implemented in Phase 1)

```
systemd journal ──(journalctl --output=json, streamed)──┐
  sshd / sudo / pam_unix / systemd-logind / su            │
                                                          v
                              soc-collector (Rust, Tokio)
                                pre-filter → parse → validate
                                ECS normalization (event.original
                                preserves the full source record)
                                checkpoint cursor (temp+rename)
                                                          │
                                                          v
                              data/buffer/auth-events.ndjson
                              (append + sync_data per event by default)
                                                          │
          socctl (Rust CLI) reads buffer/config/checkpoint/pidfile:
          health · collector status/sources · events search
```

Later phases (not yet implemented — no placeholder code exists for them):
Elasticsearch bulk storage + index templates, detection engine
(SSH brute force T1110, privilege escalation T1548, lateral movement
T1021), alert lifecycle, Kibana dashboards, auditd/Zeek/nftables
adapters. Each gets its own verified milestone before being claimed.

## 5. Installation plan (approval-gated steps marked ✋)

1. ✅ rustup user-local (done, no sudo).
2. ✅ Clone repo, Rust workspace (`soc-common`, `soc-collector`, `soc-cli` only).
3. Phase 1 (this milestone): journald auth adapter → ECS → durable buffer; `socctl`; verify against real journal records.
4. ✋ User approval + sudo in terminal: install auditd with narrow rules; enable sshd (changes SSH exposure — decide bind/listen policy first).
5. ✋ Install Zeek (pinned upstream version), configure monitoring interface; nftables logging chain — **never silently alter the existing policy**; inspect `nft list ruleset` (needs root) first.
6. ✋ Provide remote Elasticsearch (URL + API key via env/file outside git); then storage crate with bulk indexing, retries/backoff, templates; verify a real document before claiming the milestone.
7. Detection engine + alerts on top of indexed events; Kibana saved objects against real indices only.

## 6. Security considerations

- Collector runs as the unprivileged user; journal access comes from the
  existing `adm` membership — no new privileges, no root service.
- No secrets in repo or logs: journal auth lines do not contain passwords;
  ES credentials will come from environment variables/config outside git.
- `host.id` carries the machine-id into the local buffer only; treat
  buffer files as sensitive local telemetry (keep `/data/` out of git).
- Bounded everything: max journal line size, sync-per-event durability,
  streaming reads (no whole-log loads), bounded `events search` window.
- sshd is currently **off**. Enabling it (step 4) is a deliberate,
  approved decision — it also becomes the source of SSH test telemetry.
- Wazuh agent coexistence: avoid double-collecting the same sources at
  scale later; coordinate retention between the two.

## Addendum — same day, after user approval to proceed

- User approved the sudo-gated installs. The agent session still cannot
  satisfy sudo (password required, verified), so `scripts/install-sensors.sh`
  (auditd narrow rules + Zeek install + enabling sshd) is prepared for the
  user to run in a terminal; it has **not** been executed.
- Instead, SSH failure telemetry was generated genuinely with a
  loopback-only, user-space sshd on 127.0.0.1:2222 under a transient
  user unit (stopped after the test; port closed). Its logins could not
  fully succeed unprivileged (no shadow/PAM), so only failure events
  were produced this way.
- Phase 2 implemented: detection engine + alerts over the local buffer
  (`soc-detection`, `docs/DETECTIONS.md`). A genuine sudo-failure burst
  fired a T1548 alert on production data; T1110 was verified in an
  isolated `/tmp` copy only. Elasticsearch remains deferred pending an
  endpoint; Kibana/auditd/Zeek adapters remain unimplemented.

## Addendum 2 — External audit, Phase 1 reliability (same day)

An external source-level audit rated reliability/CI as the top gaps
(Elasticsearch explicitly deferred). Baseline first: fmt, check,
clippy `-D warnings`, 21 tests, release build — all passed unchanged.
Phase 1 then implemented and live-verified: exclusive locks
(collector/detector/alerts), supervised `journalctl` restart with
backoff (kill-tested), partial-NDJSON-safe detector offsets,
corrupt state recovery (`state.json.corrupt`) and checkpoint
validation, rotation detection (inode + head fingerprint, same-size
replacement tested), buffer rotation with one retained generation,
`0600` telemetry files, concurrent-transition serialization, plus
CI workflow, `cargo audit`, MIT LICENSE, toolchain/Dependabot files,
threat model, and sanitized journal fixtures. Remaining audit items:
auditd/Zeek/nftables sources (sudo-gated install script still pending
operator execution), Elasticsearch storage, multi-host validation.

## 7. Repository inspection (before modification)

`github.com/amara-narayana/soc-threat-detection-lab` @ `45fbbb3` contained
only a 393-byte placeholder README (ELK/Python/TBD, 2 commits, no
license). History preserved; README rewritten for the Rust platform.
Python is not used anywhere in the new implementation.
