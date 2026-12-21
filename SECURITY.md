# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub Security Advisories
("Report a vulnerability" on the Security tab of this repository) rather
than opening a public issue. You should receive an acknowledgement within
a few days. Please do not test exploits against systems you do not own.

## Handling guidance for this software

- The collector, detector, and CLI run unprivileged as a normal user;
  journal access relies on existing group membership (e.g. `adm`).
- Telemetry files under `data/` (event buffer, alerts, detector state,
  checkpoints) contain authentication metadata and are created `0600`.
  Treat them as sensitive; keep them out of version control (already
  git-ignored) and rotate/delete per your retention needs.
- No credentials are stored in this repository. A future Elasticsearch
  integration must take credentials from the environment or files
  outside the repo, with TLS verification enabled.
- `scripts/install-sensors.sh` changes system state (auditd rules,
  enabling sshd, installing Zeek). Review it before running; it is not
  executed automatically by any component.
