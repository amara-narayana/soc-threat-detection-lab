#!/usr/bin/env bash
# SOC lab sensor installation — run manually in a terminal (needs sudo):
#   sudo bash scripts/install-sensors.sh
# Review every step first. This script was NOT executed by the agent
# (Phase Zero: sudo is password-gated in the agent session). It installs
# auditd with the narrow rules in config/audit/99-soc.rules, enables the
# system SSH server (changes network exposure — bind policy is yours to
# set in /etc/ssh/sshd_config afterwards), and installs Zeek without
# auto-deploying it (configure /opt/zeek/etc/node.cfg and the monitoring
# interface yourself, then `zeekctl deploy`).
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "error: run with sudo" >&2
  exit 1
fi

cd "$(dirname "$0")/.."

echo "== installing packages: auditd, zeek, openssh-server =="
apt-get update
apt-get install -y auditd zeek openssh-server

echo "== loading narrow audit rules =="
install -m 0640 config/audit/99-soc.rules /etc/audit/rules.d/99-soc.rules
augenrules --load
systemctl enable --now auditd

echo "== enabling SSH server (review /etc/ssh/sshd_config bind/auth policy next) =="
systemctl enable --now ssh

echo "== Zeek installed; deployment is manual =="
command -v zeek && zeek --version || true
echo "Next: set the monitoring interface in /opt/zeek/etc/node.cfg, then: zeekctl deploy"
echo "Note: our collector consumes /opt/zeek/logs/current/{conn,dns,ssh,notice}.log once deployed."
echo "done. Verify with: systemctl status auditd ssh; auditctl -l"
