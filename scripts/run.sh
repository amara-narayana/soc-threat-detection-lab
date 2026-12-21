#!/usr/bin/env bash
# SOC Threat Detection Lab runner.
#
# Usage:
#   scripts/run.sh once   Collect journal auth events since the last
#                         checkpoint (no duplicates on repeated runs;
#                         SINCE window is the fallback before any
#                         checkpoint exists), detect once, show health.
#                         Stop "live" first: once needs the collector lock.
#   scripts/run.sh live   Collector (follow) + detector (poll loop) in
#                         the background of this shell. Ctrl-C stops both.
#   scripts/run.sh        Same as "once".
#
# Builds release binaries automatically if they are missing.
# Run from anywhere; paths are resolved relative to the repo root.
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
BIN=target/release

usage() {
  sed -n '3,12p' "$0"
}

MODE="${1:-once}"
case "$MODE" in
  once|live) ;;
  -h|--help|help) usage; exit 0 ;;
  *) echo "unknown mode: $MODE (expected once|live)" >&2; usage >&2; exit 2 ;;
esac

if ! command -v journalctl >/dev/null 2>&1; then
  echo "error: journalctl not found (systemd-journald is required)" >&2
  exit 1
fi

if [[ ! -x "$BIN/soc-collector" || ! -x "$BIN/soc-detect" || ! -x "$BIN/socctl" ]]; then
  echo "== building release binaries (first run only) =="
  cargo build --release
fi

if [[ "$MODE" == "once" ]]; then
  echo "== collecting journal auth events (checkpoint resume; fallback window ${SINCE:--30 minutes}) =="
  "$BIN/soc-collector" replay --config config/collector.toml --since "${SINCE:--30 minutes}" --use-checkpoint --update-checkpoint
  echo "== detection pass =="
  "$BIN/soc-detect" --once
  echo "== health =="
  "$BIN/socctl" health
  echo "== alerts =="
  "$BIN/socctl" alerts list
  echo "Tip: live mode: $0 live   |   search: $BIN/socctl events search --outcome failure"
  exit 0
fi

# live mode
COL=""
DET=""
stop_all() {
  trap - INT TERM
  echo "== stopping collector and detector =="
  [[ -n "$COL" ]] && kill -INT "$COL" 2>/dev/null || true
  [[ -n "$DET" ]] && kill -INT "$DET" 2>/dev/null || true
  [[ -n "$COL" ]] && wait "$COL" 2>/dev/null || true
  [[ -n "$DET" ]] && wait "$DET" 2>/dev/null || true
  exit 0
}
trap stop_all INT TERM

echo "== collector (follow) + detector (poll) started; Ctrl-C stops both =="
echo "== investigate from another terminal: $BIN/socctl alerts list =="
"$BIN/soc-collector" run --config config/collector.toml &
COL=$!
"$BIN/soc-detect" &
DET=$!
wait
