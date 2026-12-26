#!/usr/bin/env bash
# Run cargo for implementer work within the machine budget (docs/plan/WORKFLOW.md):
# waits while a full gate is running or the thermal watch reports warn/critical, then runs
# `cargo "$@"` at the lowest CPU priority with 2 build jobs and a TMPDIR that satisfies the
# private-dir invariant. Use it for every implementer build and targeted test run.
#
#   dev/cargo-quiet.sh test -p stage-driver --test driver_corpus
#
# Environment: STAGE_QUIET_POLL_S (default 30) seconds between checks while waiting;
# STAGE_THERMAL_STATUS overrides the thermal status file.
set -uo pipefail
poll=${STAGE_QUIET_POLL_S:-30}
thermal=${STAGE_THERMAL_STATUS:-$HOME/.local/state/opencode-thermal-watch/status.json}

busy() { # prints why the machine is busy; silent when idle
  # Only a process executing the gate script counts (argv[0], or argv[1] of an interpreter);
  # a shell whose command line merely mentions it must not block its own builds.
  if ps -eo args= 2>/dev/null | awk '$1 ~ /(^|\/)gate\.sh$/ || ($1 ~ /(^|\/)(ba|z)?sh$/ && $2 ~ /(^|\/)gate\.sh$/) {found=1} END {exit !found}'; then
    echo "a full gate is running"
    return
  fi
  if command -v systemctl >/dev/null 2>&1 \
    && [ -n "$(systemctl --user list-units 'stage-gate-*' --state=active --no-legend 2>/dev/null)" ]; then
    echo "a lead gate unit is active"
    return
  fi
  if [ -f "$thermal" ]; then
    local level
    level=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("level") or "")' "$thermal" 2>/dev/null) \
      || { echo "thermal status unreadable: $thermal"; return; }
    [ -z "$level" ] || echo "thermal level is $level"
  fi
}

# One implementer cargo command at a time, machine-wide (several worktrees running cargo at once
# reached load 10 on six cores). The script re-runs itself under `flock -o`, so the budget check
# below happens while holding the lock; flock closes the lock fd before running the script, so
# no build or test process ever holds it. STAGE_QUIET_LOCK overrides the lock path.
if [ -z "${STAGE_QUIET_LOCKED:-}" ]; then
  command -v flock >/dev/null 2>&1 || { echo "cargo-quiet: flock not found" >&2; exit 2; }
  lock=${STAGE_QUIET_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/stage-cargo-quiet.lock}
  flock -n "$lock" true || echo "cargo-quiet: waiting for another implementer cargo command" >&2
  exec flock -o "$lock" env STAGE_QUIET_LOCKED=1 bash "$0" "$@"
fi
while reason=$(busy) && [ -n "$reason" ]; do
  echo "cargo-quiet: waiting, $reason (next check in ${poll}s)" >&2
  sleep "$poll"
done
export CARGO_BUILD_JOBS=2 TMPDIR=/tmp
exec nice -n 19 cargo "$@"
