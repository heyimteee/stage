#!/bin/sh
# Glance away stages run one by one on a Stage host, for diagnosis only: every stage reports even
# when an earlier one failed. It never certifies, never writes the calibration record. Needs a
# fresh `prepare --for away` (the hidden fidelity half and the compiled tools). Exact commands and
# environment are the away plan's (glance-gate plan --mode away --json).
set -u
# stage-include: env.sh
export VSESSION_FIXED="$PWD/dist/Glance Dev.app"
R="$PWD"; P="$R/target/glance-gate/prepared-away"; O=/tmp/glance-stage/away-diag; rm -rf "$O"; mkdir -p "$O"
[ -f "$P/fidelity-hidden.json" ] || { echo "no prepared hidden fidelity half; run prepare --for away first"; exit 75; }
export GLANCE_PEER_APP="$R/tools/vsession/peer/dist/GlancePeer.app" GLANCE_PEER_LEVEL=4 GLANCE_PEER_ORIGIN=40,40
export GLANCE_REAL_INPUT_ABOVE_USER=1 GLANCE_REAL_INPUT_DYLIB="$R/tools/vsession/build/vpointer.dylib"
export GLANCE_SETTINGS_ABOVE_DISCORD=1 GLANCE_USER_APPROVED_AWAY=stage-host
export VSESSION_CTL="$R/tools/vsession/build/vsessionctl" VSESSION_DYLIB="$R/tools/vsession/build/vpointer.dylib"
export VSESSION_SCENARIO="$R/tools/vsession/build/vsession-scenario"
hw="$HOME/dev/glance-v13/hidden-watch"
restart_watcher() {
    rm -f "$hw/STOP" "$hw/VIOLATION"
    (cd "$hw" && exec nohup ./hidden-watch --interval 0.1 --seconds 43200 >/dev/null 2>&1 < /dev/null) &
    echo $! > "$hw/watch.pid"
}
trap restart_watcher EXIT
echo stop > "$hw/STOP"; for i in $(seq 1 20); do kill -0 "$(cat "$hw/watch.pid")" 2>/dev/null || break; sleep 0.5; done
step() {
    name=$1; shift
    start=$(date +%s)
    "$@" > "$O/$name.txt" 2>&1; rc=$?
    printf '%-18s rc=%-3s %4ss  ' "$name" "$rc" "$(( $(date +%s) - start ))"
    grep -E "PASS|FAIL|ABORT|verdict|RESULT|mismatch|ok=|tie" "$O/$name.txt" | tail -2 | tr '\n' ' ' | cut -c1-200; echo
}
step oracle python3 "$R/scripts/vsession-visible-oracle.py" --user-approved-away stage-host
step peer-tie python3 "$R/scripts/vsession-peer-tie.py" --user-approved-away stage-host
step fidelity python3 "$R/scripts/vsession-fidelity.py" --visible-only --hidden-result "$P/fidelity-hidden.json" --user-approved-away stage-host
GLANCE_GATE_BIN="$HOME/dev/glance-target-stage/debug/glance-gate" GLANCE_GATE_RELEASE_APP="$R/dist/Glance.app" \
GLANCE_HIDDEN_DEV_APP="$R/dist/Glance Dev.app" VSESSION_CLIPPING_CYCLES=24 VSESSION_CLIPPING_SEED=105 \
    step final "$R/scripts/verify-release-gate.sh" --final --visible-only --user-approved-away stage-host
echo "outputs: $O"
