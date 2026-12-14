#!/bin/sh
# ADR 0014 proofs on a Stage host: an A/A run (the candidate against itself) must pass, and the
# candidate against the slow-raster canary must report a regression on pane_raster. Builds both
# arms with scripts/gate-ab-build.sh (own worktree/target; cached). Visible tier, like away.
set -u
# stage-include: env.sh
R="$PWD"; O=/tmp/glance-stage/ab-proof; rm -rf "$O"; mkdir -p "$O"
export GLANCE_PEER_APP="$R/tools/vsession/peer/dist/GlancePeer.app" GLANCE_PEER_ORIGIN=40,40
export GLANCE_REAL_INPUT_ABOVE_USER=1 GLANCE_USER_APPROVED_AWAY=stage-host
export VSESSION_CTL="$R/tools/vsession/build/vsessionctl" VSESSION_DYLIB="$R/tools/vsession/build/vpointer.dylib"
[ -d "$GLANCE_PEER_APP" ] || tools/vsession/peer/build.sh >/dev/null 2>&1
echo "== build arms"
cand=$(scripts/gate-ab-build.sh HEAD candidate) || exit 1
slow=$(scripts/gate-ab-build.sh HEAD slow-raster --patch tools/gate-ab/canaries/slow-raster.patch) || exit 1
leak=$(scripts/gate-ab-build.sh HEAD leak-close --patch tools/gate-ab/canaries/leak-close.patch) || exit 1
echo "$cand"; echo "$slow"; echo "$leak"
CAND=$(echo "$cand" | sed -n 's/^app=//p'); SLOW=$(echo "$slow" | sed -n 's/^app=//p'); LEAK=$(echo "$leak" | sed -n 's/^app=//p')
hw="$HOME/dev/glance-v13/hidden-watch"
restart_watcher() {
    rm -f "$hw/STOP" "$hw/VIOLATION"
    (cd "$hw" && exec nohup ./hidden-watch --interval 0.1 --seconds 43200 >/dev/null 2>&1 < /dev/null) &
    echo $! > "$hw/watch.pid"
}
trap restart_watcher EXIT
echo stop > "$hw/STOP"; for i in $(seq 1 20); do kill -0 "$(cat "$hw/watch.pid")" 2>/dev/null || break; sleep 0.5; done
echo "== smoke: one quick run of the candidate"
mkdir -p "$O/smoke-data"
GLANCE_GATE_AB=1 GLANCE_GATE_APP="$CAND" GLANCE_GATE_OUT="$O/smoke.log" GLANCE_DATA_DIR="$O/smoke-data" \
    GLANCE_GATE_APP_PID="$O/smoke-pid" GLANCE_GATE_ARTIFACTS="$O/smoke-artifacts" \
    /usr/bin/time -p scripts/gate-settings.sh --user-approved-away stage-host --quiet-done > "$O/smoke.txt" 2>&1
grep -h "^GATE_AB" "$O/smoke.log" || { echo "SMOKE FAIL: no GATE_AB line"; tail -25 "$O/smoke.txt"; tail -15 "$O/smoke.log"; exit 1; }
grep -h "^real" "$O/smoke.txt"
echo "== canary self-check: one quick run of leak-close must leak (>1000 KB heap growth)"
mkdir -p "$O/leak-smoke-data"
GLANCE_GATE_AB=1 GLANCE_GATE_APP="$LEAK" GLANCE_GATE_OUT="$O/leak-smoke.log" GLANCE_DATA_DIR="$O/leak-smoke-data" \
    GLANCE_GATE_APP_PID="$O/leak-smoke-pid" GLANCE_GATE_ARTIFACTS="$O/leak-smoke-artifacts" \
    scripts/gate-settings.sh --user-approved-away stage-host --quiet-done > "$O/leak-smoke.txt" 2>&1
leaked=$(grep -h "^GATE_AB {" "$O/leak-smoke.log" | sed 's/^GATE_AB //' | python3 -c "import json,sys; print(json.load(sys.stdin).get('close_heap_growth_kb', -1))" 2>/dev/null)
echo "leak-close close_heap_growth_kb=$leaked"
python3 -c "import sys; sys.exit(0 if float('${leaked:--1}') > 1000 else 1)" || { echo "CANARY FAIL: leak-close does not leak; the proof would mean nothing"; exit 1; }
PAIRS=${AB_PAIRS:-24}
echo "== A/A (must pass)"; start=$(date +%s)
scripts/gate-ab.sh --baseline "$CAND" --candidate "$CAND" --out "$O/aa" --pairs "$PAIRS" > "$O/aa.txt" 2>&1; aa=$?
sed -n '/^overall/,$p' "$O/aa.txt"; echo "AA_EXIT=$aa ($(( $(date +%s) - start ))s)"
echo "== candidate vs slow-raster (must be a regression on pane_raster)"; start=$(date +%s)
scripts/gate-ab.sh --baseline "$CAND" --candidate "$SLOW" --out "$O/slow" --pairs "$PAIRS" > "$O/slow.txt" 2>&1; sl=$?
sed -n '/^overall/,$p' "$O/slow.txt"; echo "SLOW_EXIT=$sl ($(( $(date +%s) - start ))s)"
echo "== candidate vs leak-close (must be a regression on close_heap_growth_kb)"; start=$(date +%s)
scripts/gate-ab.sh --baseline "$CAND" --candidate "$LEAK" --out "$O/leak" --pairs "$PAIRS" > "$O/leak.txt" 2>&1; lk=$?
sed -n '/^overall/,$p' "$O/leak.txt"; echo "LEAK_EXIT=$lk ($(( $(date +%s) - start ))s)"
grep -hE "invalid|no record|predates" "$O/aa.txt" "$O/slow.txt" "$O/leak.txt" | head -5
raster=$(python3 -c "import json; print(json.load(open('$O/slow/verdict.json'))['metrics']['pane_raster_us']['verdict'])")
growth=$(python3 -c "import json; print(json.load(open('$O/leak/verdict.json'))['metrics']['close_heap_growth_kb']['verdict'])")
echo "slow-raster pane_raster: $raster; leak-close close_heap_growth_kb: $growth"
[ "$aa" = 0 ] && [ "$sl" = 1 ] && [ "$lk" = 1 ] && [ "$raster" = regression ] && [ "$growth" = regression ] \
    && echo "AB_PROOF PASS" || { echo "AB_PROOF FAIL"; tail -15 "$O/aa.txt"; exit 1; }
