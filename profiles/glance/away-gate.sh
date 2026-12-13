#!/bin/sh
# Glance away gate (visible, real-cursor, final) on a Stage host. Run with:
#   stage run glance-away-gate --timeout 10000 -f profiles/glance/away-gate.sh
# No user approval: on a Stage host glance-gate synthesizes it ("stage-host"); the visible work
# happens in the hidden test session. `prepare --for away` runs first (hidden gate, hidden chain,
# hidden fidelity half, rehearsal), exactly as before a console away run.
set -u
# Journals: the gate names them itself (glance-gate-<run id>.jsonl); `proved` refuses any
# journal whose name does not match its run id, so never pass --journal into target/glance-gate.
# stage-include: env.sh
# The away run measures the dev bundle that `prepare` builds itself.
export VSESSION_FIXED="$PWD/dist/Glance Dev.app"
[ -d tools/vsession/peer/dist/GlancePeer.app ] || tools/vsession/peer/build.sh >/dev/null 2>&1

stamp=$(date +%Y%m%d-%H%M%S)
mkdir -p target/glance-gate
echo "prepare --for away..."
cargo run -q -p glance-gate -- prepare --for away ${GATE_ARGS:-} > "target/glance-gate/stage-prepare-$stamp.log" 2>&1
prc=$?
tail -25 "target/glance-gate/stage-prepare-$stamp.log"
echo "PREPARE_EXIT=$prc"
[ "$prc" -eq 0 ] || exit "$prc"
echo "run --mode away..."
cargo run -q -p glance-gate -- run --mode away ${GATE_ARGS:-} \
    > "target/glance-gate/stage-away-$stamp.log" 2>&1
rc=$?
grep -E "^verdict|^reason" "target/glance-gate/stage-away-$stamp.log"
sed -n '/^stages:/,$p' "target/glance-gate/stage-away-$stamp.log" | grep -E "^  [a-z]|FAIL|check .*fail" | head -80
echo "AWAY_EXIT=$rc log=target/glance-gate/stage-away-$stamp.log"
exit $rc
