#!/bin/sh
# Glance hidden gate on a Stage host. Run with:
#   stage run glance-hidden-gate --timeout 7000 -f profiles/glance/hidden-gate.sh
# Runs as the stage account (via the Stage runner). The checkout is synced first with
#   stage sync-src <glance checkout> dev/glance-v13/<STAGE_CHECKOUT>
# Environment (optional): STAGE_CHECKOUT (default stage-int), GATE_ARGS (extra glance-gate args).
set -u
# stage-include: env.sh

stamp=$(date +%Y%m%d-%H%M%S)
mkdir -p target/glance-gate
# shellcheck disable=SC2086
cargo run -q -p glance-gate -- run --journal "target/glance-gate/stage-$stamp.jsonl" ${GATE_ARGS:-} \
    > "target/glance-gate/stage-$stamp.log" 2>&1
rc=$?
grep -E "^verdict|^reason" "target/glance-gate/stage-$stamp.log"
sed -n '/^not applicable/,/^preflight:/p' "target/glance-gate/stage-$stamp.log" | grep -v "^preflight:"
sed -n '/^stages:/,$p' "target/glance-gate/stage-$stamp.log" | grep -E "^  [a-z]|FAIL|not stored" | head -120
echo "GATE_EXIT=$rc journal=target/glance-gate/stage-$stamp.jsonl"
exit $rc
