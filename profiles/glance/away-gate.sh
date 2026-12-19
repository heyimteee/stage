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
log="target/glance-gate/stage-away-$stamp.log"
echo "AWAY_EXIT=$rc log=$log"
# Always show the final block's verdict lines, even when the stage list is long.
grep -E '^(FINAL:|settings memory:|warnings:|not judged:|not run:)' "$log" | head -20
if [ "$rc" -ne 0 ]; then
    echo "--- failed stage output"
    awk '
        /^  [A-Za-z0-9._-]+[ \t]+/ {
            stage = $1
            failed = ($0 ~ /[ \t](FAIL\(|not finished|invalid\()/)
        }
        /^      output: / && failed { print substr($0, 15) }
    ' "$log" | while IFS= read -r out_file; do
        if [ -f "$out_file" ]; then
            echo "--- $out_file (tail)"
            tail -n 40 "$out_file"
        else
            echo "--- $out_file (missing)"
        fi
    done
    ab_out=$(awk '
        /^  away\.settings\.ab[ \t]/ { inab = 1; next }
        /^  [A-Za-z0-9._-]+[ \t]/ { inab = 0 }
        inab && /^      output: / { print substr($0, 15); exit }
    ' "$log")
    ab_json=""
    if [ -n "$ab_out" ]; then
        case "$ab_out" in
            */verdict.json) ab_json=$ab_out ;;
            */settings-ab.txt) ab_json="${ab_out%/settings-ab.txt}/settings-ab/verdict.json" ;;
            *) ab_json="$(dirname -- "$ab_out")/settings-ab/verdict.json" ;;
        esac
    fi
    if [ -z "$ab_json" ] || [ ! -f "$ab_json" ]; then
        ab_json=$(ls -t target/glance-gate/away/glance-gate-*/settings-ab/verdict.json 2>/dev/null | head -1)
    fi
    if [ -n "$ab_json" ] && [ -f "$ab_json" ]; then
        echo "--- settings-ab $ab_json"
        python3 - "$ab_json" <<'PY' || true
import json
import sys

try:
    with open(sys.argv[1]) as handle:
        data = json.load(handle)
except Exception as error:
    print("settings-ab verdict unreadable: %s" % error)
    sys.exit(0)

print("settings-ab overall: %s pairs=%s" % (data.get("overall"), data.get("pairs")))
for name, record in (data.get("metrics") or {}).items():
    verdict = record.get("verdict")
    if verdict in ("pass", "advisory"):
        continue

    def show(value):
        return "%.4g" % value if isinstance(value, float) else value

    print(
        "  %s: verdict=%s ratio=%s delta=%s ci95=%s p=%s baseline=%s candidate=%s n=%s"
        % (
            name,
            verdict,
            show(record.get("median_ratio")),
            show(record.get("median_delta")),
            record.get("ci95"),
            show(record.get("wilcoxon_p")),
            show(record.get("baseline_median")),
            show(record.get("candidate_median")),
            record.get("n_pairs"),
        )
    )
PY
    else
        echo "--- settings-ab verdict not present"
    fi
fi
exit $rc
