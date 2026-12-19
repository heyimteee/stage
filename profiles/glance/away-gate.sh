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
if [ "$prc" -ne 0 ]; then
    echo "--- prepare soak diagnostics"
    ev_root=$(python3 scripts/evidence_archive.py root 2>/dev/null || true)
    soak_dir=""
    if [ -n "$ev_root" ]; then
        soak_dir=$(find "$ev_root/runs/hidden" "$ev_root/hidden" -mindepth 1 -maxdepth 1 -type d -iname '*soak*' -exec ls -dt {} + 2>/dev/null | head -n 1 || true)
    fi
    if [ -n "$soak_dir" ] && [ -d "$soak_dir" ]; then
        echo "soak_dir=$soak_dir"
        if [ -f "$soak_dir/progress.log" ]; then
            echo "--- soak progress.log (tail -n 40)"
            tail -n 40 "$soak_dir/progress.log" 2>/dev/null || true
        else
            echo "progress.log missing in $soak_dir"
        fi
        python3 - "$soak_dir" <<'PY' || true
import json
import sys
from pathlib import Path

soak = Path(sys.argv[1])
files = sorted(set(list(soak.glob("*-chain.txt")) + list(soak.glob("*-fresh*.txt"))))


def payload(text):
    decoder = json.JSONDecoder()
    for marker in ("\n{\n", "{\n"):
        start = text.find(marker)
        while start >= 0:
            at = start + (1 if marker.startswith("\n") else 0)
            try:
                value, _ = decoder.raw_decode(text[at:])
                if isinstance(value, dict):
                    return value
            except ValueError:
                pass
            start = text.find(marker, start + 1)
    return None


if not files:
    print("no *-chain.txt or *-fresh*.txt files in soak dir")
failed = 0
for path in files:
    text = path.read_text(errors="replace")
    data = payload(text)
    if data is None:
        print("--- %s non-JSON output (last 10 lines)" % path.name)
        for line in text.splitlines()[-10:]:
            print("  %s" % line)
        failed += 1
        continue
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list):
        scenarios = [data]
    shown = False
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            continue
        checks = scenario.get("checks")
        if not isinstance(checks, list):
            checks = []
        bad = [check for check in checks if isinstance(check, dict) and not check.get("ok")]
        reported = scenario.get("fail", 0)
        reported = reported if isinstance(reported, int) else 0
        if not bad and reported <= 0:
            continue
        shown = True
        failed += 1
        print(
            "--- %s scenario=%s fail=%s pass=%s"
            % (
                path.name,
                scenario.get("scenario", data.get("scenario", "?")),
                reported,
                scenario.get("pass", "?"),
            )
        )
        for check in bad:
            print(
                "  check_id=%s detail=%s"
                % (
                    check.get("id", "?"),
                    json.dumps(check.get("detail"), sort_keys=True, separators=(",", ":")),
                )
            )
        if not bad:
            print("  no failed checks named; reported fail=%s" % reported)
    if data.get("ok") is False and not shown:
        print("--- %s ok=false (no failed scenario detail)" % path.name)
        failed += 1
print("failing entries=%s" % failed)
PY
    else
        echo "no soak directory under ${ev_root:-<missing evidence root>}/runs/hidden or ${ev_root:-<missing evidence root>}/hidden"
    fi
fi
[ "$prc" -eq 0 ] || exit "$prc"
echo "run --mode away..."
cargo run -q -p glance-gate -- run --mode away ${GATE_ARGS:-} \
    > "target/glance-gate/stage-away-$stamp.log" 2>&1
rc=$?
log="target/glance-gate/stage-away-$stamp.log"
verdict_lines=$(grep -E "^verdict|^reason" "$log" || true)
if [ -n "$verdict_lines" ]; then
    printf '%s\n' "$verdict_lines"
fi
sed -n '/^stages:/,$p' "$log" | grep -E "^  [a-z]|FAIL|check .*fail" | head -80
echo "AWAY_EXIT=$rc log=$log"
# Always show the final block's verdict lines, even when the stage list is long.
grep -E '^(FINAL:|settings memory:|warnings:|not judged:|not run:)' "$log" | head -20
if [ "$rc" -ne 0 ]; then
    if [ -z "$verdict_lines" ]; then
        echo "--- away preflight/error output"
        tail -n 30 "$log"
    fi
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
    if [ -z "$ab_out" ]; then
        echo "--- settings-ab not run in this invocation"
    elif [ -n "$ab_json" ] && [ -f "$ab_json" ]; then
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
