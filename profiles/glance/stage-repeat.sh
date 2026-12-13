#!/bin/sh
# Repeat one stage of the away plan N times on a Stage host with the plan's exact command and
# environment (glance-gate plan --mode away --json), for calibration data. Never certifies.
# Environment: REPEAT_STAGE (default away.settings.visible), REPEAT_N (default 5).
set -u
# stage-include: env.sh
export VSESSION_FIXED="$PWD/dist/Glance Dev.app"
ID=${REPEAT_STAGE:-away.settings.visible}; N=${REPEAT_N:-5}
O=/tmp/glance-stage/repeat; rm -rf "$O"; mkdir -p "$O"
cargo run -q -p glance-gate -- plan --mode away --json > "$O/plan.json" 2>"$O/plan.err" || { tail -5 "$O/plan.err"; exit 1; }
hw="$HOME/dev/glance-v13/hidden-watch"
restart_watcher() {
    rm -f "$hw/STOP" "$hw/VIOLATION"
    (cd "$hw" && exec nohup ./hidden-watch --interval 0.1 --seconds 43200 >/dev/null 2>&1 < /dev/null) &
    echo $! > "$hw/watch.pid"
}
command -v repeat_pre >/dev/null 2>&1 || repeat_pre() { :; }
command -v repeat_post >/dev/null 2>&1 || repeat_post() { :; }
trap 'repeat_post; restart_watcher' EXIT
echo "== pre"; repeat_pre
echo stop > "$hw/STOP"; for i in $(seq 1 20); do kill -0 "$(cat "$hw/watch.pid")" 2>/dev/null || break; sleep 0.5; done
python3 - "$O" "$ID" "$N" <<'PY'
import json, os, subprocess, sys, time
out, sid, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
d = json.load(open(f"{out}/plan.json"))
stages = d.get("stages") or d.get("plan", {}).get("stages")
st = next(p.get("stage", p) for p in stages if p.get("stage", p)["id"] == sid)
a = st["action"]; c = a.get("Command", {}).get("command") or a.get("command") or a
env = dict(os.environ); env.update(c.get("env") or {})
for i in range(1, n + 1):
    t = time.time()
    with open(f"{out}/run-{i}.txt", "w") as f:
        rc = subprocess.call([c["program"], *c["args"]], env=env, stdout=f, stderr=subprocess.STDOUT, cwd=c.get("cwd") or None)
    print(f"run {i}: rc={rc} {time.time()-t:.0f}s", flush=True)
PY
# The stage is usually taken down right after this job, so the summary goes into the job output.
echo "== GATE fail / accepted lines per run (metric value ceiling)"
for f in "$O"/run-*.txt; do
    [ -e "$f" ] || continue
    echo "-- $(basename "$f")"
    grep -hE "GATE (fail|accepted)=" "$f" | sed -E 's/^.*GATE //' | cut -c1-140 | awk '!seen[$0]++'
    # Every value, passes included: the pane stages from build_stages, and the open footprint.
    grep -hE "GATE build_stages=" "$f" | head -1 | grep -oE '\("(pane_build|pane_layout|pane_raster|window|present)", [0-9]+\)' | tr -d '()"' | tr '\n' ' '
    grep -hoE "open_first_mb=[0-9.]+" "$f" | head -1; echo
    # Main-thread CPU for the same stages (harness builds that log it): wall >> cpu = waiting.
    grep -hE "GATE build_stages_cpu=" "$f" | head -1 | grep -oE '\("(pane_build|pane_layout|pane_raster|window|present)", [0-9]+\)' | tr -d '()"' | sed 's/^/cpu:/' | tr '\n' ' '; echo
done
echo "outputs: $O"
