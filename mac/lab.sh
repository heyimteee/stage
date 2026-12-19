#!/bin/bash
# Stage console-side lab helper. Runs as the CONSOLE user over ssh, read-only towards the console
# session: it starts/stops the watchdog (frame-clock probe + WindowServer stall stream), takes
# process snapshots, and reports. It never opens windows, posts events, or kills processes it did
# not start.
#
#   lab.sh watch-start [SECONDS] | watch-stop | watch-alive
#   lab.sh event NAME                       # mark a stage event (login/logout) for stall attribution
#   lab.sh report [FROM_EPOCH [TO_EPOCH]]   # JSON verdict for a time window
#   lab.sh snap LABEL                       # console + stage process snapshot (one JSON line summary)
#   lab.sh diff A B                         # what changed in the console session between snapshots
#   lab.sh stage-session                    # 1 if the stage account has a GUI session
set -u
cd "$(dirname "$0")" || exit 1
mkdir -p watch snaps
STAGE_UID="${STAGE_UID:-502}"
CONSOLE_USER="$(id -un)"

alive() { [ -f "watch/$1.pid" ] && kill -0 "$(cat "watch/$1.pid")" 2>/dev/null; }

case "${1:-}" in
watch-start)
  secs="${2:-86400}"
  if alive probe && alive stalls; then echo "watchdog already running"; exit 0; fi
  [ -f watch/probe.pid ] && kill "$(cat watch/probe.pid)" 2>/dev/null
  [ -f watch/stalls.pid ] && kill "$(cat watch/stalls.pid)" 2>/dev/null
  ts=$(date +%Y%m%d-%H%M%S)
  for f in watch.jsonl stalls.log events.log; do [ -s "watch/$f" ] && mv "watch/$f" "watch/$ts-$f"; done
  ls -t watch/2*-watch.jsonl 2>/dev/null | tail -n +4 | sed 's/-watch.jsonl$//' | while read -r old; do rm -f "$old"-*; done
  # Background only the simple commands, with all three fds redirected, so nothing keeps the
  # caller's (ssh) output open.
  cd watch || exit 1
  nohup nice -n 10 ../watchprobe "$secs" > watch.jsonl 2> watch.err < /dev/null &
  echo $! > probe.pid
  nohup /usr/bin/timeout "$((secs + 10))" /usr/bin/log stream --style compact --predicate \
     'process == "WindowServer" AND (eventMessage CONTAINS "synchronize timed out" OR eventMessage CONTAINS "Display reconfiguration sync timeout" OR eventMessage CONTAINS "Failed to create mirror modes")' \
     > stalls.log 2>&1 < /dev/null &
  echo $! > stalls.pid
  cd .. || exit 1
  sleep 2
  alive probe && alive stalls && echo "watchdog started" || { echo "watchdog failed to start"; exit 1; }
  ;;
watch-stop)
  for p in probe stalls; do
    if alive "$p"; then pid=$(cat "watch/$p.pid"); comm=$(ps -o comm= -p "$pid")
      case "$comm" in *watchprobe*|*timeout*|*log*) kill "$pid";; *) echo "pid $pid is $comm, not ours; left alone";; esac
    fi
  done
  echo "watchdog stopped"
  ;;
watch-alive)
  if alive probe && alive stalls; then echo 1; else echo 0; fi
  ;;
event)
  echo "$(date +%s) ${2:-mark}" >> watch/events.log
  ;;
report)
  /usr/bin/python3 - "${2:-0}" "${3:-99999999999}" <<'PY'
import json, sys, time, datetime, os
lo, hi = float(sys.argv[1]), float(sys.argv[2])
wins = []
for l in open("watch/watch.jsonl") if os.path.exists("watch/watch.jsonl") else []:
    if '"epoch"' in l:
        x = json.loads(l)
        if lo <= x["epoch"] <= hi: wins.append(x)
events = []
if os.path.exists("watch/events.log"):
    for l in open("watch/events.log"):
        p = l.split()
        if len(p) >= 2: events.append((float(p[0]), p[1]))
year = datetime.date.today().year
stalls = []
if os.path.exists("watch/stalls.log"):
    for l in open("watch/stalls.log"):
        if not l.startswith(str(year)): continue
        try: t = datetime.datetime.strptime(l[:19], "%Y-%m-%d %H:%M:%S").timestamp()
        except ValueError: continue
        if lo <= t <= hi: stalls.append(t)
def near_event(t): return any(abs(t - e) <= 15 for e, _ in events)
explained = [t for t in stalls if near_event(t)]
unexplained = [t for t in stalls if not near_event(t)]
displays = sorted({w["displays"] for w in wins})
alive = all(os.path.exists(f"watch/{p}.pid") and os.system(f"kill -0 $(cat watch/{p}.pid) 2>/dev/null") == 0 for p in ("probe", "stalls"))
hb = open("watch/heartbeat").read().strip() if os.path.exists("watch/heartbeat") else "0"
r = {
    "alive": alive, "heartbeat_age_s": int(time.time() - float(hb or 0)), "windows": len(wins),
    "p99_max_ms": max((w["p99_ms"] for w in wins), default=None),
    "max_frame_ms": max((w["max_ms"] for w in wins), default=None),
    "over12": sum(w["over12"] for w in wins), "over50": sum(w["over50"] for w in wins),
    "ws_cpu_max": max((w["ws_cpu_max"] for w in wins), default=None),
    # 10 s windows with console HID input: the console user was active during this window.
    "console_input_windows": sum(1 for w in wins if w.get("hid_idle_min_s", 1e9) < 10),
    "displays": displays, "stall_lines": len(stalls),
    "stall_lines_at_stage_events": len(explained), "stall_lines_unexplained": len(unexplained),
}
problems = []
if not alive: problems.append("watchdog not running")
if len(displays) > 1: problems.append("console display configuration changed")
if r["over50"]: problems.append(f"{r['over50']} console frames > 50 ms")
if unexplained: problems.append(f"{len(unexplained)} WindowServer stall lines not at a stage login/logout")
if not wins: problems.append("no watchdog samples in window")
r["verdict"] = "clean" if not problems else "attention"
r["problems"] = problems
print(json.dumps(r))
PY
  ;;
snap)
  label="${2:?label}"
  ps -axo uid=,user=,pid=,rss=,lstart=,comm= > "snaps/$label.txt"
  /usr/bin/python3 - "$label" "$STAGE_UID" "$CONSOLE_USER" <<'PY'
import sys, json
label, suid, cu = sys.argv[1], sys.argv[2], sys.argv[3]
c = s = cm = sm = 0
for l in open(f"snaps/{label}.txt"):
    p = l.split(None, 9)
    if len(p) < 10: continue
    if p[1] == cu: c += 1; cm += int(p[3])
    elif p[0] == suid: s += 1; sm += int(p[3])
print(json.dumps({"label": label, "console_procs": c, "console_rss_mb": cm // 1024, "stage_procs": s, "stage_rss_mb": sm // 1024}))
PY
  ;;
diff)
  /usr/bin/python3 - "${2:?A}" "${3:?B}" "$CONSOLE_USER" <<'PY'
import sys, json, collections
a_l, b_l, cu = sys.argv[1], sys.argv[2], sys.argv[3]
NOISE = {"ps", "awk", "sh", "bash", "zsh", "sshd-session", "python3", "Python", "sleep", "grep", "sed", "sort",
         "uniq", "head", "tee", "log", "timeout", "cat", "mv", "date", "lab.sh", "kill"}
def load(n):
    d = {}
    for l in open(f"snaps/{n}.txt"):
        p = l.split(None, 9)
        if len(p) < 10 or p[1] != cu: continue
        name = p[9].strip().split("/")[-1][:60]
        if name in NOISE or name.startswith("sshd-session"): continue
        d[p[2]] = (int(p[3]), name)
    return d
a, b = load(a_l), load(b_l)
started = [b[p] for p in b if p not in a]
ended = [a[p] for p in a if p not in b]
names_a = collections.Counter(n for _, n in a.values())
restarted = [n for _, n in started if n in {m for _, m in ended}]
extra = [n for _, n in started if names_a.get(n, 0) > 0 and n not in restarted]
print(json.dumps({
    "started": len(started), "started_mb": sum(r for r, _ in started) // 1024,
    "ended": len(ended), "ended_mb": sum(r for r, _ in ended) // 1024,
    "restarted": sorted(set(restarted)), "extra_copies": sorted(set(extra)),
    "top_started": [f"{n} {r // 1024}MB" for r, n in sorted(started, reverse=True)[:10]],
}))
PY
  ;;
stage-session)
  ps -axo uid=,comm= | awk -v u="$STAGE_UID" '$1==u && /loginwindow/ {n++} END {print (n>0)?1:0}'
  ;;
panel-info)
  [ -x ./panelprobe ] || { echo '{"error":"panelprobe missing"}'; exit 1; }
  ./panelprobe
  ;;
shadow-preflight)
  /usr/bin/python3 - <<'PY'
import json, os, re, subprocess, time
lab = os.getcwd()
def alive(name):
    p = os.path.join(lab, "watch", name + ".pid")
    try:
        pid = int(open(p).read().strip())
        if pid > 1:
            os.kill(pid, 0)
            return True, pid
    except Exception:
        pass
    return False, 0
probe_alive, _ = alive("probe")
stalls_alive, _ = alive("stalls")
watch_alive = probe_alive and stalls_alive
hw = os.environ.get("SHADOW_HIDDEN_WATCH", os.path.expanduser("~/dev/glance-v13/hidden-watch"))
hw_pid = 0
hw_running = False
try:
    hw_pid = int(open(os.path.join(hw, "watch.pid")).read().strip())
    if hw_pid > 1:
        os.kill(hw_pid, 0)
        hw_running = True
except Exception:
    hw_running = False
watcher_violation = os.path.exists(os.path.join(hw, "VIOLATION"))
cs = ""
try:
    cs = subprocess.run([os.path.join(lab, "consolestate")], capture_output=True, text=True, timeout=5).stdout.strip()
except Exception as e:
    cs = "error: %s" % e
front_bundle = None
front_pid = None
m = re.search(r"front=(.*?)(?:\((\d+)\))?$", cs)
if m:
    front_bundle = m.group(1) or None
    if m.group(2):
        front_pid = int(m.group(2))
panel = None
panel_error = None
try:
    pp = subprocess.run([os.path.join(lab, "panelprobe")], capture_output=True, text=True, timeout=10)
    if pp.returncode == 0:
        panel = json.loads(pp.stdout.strip())
    else:
        panel_error = (pp.stderr.strip() or ("exit %d" % pp.returncode))
except Exception as e:
    panel_error = str(e)
lock_path = os.path.join(lab, "shadow.lock")
lock_present = os.path.exists(lock_path)
lock_text = None
lock_age_s = None
if lock_present:
    try:
        lock_text = open(lock_path).read().strip()[:200]
        lock_age_s = max(0, int(time.time() - os.path.getmtime(lock_path)))
    except Exception:
        pass
active_call_or_device = False
try:
    pm_out = subprocess.run(["/usr/bin/pmset", "-g", "assertions"], capture_output=True, text=True, timeout=5).stdout
    call_re = re.compile(r"\((Zoom|FaceTime|Teams|Webex|Slack|Discord)[^)]*\)")
    for line in pm_out.splitlines():
        if ("PreventUserIdleDisplaySleep" in line or "PreventUserIdleSystemSleep" in line) and call_re.search(line):
            active_call_or_device = True
            break
except Exception:
    pass
print(json.dumps({
    "watch_alive": watch_alive,
    "watcher_running": hw_running,
    "watcher_violation": watcher_violation,
    "hidden_watch": {"dir": hw, "pid": hw_pid, "running": hw_running, "violation": watcher_violation},
    "consolestate": cs,
    "frontmost": {"bundle": front_bundle, "pid": front_pid},
    "panel": panel,
    "panel_error": panel_error,
    "shadow_lock_present": lock_present,
    "shadow_lock": lock_text,
    "shadow_lock_age_s": lock_age_s,
    "active_call_or_device": active_call_or_device,
}))
PY
  ;;
*)
  sed -n '2,15p' "$0"; exit 2
  ;;
esac
