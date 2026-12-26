#!/usr/bin/env bash
# Stage gate: the one verification tool for implementers, the lead and CI.
#
#   dev/gate.sh                 gate the committed HEAD of the current worktree, in place
#   dev/gate.sh --stress        ... plus 36 parallel stress runs (lead, before merging)
#   dev/gate.sh --rev <rev>     gate <rev> in a throwaway detached worktree with its own build dirs
#   dev/gate.sh --no-cross      skip the macOS cross-check (CI's native macOS job)
#   --variant <default|fake-backend>  run one build variant only (CI splits them into parallel
#                               jobs); default: both
#   --test-timeout <minutes>    deadline per full test run (default 20); a hang is a FAIL that
#                               names the tests still running, instead of a silent job timeout
#
# Every check must positively run; anything that cannot be measured is a FAIL, never a zero.
# The tree must be clean, so the verdict names exactly one commit. Tests run hermetically, like
# CI: an empty HOME and no XDG dirs. In place, the default and fake-backend builds use separate
# target dirs (target/, target-feature/) so neither overwrites the other's binaries.
set -uo pipefail

gate_args=("$@") # kept for the locked re-run below; parsing shifts them away
stress=0 cross=1 rev="" parallel="" test_timeout=20 variant=both
while [ $# -gt 0 ]; do
  case $1 in
    --stress) stress=1 ;;
    --no-cross) cross=0 ;;
    --rev) rev=${2:?--rev needs a revision}; shift ;;
    --parallel) parallel=${2:?--parallel needs a number}; shift ;;
    --variant) variant=${2:?--variant needs default or fake-backend}; shift
      case $variant in default | fake-backend) ;; *) echo "unknown variant: $variant" >&2; exit 2 ;; esac ;;
    --test-timeout) test_timeout=${2:?--test-timeout needs minutes}; shift ;;
    -h | --help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

fails=0
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }
command -v cargo >/dev/null || { echo "REFUSED: cargo not on PATH"; exit 2; }
renice -n 19 $$ >/dev/null 2>&1 || true # children inherit the lowest CPU priority
# One full gate at a time, machine-wide: two concurrent gates from different worktrees took the
# machine to 89°C. The gate re-runs itself under `flock -o`: flock holds the lock and closes it
# before running the gate, so no child (or leftover test process) ever holds it; a second gate
# waits. STAGE_GATE_LOCK overrides the lock path.
if [ -z "${STAGE_GATE_LOCKED:-}" ] && command -v flock >/dev/null 2>&1; then
  gate_lock=${STAGE_GATE_LOCK:-${XDG_RUNTIME_DIR:-/tmp}/stage-gate.lock}
  if ! flock -n "$gate_lock" true; then
    echo "gate: waiting for another gate to finish (lock $gate_lock)"
  fi
  exec flock -o "$gate_lock" env STAGE_GATE_LOCKED=1 bash "$0" "${gate_args[@]}"
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
export TMPDIR=${TMPDIR:-/tmp} CARGO_INCREMENTAL=0
# Stage's private-dir invariant applies to every ancestor of a private dir, and tests create
# theirs under TMPDIR: an ancestor that is not owned by root or us, or is group/other writable
# without the sticky bit, would fail those tests for an environmental reason. Refuse up front.
tmp_unsafe=$(python3 -I - "$TMPDIR" <<'PY'
import os, stat, sys
path, euid = os.path.realpath(sys.argv[1]), os.geteuid()
while True:
    st = os.lstat(path)
    if st.st_uid not in (0, euid) or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
        print(f"{path} (uid {st.st_uid}, mode {stat.S_IMODE(st.st_mode):04o})")
        break
    if path == "/":
        break
    path = os.path.dirname(path)
PY
) || { echo "REFUSED: cannot inspect TMPDIR $TMPDIR"; exit 2; }
[ -z "$tmp_unsafe" ] || { echo "REFUSED: TMPDIR ancestor $tmp_unsafe is not owned by root or you, or is group/other writable without the sticky bit; use a TMPDIR whose ancestors are safe (e.g. /tmp)"; exit 2; }
export CARGO_HOME=${CARGO_HOME:-$HOME/.cargo} RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup}
[ -d /proc ] && [ -f "$script_dir/target-guard.py" ] && { python3 -I "$script_dir/target-guard.py" >/dev/null || echo "note: guard reports busy dirs over budget"; }

if [ -n "$rev" ]; then
  repo=$(git -C "$script_dir/.." rev-parse --show-toplevel) || exit 2
  sha=$(git -C "$repo" rev-parse --verify "$rev^{commit}") || exit 2
  wt=$repo/.worktrees/gate-${sha:0:12}
  build=$repo/.worktrees/gate-${sha:0:12}-target
  git -C "$repo" worktree remove --force "$wt" 2>/dev/null
  git -C "$repo" worktree add -q --detach "$wt" "$sha" || exit 2
  target_default=$build/default target_feature=$build/feature logs=$repo/.worktrees/gate-${sha:0:12}-logs
else
  wt=$(git rev-parse --show-toplevel) || exit 2
  if [ -n "$(git -C "$wt" status --porcelain)" ]; then
    echo "REFUSED: $wt has uncommitted or untracked changes; commit first so the verdict names one commit"
    git -C "$wt" status --short | head -10
    exit 2
  fi
  sha=$(git -C "$wt" rev-parse HEAD)
  target_default=$wt/target target_feature=$wt/target-feature logs=$wt/target/gate-logs
  # In-place build dirs must be ignored, or the next run sees an untracked tree.
  for dir in target target-feature; do
    git -C "$wt" check-ignore -q "$dir/" || { echo "REFUSED: $dir/ is not git-ignored (expected /target* in .gitignore)"; exit 2; }
  done
fi
cd "$wt" || exit 2
mkdir -p "$logs" || exit 2
echo "gate ${sha:0:12} in $wt"
scrub_home=$(mktemp -d "$TMPDIR/gate-home-XXXXXX") || exit 2
active_group=""
cleanup() {
  # Stop a running test tree first, so nothing is still writing into the dirs being removed.
  if [ -n "$active_group" ]; then
    kill -TERM -- "-$active_group" 2>/dev/null; sleep 2; kill -KILL -- "-$active_group" 2>/dev/null
  fi
  for job in $(jobs -p); do kill -KILL "$job" 2>/dev/null; done # stress runs
  rm -rf "$scrub_home"
  if [ -n "$rev" ]; then
    cd / || true
    git -C "$repo" worktree remove --force "$wt" 2>/dev/null || { rm -rf "$wt"; git -C "$repo" worktree prune; }
    rm -rf "$build"
  fi
}
trap cleanup EXIT
trap 'exit 143' TERM INT HUP # a stopped gate still removes its worktree and build dirs

F=(--features stage/fake-backend,staged/fake-backend)
D() { CARGO_TARGET_DIR=$target_default cargo "$@"; }
X() { CARGO_TARGET_DIR=$target_feature cargo "$@"; }
hermetic() { env -u XDG_CONFIG_HOME -u XDG_STATE_HOME -u XDG_DATA_HOME -u XDG_CACHE_HOME -u XDG_RUNTIME_DIR HOME="$scrub_home" "$@"; }
DT() { hermetic env CARGO_TARGET_DIR="$target_default" cargo "$@"; }
XT() { hermetic env CARGO_TARGET_DIR="$target_feature" cargo "$@"; }

step() { # <label> <log> <command...>: record ok/FAIL from the command's exit status
  local label=$1 log=$2; shift 2
  if "$@" >"$logs/$log" 2>&1; then echo "ok   $label"; else bad "$label"; grep -E '^(error|warning)|-->|panicked' "$logs/$log" | head -8; fi
}
step "fmt" fmt.txt cargo fmt --all --check
want() { [ "$variant" = both ] || [ "$variant" = "$1" ]; } # <default|fake-backend>
want default && step "clippy default" clippy-default.txt D clippy -q --workspace --all-targets -- -D warnings
want fake-backend && step "clippy fake-backend" clippy-feature.txt X clippy -q --workspace --all-targets "${F[@]}" -- -D warnings
if [ "$cross" = 1 ]; then
  # macOS compile check from Linux: catches cfg and type differences before CI does.
  want default && step "macos check default" mac-default.txt D check -q --workspace --all-targets --target aarch64-apple-darwin
  want fake-backend && step "macos check fake-backend" mac-feature.txt X check -q --workspace --all-targets --target aarch64-apple-darwin "${F[@]}"
fi

with_deadline() { # <seconds> <log> <command...>: run in its own process group; 124 on timeout
  local limit=$1 log=$2 pid waited=0; shift 2
  set -m; "$@" >"$log" 2>&1 & pid=$!; set +m
  active_group=$pid
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$waited" -ge "$limit" ]; then
      kill -TERM -- "-$pid" 2>/dev/null; sleep 5; kill -KILL -- "-$pid" 2>/dev/null
      wait "$pid" 2>/dev/null; active_group=""; return 124
    fi
    sleep 5; waited=$((waited + 5))
  done
  wait "$pid"; local rc=$?; active_group=""; return $rc
}
tests() { # <name> <runner> [cargo args]: full --no-fail-fast run, counts summed from the output
  local name=$1 runner=$2 rc binaries passed failed log; shift 2
  log=$logs/test-$name.txt
  # Not -q: the log keeps each binary's name and libtest's "running for over 60 seconds" notes.
  with_deadline $((test_timeout * 60)) "$log" $runner test --workspace --no-fail-fast "$@"; rc=$?
  if [ "$rc" = 124 ]; then
    bad "tests $name: still running after ${test_timeout} min"
    echo "  last binary: $(grep -E '^ +Running ' "$log" | tail -1 | sed -E 's/^ +//')"
    grep -E 'has been running for over' "$log" | sed 's/^/  /' | tail -10
    return
  fi
  read -r binaries passed failed < <(grep -E '^test result' "$logs/test-$name.txt" | awk '{p += $4; f += $6; n++} END {print n + 0, p + 0, f + 0}')
  echo "tests $name: $passed passed, $failed failed in $binaries binaries (exit $rc)"
  if [ "$rc" != 0 ] || [ "$binaries" = 0 ] || [ "$failed" != 0 ]; then
    bad "tests $name"
    grep -E 'panicked at|^    [A-Za-z0-9_:]+$|^error' "$log" | head -10
  fi
}
want default && tests default DT
want fake-backend && tests fake-backend XT "${F[@]}"

startup() { # CLI start-up budget: median of 5 runs of a read-only command in an empty HOME
  local bin=$target_default/debug/stage limit_ms=500 ms
  want default || bin=$target_feature/debug/stage # a fake-backend-only run built only that variant
  [ -x "$bin" ] || { bad "startup: $bin was not built"; return; }
  if ! ms=$(python3 -I - "$bin" "$scrub_home" <<'PY'
import os, statistics, subprocess, sys, time
bin_path, home = sys.argv[1], sys.argv[2]
env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home}
runs = []
for _ in range(5):
    start = time.monotonic()
    subprocess.run([bin_path, "modes"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    runs.append((time.monotonic() - start) * 1000)
print(round(statistics.median(runs)))
PY
  ); then bad "startup: stage modes failed in an empty HOME"; return; fi
  echo "startup: stage modes median ${ms} ms (debug, limit ${limit_ms} ms)"
  [ "$ms" -le "$limit_ms" ] || bad "startup over budget"
}
startup

graph() { # <label> <expected count> <pattern> <cargo tree args...>
  local label=$1 want=$2 pattern=$3 out got; shift 3
  if ! out=$(D tree "$@" 2>&1); then bad "$label: cargo tree failed: $(tail -1 <<<"$out")"; return; fi
  [ -n "$out" ] || { bad "$label: empty cargo tree"; return; }
  got=$(grep -c -- "$pattern" <<<"$out")
  echo "$label: $got"
  [ "$got" = "$want" ] || bad "$label"
}
graph "staged default: injection features" 0 injection -p staged -e features
graph "staged fake-backend: injection features" 0 injection -p staged --features fake-backend -e features
graph "staged prod graph: stage-test-support" 0 stage-test-support -p staged -e normal
graph "staged prod graph: sanity (staged present)" 1 '^staged ' -p staged -e normal
tracked_build=$(git ls-files -- ':(glob)target*/**' | head -3)
if [ -n "$tracked_build" ]; then bad "build output is tracked: $tracked_build"; else echo "tracked build output: none"; fi
allows=$(git grep -c -E '#!?\[allow\(' -- 'crates/*.rs' | awk -F: '{s += $NF} END {print s + 0}')
echo "allow attributes: $allows"
[ "$allows" = 0 ] || bad "allow attributes"

if [ "$stress" = 1 ]; then
  # Stress catches timing flakiness. Exhaustive matrices (*_matrix_covers_*) are deterministic,
  # already ran above, and spawn parallel children, so stress skips them.
  n=${parallel:-$(nproc)}
  run_stress() { # <tag> <runner> [cargo args]
    local tag=$1 runner=$2 i; shift 2
    for i in $(seq 1 "$n"); do
      ($runner test -q --workspace "$@" -- --skip matrix_covers >"$logs/stress-$tag-$i.txt" 2>&1; echo $? >"$logs/stress-$tag-$i.rc") &
    done
    wait
  }
  rm -f "$logs"/stress-*
  kinds=""
  if want default; then for r in 1 2 3 4; do run_stress "d$r" DT; done; kinds="$kinds d"; fi
  if want fake-backend; then for r in 1 2; do run_stress "f$r" XT "${F[@]}"; done; kinds="$kinds f"; fi
  for kind in $kinds; do
    runs=$(ls "$logs"/stress-"$kind"*.rc 2>/dev/null | wc -l)
    failing=$(grep -Lx 0 "$logs"/stress-"$kind"*.rc 2>/dev/null | wc -l)
    echo "stress $kind: $failing/$runs failing"
    [ "$runs" -gt 0 ] && [ "$failing" = 0 ] || bad "stress $kind"
  done
  cat "$logs"/stress-*.txt | grep -E '^    [A-Za-z0-9_:]+$|panicked at' | cut -c1-200 | sort | uniq -c | head
fi

leftover=$(find "$scrub_home" -mindepth 1 -maxdepth 2 | head -3)
[ -z "$leftover" ] || echo "note: tests wrote into the hermetic HOME: $leftover"
if [ "$fails" = 0 ]; then
  echo "GATE PASS ${sha:0:12}"
  if [ -n "$rev" ]; then rm -rf "$logs"; fi # failed or stopped runs keep their logs
else echo "GATE FAIL ${sha:0:12} ($fails failing checks; logs in $logs)"; fi
[ "$fails" = 0 ]
