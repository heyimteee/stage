#!/usr/bin/env bash
# Behaviour test for dev/target-guard.py against a throwaway repository (Linux; needs flock, setsid).
# Asserts: busy dirs (held by a process, cargo's lock, or a build tool in the worktree) are never
# touched; idle dirs are pruned then wiped; orphan and old Stage stray dirs are removed; recent or
# foreign stray dirs are kept; old sealed temp roots are removed; abandoned test processes with a
# deleted binary are stopped, others are not; source and worktrees stay intact.
set -euo pipefail
guard=$(cd "$(dirname "$0")" && pwd)/target-guard.py
S=$(mktemp -d "${TMPDIR:-/tmp}/stage-guardtest-XXXXXX")
pids=()
cleanup() {
  cd /; exec 9>&-
  kill "${pids[@]}" 2>/dev/null || true; pkill -f "$S/" 2>/dev/null || true
  for p in /proc/[0-9]*; do case "$(readlink "$p/cwd" 2>/dev/null)" in "$S"/*) [ "${p#/proc/}" = $$ ] || kill "${p#/proc/}" 2>/dev/null || true;; esac; done
  chmod -R u+rwx "$S" 2>/dev/null || true; rm -rf "$S"; }
trap cleanup EXIT
fail=0
expect() { # <label> <command...>: run the command directly; record ok/FAIL
  local label=$1; shift
  if "$@"; then echo "ok   $label"; else echo "FAIL $label"; fail=1; fi
}
absent() { local p; for p in "$@"; do [ ! -e "$p" ] || return 1; done; }
present() { local p; for p in "$@"; do [ -e "$p" ] || return 1; done; }
file_count_is() { local want=$1; shift; [ "$(find "$@" -type f | wc -l)" = "$want" ]; }

cd "$S"; git init -q repo; cd repo
mkdir -p crates/core; printf '[package]\nname = "stage-core"\nversion = "0.0.0"\n' > crates/core/Cargo.toml
printf '/target\n' > .gitignore; git add -A
git -c user.name=guard-test -c user.email= commit -q -m init
mkdir .worktrees; for w in idle held locked tooled reap; do git worktree add -q ".worktrees/$w"; done
mk() { # <dir> [crate]
  local t=$1; mkdir -p "$t/debug/deps" "$t/debug/incremental/x" "$t/debug/.fingerprint/${2:-stage-core}-0123456789abcdef"
  touch "$t/CACHEDIR.TAG" "$t/debug/.cargo-lock"
  head -c 3000000 /dev/urandom > "$t/debug/deps/old.rlib"; touch -d '5 hours ago' "$t/debug/deps/old.rlib"
  head -c 3000000 /dev/urandom > "$t/debug/deps/new.rlib"
  head -c 2000000 /dev/urandom > "$t/debug/incremental/x/a"
  head -c 1000000 /dev/urandom > "$t/debug/mybin"
}
for w in idle held locked tooled reap; do mk ".worktrees/$w/target"; done
mkdir -p .worktrees/idle/target/tmp/sealed; echo x > .worktrees/idle/target/tmp/sealed/f; chmod 500 .worktrees/idle/target/tmp/sealed
mkdir -p .worktrees/gone .worktrees/gate-target; mk .worktrees/gone/target; mk .worktrees/gate-target/default
T=$S/tmp; mkdir -p "$T/stg-old/sealed" "$T/stg-new" "$T/stg-mid"; touch -d '10 minutes ago' "$T/stg-mid"; echo x > "$T/stg-old/sealed/f"
chmod 500 "$T/stg-old/sealed" "$T/stg-old"; touch -d '3 hours ago' "$T/stg-old"
mk "$T/target-old"; mk "$T/target-new"; mk "$T/other-old" other-crate
for d in "$T/target-old" "$T/other-old"; do find "$d" -exec touch -h -d '3 hours ago' {} +; done

(cd .worktrees/held/target/debug && exec sleep 300) & pids+=($!)
exec 9>>.worktrees/locked/target/debug/.cargo-lock; flock -n 9  # held by this shell, no child
(cd .worktrees/tooled && exec -a cargo sleep 300) & pids+=($!)
R=$PWD/.worktrees/reap/target/debug/deps
alive() { # a live process runs from the copied binary t-<name> (deleted or not)
  local p; for p in /proc/[0-9]*; do
    case "$(readlink "$p/exe" 2>/dev/null)" in "$R/t-$1" | "$R/t-$1 (deleted)") return 0 ;; esac
  done; return 1
}
not_alive() { ! alive "$1"; }
# Copies of bash (sleep may be a multi-call binary that dispatches on its own name); `; :` keeps
# bash from exec-ing sleep, so each process keeps running from its copied binary.
for n in orphan tooled kept; do cp "$(command -v bash)" "$R/t-$n"; done
setsid -f "$R/t-orphan" -c 'sleep 301; :'; setsid -f "$R/t-kept" -c 'sleep 302; :'
# A build tool parent: bash re-executed with argv0 "cargo", running a script that starts the test binary.
printf '"%s" -c "sleep 303; :" &\nwait\n' "$R/t-tooled" > "$S/child.sh"
printf 'exec -a cargo bash "%s"\n' "$S/child.sh" > "$S/runner.sh"
setsid -f bash "$S/runner.sh"
sleep 1
for n in orphan tooled kept; do expect "test process t-$n started (precondition)" alive "$n"; done
rm "$R/t-orphan" "$R/t-tooled"

g() { python3 -I "$guard" --repo . --total-cap 1 --min-free 0 --temp-dir "$T" --temp-max-age 30 --process-max-age 0.001 \
      --state "$S/state.json" "$@" > "$S/out" || true; sed "s#$S/##g" "$S/out"; }
echo "--- pass 1 (dir cap 0.004G)"; g --dir-cap 0.004
I=.worktrees/idle/target/debug
expect "idle: incremental cache and stale deps pruned" absent "$I/incremental" "$I/deps/old.rlib"
expect "idle: fresh deps kept" present "$I/deps/new.rlib"
expect "orphan target of removed worktree removed" absent .worktrees/gone/target
expect "old Stage stray dir removed" absent "$T/target-old"
expect "recent stray and foreign stray kept" present "$T/target-new" "$T/other-old"
expect "old sealed temp root removed" absent "$T/stg-old"
expect "new temp root kept" present "$T/stg-new"
sleep 0.5
expect "orphaned test process stopped" not_alive orphan
expect "test process under cargo kept" alive tooled
expect "live-binary process kept" alive kept

echo "--- pass 2 (dir cap 0.001G)"; g --dir-cap 0.001
expect "idle and gate dirs wiped to the lock files (incl. read-only sealed test evidence)" \
  file_count_is 2 .worktrees/idle/target .worktrees/gate-target
expect "idle lock file kept" present "$I/.cargo-lock"
for w in held locked tooled; do
  expect "$w: untouched" present ".worktrees/$w/target/debug/deps/old.rlib" ".worktrees/$w/target/debug/incremental/x/a"
done
worktrees_intact() { [ "$(git worktree list | wc -l)" = 6 ] && [ -z "$(git -C .worktrees/idle status --short)" ]; }
expect "worktrees and sources intact" worktrees_intact
expect "report names each busy reason" python3 -I -c '
import json, sys
reasons = {b["reason"].split()[0] for b in json.load(open(sys.argv[1]))["busy"]}
sys.exit(not {"pid", "cargo", "build"} <= reasons)' "$S/state.json"
expect "10-minute-old temp root kept without temp pressure" present "$T/stg-mid"
echo "--- pass 3 (temp pressure: --min-free-temp beyond the temp fs size)"; g --dir-cap 1 --min-free-temp 100000
expect "under temp pressure: 10-minute-old root removed" absent "$T/stg-mid"
expect "under temp pressure: fresh root kept" present "$T/stg-new"
expect "temp pressure that cannot be relieved is reported" grep -q "STILL OVER BUDGET" "$S/out"
exit $fail
