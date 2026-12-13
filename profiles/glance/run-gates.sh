#!/bin/sh
# Glance gate flow on Stage (runs on the Linux host). The flow owns the stage's lifecycle:
#   stage up -> sync the checkout -> run the gates -> stage down, on every exit path.
# The stage's ~1.5-1.8 GB per-user session therefore exists only while gates run.
#
#   run-gates.sh [hidden|away|all] [GLANCE_CHECKOUT]
#     hidden  the hidden gate (40 stages, ~16 min)
#     away    prepare --for away (includes the hidden gate) + the away run (~35 min)
#     all     same as away (away's prepare already runs the hidden gate)
#     away-diag  each remaining away stage on its own, reporting all (diagnosis; never certifies)
#     ab-proof   ADR 0014 proofs: A/A passes, the slow-raster canary fails
#     repeat     one away stage N times (REPEAT_STAGE, REPEAT_N, REPEAT_PRE/REPEAT_POST hooks)
# Environment: STAGE_CHECKOUT (stage-side checkout name, default stage-int), GATE_ARGS.
# Exit code: 0 when the gates pass, non-zero otherwise (70: passed but `stage down` failed). `stage down` refuses while any other stage job still runs, so two
# overlapping flows cannot pull the session from under each other (the later down then succeeds).
set -u
MODE=${1:-away}
SRC=${2:-$HOME/dev/glance-v13-work/wt/stage}
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECKOUT=${STAGE_CHECKOUT:-stage-int}
case "$MODE" in hidden|away|all|away-diag|repeat|ab-proof) ;; *) echo "usage: $0 [hidden|away|all|away-diag|repeat|ab-proof] [checkout]" >&2; exit 64 ;; esac
[ -d "$SRC" ] || { echo "no checkout at $SRC" >&2; exit 64; }

down() {
    rc=$?
    trap - EXIT INT TERM HUP
    echo "== stage down"
    if ! stage down; then
        echo "stage down did not complete (see above); the stage stays up" >&2
        [ "$rc" -eq 0 ] && rc=70
    fi
    exit "$rc"
}

# Traps first: a half-finished `stage up` is also taken down.
trap down EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
echo "== stage up"
stage up > /dev/null || { echo "stage up failed" >&2; exit 69; }

echo "== sync $SRC -> dev/glance-v13/$CHECKOUT"
synced=$(stage sync-src "$SRC" "dev/glance-v13/$CHECKOUT" 2>&1) || { echo "$synced" >&2; exit 1; }
echo "$synced" | tail -1

case "$MODE" in
hidden) stage run glance-hidden-gate --timeout 8800 -f "$DIR/hidden-gate.sh" ;;
away|all) stage run glance-away-gate --timeout 10000 -f "$DIR/away-gate.sh" ;;
away-diag) stage run glance-away-diag --timeout 7200 -f "$DIR/away-diag.sh" ;;
ab-proof) stage run glance-ab-proof --timeout 10000 -f "$DIR/ab-proof.sh" ;;
repeat)
    # The job ships as one script, so the Linux-side choices are written into a copy of it.
    tmp=$(mktemp -d); cp "$DIR/env.sh" "$tmp/"
    # REPEAT_PRE / REPEAT_POST: shell run in the stage before the runs / after them (experiments).
    { echo "REPEAT_STAGE='${REPEAT_STAGE:-away.settings.visible}'"; echo "REPEAT_N='${REPEAT_N:-5}'"
      printf 'repeat_pre() {\n%s\n:\n}\nrepeat_post() {\n%s\n:\n}\n' "${REPEAT_PRE:-}" "${REPEAT_POST:-}"
      cat "$DIR/stage-repeat.sh"; } > "$tmp/stage-repeat.sh"
    stage run glance-stage-repeat --timeout 10000 -f "$tmp/stage-repeat.sh"; rrc=$?; rm -rf "$tmp"; exit "$rrc" ;;
esac
