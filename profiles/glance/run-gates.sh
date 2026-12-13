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
# Settings passed into the job when set: GATE_ARGS, GLANCE_GATE_AB_BASE_REF, GLANCE_GATE_AB_PAIRS,
#   GLANCE_GATE_AB_MAX_PAIRS, AB_PAIRS, REPEAT_STAGE, REPEAT_N.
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

# Jobs ship as one script, so Linux-side settings are written into a copy of the profile:
# only these names, only when set.
PASS_ENV="GATE_ARGS GLANCE_GATE_AB_BASE_REF GLANCE_GATE_AB_PAIRS GLANCE_GATE_AB_MAX_PAIRS AB_PAIRS REPEAT_STAGE REPEAT_N"
run_profile() {
    name=$1 file=$2 timeout=$3
    tmp=$(mktemp -d); cp "$DIR/env.sh" "$tmp/"
    {
        for v in $PASS_ENV; do
            eval "val=\${$v-}"
            [ -n "$val" ] && printf "export %s='%s'\n" "$v" "$(printf '%s' "$val" | sed "s/'/'\\\\''/g")"
        done
        if [ "$file" = stage-repeat.sh ]; then
            printf 'repeat_pre() {\n%s\n:\n}\nrepeat_post() {\n%s\n:\n}\n' "${REPEAT_PRE:-}" "${REPEAT_POST:-}"
        fi
        cat "$DIR/$file"
    } > "$tmp/$file"
    stage run "$name" --timeout "$timeout" -f "$tmp/$file"; rrc=$?
    rm -rf "$tmp"
    return "$rrc"
}

case "$MODE" in
hidden) run_profile glance-hidden-gate hidden-gate.sh 8800 ;;
away|all) run_profile glance-away-gate away-gate.sh 10000 ;;
away-diag) run_profile glance-away-diag away-diag.sh 7200 ;;
ab-proof) run_profile glance-ab-proof ab-proof.sh 10000 ;;
repeat) run_profile glance-stage-repeat stage-repeat.sh 10000 ;;
esac
