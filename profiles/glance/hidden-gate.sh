#!/bin/sh
# Glance hidden gate on a Stage host. Run with:
#   stage run glance-hidden-gate --timeout 7000 -f profiles/glance/hidden-gate.sh
# Runs as the stage account (via the Stage runner). The checkout is synced first with
#   stage sync-src <glance checkout> dev/glance-v13/<STAGE_CHECKOUT>
# Environment (optional): STAGE_CHECKOUT (default stage-int), GATE_ARGS (extra glance-gate args).
set -u
. "$HOME/.stage-env"
CHECKOUT=${STAGE_CHECKOUT:-stage-int}
cd "$HOME/dev/glance-v13/$CHECKOUT" || { echo "missing checkout $CHECKOUT"; exit 1; }

# Stage host description for Glance's gate and tools.
export GLANCE_STAGE=1                         # Stage host profile (glance-gate HostProfile::Stage)
export VSESSION_INJECT=inproc                 # off-console session: in-process input delivery
export GLANCE_SIMULATED_NOTCH=38,790,790      # the 14" built-in panel's notch on the virtual display
export VSESSION_FIXED="$PWD/dist/Glance.app"
export VSESSION_CANARY027="$HOME/dev/glance-v13/canary027/dist/GlanceCanary027.app"
export VSESSION_PRE076="$HOME/dev/glance-v13/e2e-pre076/dist/GlanceE2EPre076.app"
export VSESSION_CANARY_ACT="$HOME/dev/glance-v13/t85-canary-activation/GlanceActivationCanary.app"

# Glance's hidden watcher (kills a test window that leaks above the hidden band).
hw="$HOME/dev/glance-v13/hidden-watch"
rm -f "$hw/VIOLATION"
if [ -f "$hw/watch.pid" ] && kill -0 "$(cat "$hw/watch.pid")" 2>/dev/null; then
    echo "watcher running"
else
    (cd "$hw" && exec nohup ./hidden-watch --interval 0.1 --seconds 43200 >/dev/null 2>&1 < /dev/null) &
    echo $! > "$hw/watch.pid"
    echo "watcher started"
fi

# Warm-up: the stages that build (settings-seam/clipping bundle the harness app, settings-matrix
# builds its test) budget for a warm target, as on the console. Build exactly those first.
echo "warm-up build..."
nice -n 5 scripts/bundle-macos.sh --harness > "$GLANCE_TMP_ROOT/warm-fixed.log" 2>&1 \
    || { tail -20 "$GLANCE_TMP_ROOT/warm-fixed.log"; exit 1; }
GLANCE_BUNDLE_ID=com.heyimteee.glance.dev GLANCE_APP_NAME="Glance Harness" \
    nice -n 5 scripts/bundle-macos.sh --harness > "$GLANCE_TMP_ROOT/warm-harness.log" 2>&1 \
    || { tail -20 "$GLANCE_TMP_ROOT/warm-harness.log"; exit 1; }
nice -n 5 cargo test -q -p glance-macos --test settings_interaction_live --no-run --locked --offline \
    > "$GLANCE_TMP_ROOT/warm-matrix.log" 2>&1 || { tail -20 "$GLANCE_TMP_ROOT/warm-matrix.log"; exit 1; }
tools/vsession/user-input/build.sh >/dev/null 2>&1   # an input of many stages; not started on Stage
echo "warm-up done"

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
