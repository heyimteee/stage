# Shared Stage-host setup for Glance profiles (sourced; runs as the stage account).
# Sets the checkout, the Stage host description and the hidden watcher, then warms the builds.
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

