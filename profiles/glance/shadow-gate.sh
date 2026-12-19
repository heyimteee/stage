#!/bin/sh
# Glance Shadow payload (docs/SHADOW-SPEC.md). Runs on the real console panel in the console
# user's session; refuses Stage/virtual-panel environments. No machine-wide tools, no
# protected-app paths, no privilege changes.
set -u

refuse() { echo "shadow-gate: $*" >&2; exit 64; }

[ "${STAGE_SHADOW:-}" = "1" ] || refuse "STAGE_SHADOW=1 is required"
[ -n "${STAGE_SHADOW_HEARTBEAT:-}" ] || refuse "STAGE_SHADOW_HEARTBEAT is required"
if [ "${GLANCE_STAGE:-}" = "1" ]; then
    refuse "refusing with GLANCE_STAGE=1 (must run on the real physical panel)"
fi
if [ -n "${GLANCE_SIMULATED_NOTCH:-}" ]; then
    refuse "refusing with GLANCE_SIMULATED_NOTCH (must run on the real physical panel)"
fi

ROOT="${SHADOW_GLANCE_ROOT:-$PWD}"
APP="${SHADOW_GLANCE_APP:-$ROOT/dist/Glance.app}"
[ -f "$ROOT/scripts/gate-settings.sh" ] || refuse "no scripts/gate-settings.sh under SHADOW_GLANCE_ROOT=$ROOT"
[ -d "$APP" ] || refuse "missing Glance app at $APP"
BID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null) \
    || refuse "cannot read CFBundleIdentifier from $APP/Contents/Info.plist"
[ "$BID" = "com.heyimteee.glance.dev" ] || refuse "bundle id '$BID' is not com.heyimteee.glance.dev"

LOG_DIR="${GLANCE_TMP_ROOT:-${TMPDIR:-/tmp}}"
LOG=$(mktemp "$LOG_DIR/glance-shadow-settings.XXXXXX") || refuse "cannot make temp log under $LOG_DIR"
HB_PID=""
cleanup() {
    if [ -n "${HB_PID:-}" ]; then
        kill "$HB_PID" 2>/dev/null || true
        wait "$HB_PID" 2>/dev/null || true
    fi
    rm -f "$LOG" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$(dirname "$STAGE_SHADOW_HEARTBEAT")" 2>/dev/null || true
date +%s > "$STAGE_SHADOW_HEARTBEAT" 2>/dev/null \
    || refuse "cannot write heartbeat file $STAGE_SHADOW_HEARTBEAT"
(
    while :; do
        date +%s > "$STAGE_SHADOW_HEARTBEAT" 2>/dev/null || true
        sleep 2
    done
) &
HB_PID=$!

cd "$ROOT" || refuse "cannot enter $ROOT"
"$ROOT/scripts/gate-settings.sh" --hidden > "$LOG" 2>&1
rc=$?
echo "shadow-gate: settings rc=$rc log=$LOG"
grep -E '^GATE ' "$LOG" | tail -n 160 || true
exit "$rc"
