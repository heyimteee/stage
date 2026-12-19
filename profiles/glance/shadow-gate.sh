#!/bin/sh
# Glance Shadow payload (docs/SHADOW-SPEC.md, docs/SHADOW-PHASE2-GLANCE.md). Runs on the real
# console panel in the console user's session; refuses Stage/virtual-panel environments.
# Native `glance-gate run --mode shadow` launches the dev-only glance-harness; no vsession
# injection, no display assertions, no machine-wide tools, no protected-app paths.
set -u

refuse() { echo "shadow-gate: $*" >&2; exit 64; }

[ "${STAGE_SHADOW:-}" = "1" ] || refuse "STAGE_SHADOW=1 is required"
[ -n "${STAGE_SHADOW_HEARTBEAT:-}" ] || refuse "STAGE_SHADOW_HEARTBEAT is required"
if [ "${GLANCE_STAGE:-}" = "1" ]; then
    refuse "refusing with GLANCE_STAGE=1 (must run on the real physical panel)"
fi
if [ -n "${GLANCE_STAGE:-}" ]; then
    refuse "refusing with GLANCE_STAGE set (must run on the real physical panel)"
fi
if [ -n "${GLANCE_SIMULATED_NOTCH:-}" ]; then
    refuse "refusing with GLANCE_SIMULATED_NOTCH (must run on the real physical panel)"
fi
if [ -n "${DYLD_INSERT_LIBRARIES:-}" ]; then
    refuse "refusing with DYLD_INSERT_LIBRARIES (no dylib injection on the real panel)"
fi
if [ -n "${VSESSION_INJECT:-}" ]; then
    refuse "refusing with VSESSION_INJECT (no virtual-session injection)"
fi
if [ -n "${GLANCE_HIDDEN_APP:-}" ]; then
    refuse "refusing with GLANCE_HIDDEN_APP (no hidden test app on the real panel)"
fi
if [ -n "${GLANCE_VINJECT:-}" ]; then
    refuse "refusing with GLANCE_VINJECT (no virtual injection)"
fi

# Empty optional environment keys are unset so the native Shadow preflight sees them absent.
[ -n "${GLANCE_STAGE:-}" ] || unset GLANCE_STAGE
[ -n "${GLANCE_SIMULATED_NOTCH:-}" ] || unset GLANCE_SIMULATED_NOTCH
[ -n "${DYLD_INSERT_LIBRARIES:-}" ] || unset DYLD_INSERT_LIBRARIES
[ -n "${VSESSION_INJECT:-}" ] || unset VSESSION_INJECT
[ -n "${GLANCE_HIDDEN_APP:-}" ] || unset GLANCE_HIDDEN_APP
[ -n "${GLANCE_VINJECT:-}" ] || unset GLANCE_VINJECT
[ -n "${SHADOW_GATE_OUT:-}" ] || unset SHADOW_GATE_OUT
[ -n "${SHADOW_GLANCE_GATE_BIN:-}" ] || unset SHADOW_GLANCE_GATE_BIN
[ -n "${SHADOW_GLANCE_ROOT:-}" ] || unset SHADOW_GLANCE_ROOT
[ -n "${SHADOW_GLANCE_APP:-}" ] || unset SHADOW_GLANCE_APP
[ -n "${STAGE_SHADOW_RUN_ID:-}" ] || unset STAGE_SHADOW_RUN_ID
[ -n "${STAGE_SHADOW_BADGE:-}" ] || unset STAGE_SHADOW_BADGE

ROOT="${SHADOW_GLANCE_ROOT:-$PWD}"
case "$ROOT" in
    /*) ;;
    *) ROOT="$PWD/$ROOT" ;;
esac
APP="${SHADOW_GLANCE_APP:-$ROOT/dist/Glance Dev.app}"
case "$APP" in
    /*) ;;
    *) APP="$PWD/$APP" ;;
esac
export STAGE_SHADOW_BAND_TOP="${STAGE_SHADOW_BAND_TOP:--2147483628}"

case "$APP" in
    /Applications/*) refuse "refusing /Applications bundle $APP" ;;
esac
[ -d "$APP" ] || refuse "missing Glance dev app at $APP"
BID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Contents/Info.plist" 2>/dev/null) \
    || refuse "cannot read CFBundleIdentifier from $APP/Contents/Info.plist"
if [ "$BID" = "com.heyimteee.glance" ]; then
    refuse "refusing production bundle id com.heyimteee.glance"
fi
[ "$BID" = "com.heyimteee.glance.dev" ] || refuse "bundle id '$BID' is not com.heyimteee.glance.dev"

mkdir -p "$(dirname "$STAGE_SHADOW_HEARTBEAT")" 2>/dev/null \
    || refuse "cannot create heartbeat directory for $STAGE_SHADOW_HEARTBEAT"

OUT_TEMP=0
if [ -n "${SHADOW_GATE_OUT:-}" ]; then
    OUT_DIR=$SHADOW_GATE_OUT
    mkdir -p "$OUT_DIR" || refuse "cannot create SHADOW_GATE_OUT=$OUT_DIR"
else
    OUT_DIR=$(mktemp -d "${TMPDIR:-/tmp}/glance-shadow-gate.XXXXXX") \
        || refuse "cannot create temp OUT_DIR"
    OUT_TEMP=1
fi
case "$OUT_DIR" in
    /*) ;;
    *) OUT_DIR="$PWD/$OUT_DIR" ;;
esac
LOG="$OUT_DIR/shadow-gate.log"

cleanup() {
    if [ "$OUT_TEMP" = "1" ] && [ -n "${OUT_DIR:-}" ]; then
        rm -rf "$OUT_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$ROOT" || refuse "cannot enter $ROOT"
if [ -n "${SHADOW_GLANCE_GATE_BIN:-}" ] && [ -x "$SHADOW_GLANCE_GATE_BIN" ]; then
    "$SHADOW_GLANCE_GATE_BIN" run --mode shadow --root "$ROOT" --app "$APP" --out "$OUT_DIR" \
        > "$LOG" 2>&1
elif [ -x "$ROOT/target/release/glance-gate" ]; then
    "$ROOT/target/release/glance-gate" run --mode shadow --root "$ROOT" --app "$APP" \
        --out "$OUT_DIR" > "$LOG" 2>&1
elif [ -x "$ROOT/target/debug/glance-gate" ]; then
    "$ROOT/target/debug/glance-gate" run --mode shadow --root "$ROOT" --app "$APP" \
        --out "$OUT_DIR" > "$LOG" 2>&1
else
    cargo run -q -p glance-gate -- run --mode shadow --root "$ROOT" --app "$APP" \
        --out "$OUT_DIR" > "$LOG" 2>&1
fi
rc=$?
echo "shadow-gate: mode=shadow rc=$rc out=$OUT_DIR"
grep -E '^GATE' "$LOG" || true
if [ -f "$OUT_DIR/shadow-verdict.json" ]; then
    python3 - "$OUT_DIR/shadow-verdict.json" <<'PY' || true
import json
import sys

try:
    with open(sys.argv[1]) as handle:
        verdict = json.load(handle)
except Exception as error:
    print("shadow-verdict: unreadable: %s" % error)
    raise SystemExit(0)

print(
    "shadow-verdict: overall=%s reason=%s"
    % (verdict.get("overall", "?"), verdict.get("reason", ""))
)
checks = verdict.get("checks") or []
failed = [check for check in checks if isinstance(check, dict) and not check.get("ok")]
if failed:
    for check in failed:
        print(
            "  failed check: id=%s detail=%s"
            % (check.get("id", "?"), check.get("detail", ""))
        )
else:
    print("  failed checks: none (total=%d)" % len(checks))
PY
fi
exit "$rc"
