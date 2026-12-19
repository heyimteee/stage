# Shadow Phase 2 — Glance-side design spec (for 3-pair review)

Status: 3-pair reviewed (STAGE + GATES + LEAD), ready to implement after PR 187 merge and Phase 3/rc-4 checkpoints.

3/3 consensus is complete across STAGE, GATES and LEAD after LEAD's async review alignment. Per
ADR 0009 and Phase 3 tickets 123/124 (`shipped_boundary.rs`), the `STAGE_SHADOW=1`
env/heartbeat/below-wallpaper harness hooks live in the dev-only `crates/glance-harness` binary
(linking the unmodified `glance-app` library + production rendering/memory paths with zero
`libvsession.dylib`) rather than adding behavioral env vars or `--glance-harness` flags into
shipped `glance-app`. The Stage-side Shadow policy, runner, panelprobe, real Twin adapter,
compose verifier, approvals queue, registry and export foundation already exist in
`heyimteee/stage`; this document fixes the Glance-side contract needed for a genuinely clean
real-panel certification.

## (a) Fact 29 diagnosis — why Phase 3 failed with libvsession.dylib

The 2026-12-19 live Shadow Phase 3 proof ran cleanly on the runner side:

- app commit `8e3593f`; dev bundle `com.heyimteee.glance.dev`; executable sha256
  `897caebca28f89488ec82fbd387796f24471604c55d21bd65a3c8c945b3e4efe`;
- Shadow bundle
  `~/.local/share/stage/evidence/shadow/20261219-170329-glance-shadow-proof/`;
- console verdict `clean`; hidden-watch violations 0; frontmost hijack false;
- all four physical-panel checks passed: built-in display id 1, 1800×1169 pt, 120 Hz,
  `safe_area_top=38`, aux top widths 790/790, visible height 1130;
- `machine_state_changes=[]`; hidden-watch stopped cleanly; R18 lease released.

The payload (`profiles/glance/shadow-gate.sh`) then ran
`scripts/gate-settings.sh --hidden`. That script uses the **hidden in-process harness**: it starts
the repo peer app and `vsessionctl start ...`, which injects `libvsession.dylib` and a virtual
session into the Glance process. Live Phase 3 measured the consequences:

- `shadow-gate: settings rc=75` and `GATE FAIL count=6`:
  - target7 memory: `open 44.14 MB` vs `33 MB` ceiling; `close10/30 42.74 MB` vs `29.4 MB`
    ceiling; cycle 2/3 closed 43.78/43.91 MB — roughly **+10 MB baseline overhead** against the
    expected real-panel footprint (baseline around 24.55 MB; floor 28 / maximum 33 MB).
  - target2 preview `visible_ms=23` with 2 frame gaps / max 72 ms (ceiling 18 ms / 3 gaps);
  - target3 `dropped_frames=1` (hard ceiling 0).
- Because Shadow verdict `rc=1`, `stage compose` with the r5 Twin verdict returned
  `overall=failed` (`shadow rc is 1, expected 0`) instead of `certified`.

Diagnosis: the Shadow runner, real-panel geometry checks, console/watchdog isolation, frontmost
guard and machine-state evidence are sound. What poisoned the measurement is the **hidden-harness
injection path**: `libvsession.dylib` plus the virtual-session/peer machinery adds ~10 MB to the
app's resident footprint and contends with frame delivery, producing a 75 inconclusive/failing
gate under load. Real-panel certification must therefore measure the unmodified app process on
the real panel with the app's own native shadow mode — no dylib injection, no `vsessionctl`, no
simulated notch, no peer app.

## (b) Glance dev-only `glance-harness` `STAGE_SHADOW=1` contract (LEAD area)

Per ADR 0009 and Phase 3 tickets 123/124 (`shipped_boundary.rs`), shipped `crates/glance-app`
does not gain behavioral `STAGE_SHADOW*` env vars, `--glance-harness` flags or test-mode
behavior. The Stage Tool Shadow contract environment (from
`stage_core::shadow::shadow_contract_env`) is accepted by the dev-only `crates/glance-harness`
binary, which links the unmodified `glance-app` library and runs its production rendering,
window, Settings and memory paths with zero `libvsession.dylib` injection:

| Variable | Meaning in `glance-harness` |
|---|---|
| `STAGE_SHADOW=1` | Native shadow mode: hidden below the desktop, real physical panel, never activate |
| `STAGE_SHADOW_RUN_ID` | Correlates harness logs/metrics with the Shadow bundle |
| `STAGE_SHADOW_HEARTBEAT` | Absolute path the harness writes its latest Unix epoch seconds to |
| `STAGE_SHADOW_BADGE` | `hidden, not isolated` (evidence badge only; never drawn on the panel) |
| `STAGE_SHADOW_BAND_TOP` (optional) | Optional geometry hint; must not fake a simulated notch |

Exact behavior when `STAGE_SHADOW=1` is present at `glance-harness` start:

1. **Refuse invalid setup.** If `STAGE_SHADOW_HEARTBEAT` is missing/empty, or
   `GLANCE_STAGE=1`, or `GLANCE_SIMULATED_NOTCH` is set, exit non-zero without opening windows
   (the Stage profile already refuses those environments, but the harness must fail closed too).
2. **Non-activating launch.** Set `NSApplication` activation policy so no Dock tile, menu bar
   ownership or app switching occurs (`.accessory` with no status item/main menu, or `.prohibited`
   where AppKit permits the required panel window). Never call
   `NSApp.activate(ignoringOtherApps:)`, `makeKeyAndOrderFront:`, `NSRunningApplication.activate`
   or any API that changes the frontmost application. `canBecomeKey=false`,
   `canBecomeMain=false`, `ignoresMouseEvents=true`.
3. **Hidden below the wallpaper.** Main panel/window level is
   `kCGWindowLevelForKey(.desktopWindow) - 1` (`kCGDesktopWindowLevel - 1`), ordered in at that
   level with `orderFrontRegardless` (never key/main). The window must be below the desktop
   wallpaper and absent from normal app switching, Mission Control/Space cycling where possible
   (`collectionBehavior` stationary/ignoresCycle as appropriate). Geometry must use the real
   built-in panel's notch/safe-area numbers from AppKit — no `GLANCE_SIMULATED_NOTCH` or virtual
   display overrides.
4. **Heartbeat.** Immediately after launch and at least every 2 seconds until exit, write the
   current Unix epoch seconds (decimal, newline optional) to `STAGE_SHADOW_HEARTBEAT`. Create the
   parent directory if needed; write atomically or replace-truncate so readers never see partial
   garbage. A monitor (Stage `shadow run`/GATE) treats a heartbeat older than 15 s as stale.
5. **Clean SIGTERM exit.** On `SIGTERM` (and `SIGINT`), stop timers/harnesses, close windows,
   remove any temporary files, and exit 0 cleanly within 2 s. No crash reports, no leftover
   helper process, no lingering window.
6. **Dev-only binary, zero libvsession injection.** Shadow mode runs the `crates/glance-harness`
   binary (dev bundle `dist/Glance Dev.app`, bundle id `com.heyimteee.glance.dev`) linking the
   unmodified `glance-app` library and production rendering/memory paths. No
   `DYLD_INSERT_LIBRARIES` / `libvsession.dylib`, no `vsessionctl`, no peer app, no
   `VSESSION_INJECT`, no `GLANCE_HIDDEN_APP` fake bundle. Lead-owned changes to
   `glance-app`/`glance-macos` are limited to neutral library surfaces needed by the harness
   (no behavioral env-var or test-mode switches in shipped app code; `shipped_boundary.rs`
   enforces this boundary).
7. **Measurement hooks.** `glance-harness` exposes real-panel Settings measurements and
   geometry/state evidence to the GATES gate (see (c)): Settings open/closed/cycle memory, owned
   graphics memory, first-switch/preview latency and frame gaps, window level/frontmost
   observations. It must never enable virtual-session instrumentation or peer simulation.
8. **Safety.** Never touch `/Applications/Glance.app`, Discord or console-user data; never take a
   machine-wide display-sleep assertion; never activate; never steal focus. The Stage runner
   independently checks frontmost hijack (dev bundle prefix), hidden-watch violations, panel
   geometry and machine state.

## (c) `glance-gate run --mode shadow` contract (GATES area)

Add a native `Mode::Shadow` to `crates/glance-gate` (CLI: `glance-gate run --mode shadow` and
`glance-gate plan --mode shadow`; no `--mode away` approval token needed because no console away
contract is involved). It runs natively on the console real panel inside the shadow payload:

1. **Invocation.** `glance-gate run --mode shadow --out <dir> [--app <bundle>]` defaults to the
   dev bundle `$PWD/dist/Glance Dev.app` (`com.heyimteee.glance.dev`) launching the dev-only
   `glance-harness` binary; note `$PWD/dist/Glance.app` is the production bundle
   `com.heyimteee.glance` and is not the Shadow dev target. Per ADR 0009 and `shipped_boundary.rs`
   (tickets 123/124), `--mode shadow` must not require behavioral env vars or `--glance-harness`
   flags in shipped `glance-app`. Refuse `/Applications/Glance.app`, `GLANCE_STAGE=1`,
   `GLANCE_SIMULATED_NOTCH`, `DYLD_INSERT_LIBRARIES`, `VSESSION_INJECT`, `vsessionctl`, and peer
   simulation. The mode must also enforce `preflight.app.not-quick` so `GlanceQuick.app` can never
   certify memory or latency in Shadow mode. It writes evidence under `--out` and prints `GATE ...`
   summary lines to stdout plus a final pass/fail line; exit 0 only on a clean pass, 1 on a
   measured failure, and never 75 because of injected-harness load. Heartbeat stale/missing or
   process-launch failure are harness failures (non-zero, documented GATE reason).
2. **Launch.** Start the dev-only `glance-harness` binary from the dev bundle (linking the
   unmodified `glance-app` library and production rendering/memory paths) directly with
   `STAGE_SHADOW=1`, `STAGE_SHADOW_RUN_ID`, `STAGE_SHADOW_HEARTBEAT` (under `--out` or a temp
   path), and `STAGE_SHADOW_BADGE`; pass only `glance-harness`'s own gate arguments, never
   behavioral `STAGE_SHADOW` env vars or `--glance-harness` flags into shipped `glance-app`. Strip
   all virtual-session env and verify the process image list (`vmmap`/dyld image list) has **no**
   `libvsession.dylib` and no peer app is started. Record PID, bundle id, app commit/sha256 input
   (passed via env or flags by the caller) and heartbeat timestamps.
3. **Checks (real-panel ceilings read dynamically, no injection):**
   - **Geometry/lifecycle:** real built-in panel 1800×1169 @ ≥120 Hz, notch `38/790/790`,
     visible frame; app window level equals `kCGDesktopWindowLevel - 1` (below wallpaper), not
     key/main, frontmost app unchanged from launch (never Glance dev bundle); heartbeat fresh
     while running; clean SIGTERM exit 0 with no lingering PID.
   - **Memory:** measure real process footprint/vmmap without injection and compare against every
     memory ceiling read at run time from `release.toml` (`[settings.memory]` open/closed
     floors+maximums, graphics limit, and cycle growth limits) via the shared release-ceilings
     reader (`scripts/release_ceilings.py` / compiled release ceilings) — the single source of
     truth per ADR 0006. Do not hardcode memory numbers in `glance-gate` or docs; approved
     `release.toml` changes take effect without code edits. No +10 MB dylib baseline.
   - **Latency:** real-panel Settings first-switch, preview, standard switch and commit budgets and
     drop-count limits are read dynamically from `release.toml` `[settings.latency]` through the
     same single-source-of-truth reader (so approved updates such as v1.3.6 #120
     `preview_visible_ms = 28` stay honored automatically). Do not hardcode milliseconds or drop
     counts; report measured values against the dynamically read ceilings as `GATE` lines.
   - **Safety/evidence:** no console input or protected app touched, no machine-wide display
     assertion, no notification/prompt on screen; evidence includes app sha256, panel JSON,
     window/heartbeat observations, command argv and timing.
4. **Verdict output.** Write `<out>/shadow-verdict.json` (schema_version 1):
   `{ "overall": "pass"|"fail", "checks": [{ "id": ..., "ok": bool, "detail": ... }],
   "measurements": {...}, "panel": {...}, "app": {...}, "reason": ... }`, print matching `GATE`
   lines, and exit 0 only when `overall == "pass"`.
5. **Feeding STAGE.** In Phase 2, `profiles/glance/shadow-gate.sh` stops calling
   `scripts/gate-settings.sh --hidden` and instead runs `glance-gate run --mode shadow --out ...`
   (which launches dev-only `glance-harness` in the dev bundle) under the `STAGE_SHADOW` contract
   env; the payload propagates the native gate's exit code and prints its `GATE` lines, exactly as
   the Stage `shadow run` wrapper expects (`script_rc == 0` plus clean
   runner/panel/console/watchdog/frontmost/machine-state evidence → `ShadowVerdict` `rc=0`).
   `stage compose` then certifies only when Twin r5-style evidence and this Shadow evidence are
   both clean for the same app commit and binary sha256 within `shadow.compose_max_age_hours`
   (`overall: "certified"`). A native gate failure stays `overall: "failed"` with explicit
   problems; no ceiling or evidence rule is relaxed.

## (d) Exact file ownership boundary

Three pairs, each with authority only over its own area; cross-section changes require three-pair
coordination and review before merge. No pair edits another pair's files.

| Pair | Owns | Shadow Phase 2 work in its area | Must not edit |
|---|---|---|---|
| **LEAD** | `crates/glance-harness/**` (dev-only binary) plus `crates/glance-app/**` and `crates/glance-macos/**` library surfaces needed by it (neutral surfaces only; shipped app keeps no behavioral env vars or test hooks) | Implement dev-only `crates/glance-harness` per ADR 0009 and Phase 3 tickets 123/124 (`shipped_boundary.rs`): links the unmodified `glance-app` library and production rendering/memory paths, accepts `STAGE_SHADOW=1` env/heartbeat/below-wallpaper contract (non-activating policy, window level `kCGDesktopWindowLevel - 1`, heartbeat writer to `STAGE_SHADOW_HEARTBEAT`, clean SIGTERM exit, real-panel measurement hooks), zero `libvsession.dylib`; no behavioral env vars or `--glance-harness` flags added to shipped `glance-app`; prepare `v1.3.6-rc4` on `renewal/integration` and merge `main` `2e44dd9` forward | `crates/glance-gate/**`, gate scripts, `~/dev/stage/**`; behavioral `STAGE_SHADOW*` env vars or `--glance-harness` flags in shipped `glance-app`; `libvsession.dylib`/virtual-session shortcuts |
| **GATES** | `crates/glance-gate/**` and gate-owned scripts under `scripts/` (`gate-settings.sh`, `vsession-gate-classify.py`, gate runner/plan/away code) | Rebase `gates/integration` (`7daf19e`) onto `main` `2e44dd9`, land Decision A (`wilcoxon_p < 0.05` memory rule, `close_first_mb` advisory, ADR 0014 Amendment 2), add `Mode::Shadow` + `run --mode shadow` submode, shadow stage table/checks/verdict JSON, launch `glance-harness` orchestration without vsession injection, enforce `preflight.app.not-quick`, issue #186 popup fix as scheduled | `crates/glance-harness/**`, `crates/glance-app/**`, `crates/glance-macos/**`, `release.toml` without owner decision, `~/dev/stage/**` |
| **STAGE** | `~/dev/stage/**` (`crates/stage-core`, `crates/stage`, `mac/`, `profiles/glance/**`, `docs/**`) | After LEAD ships `v1.3.6-rc4` and GATES lands `--mode shadow`: update `profiles/glance/shadow-gate.sh` to invoke `glance-gate run --mode shadow --out ...` (no `--hidden` vsession harness), keep `stage shadow run` contract env/preflight/lock/evidence and `stage compose` Twin+Shadow rules, update docs/tests; provide Stage-side fake/compose tests, never run live Mac without lease/owner flow | Any Glance repo file (zero Glance edits from STAGE), `/Applications/Glance.app`, console session, `~/.config/stage/stage.toml` without owner action |

**Implementation order (3-pair consensus complete; ready after PR 187 merge and Phase 3/rc-4
checkpoints):** (1) GATES merges `gates/integration` onto `main` and lands Decision A; (2) LEAD
fixes `v1.3.6-rc4`/`v1.3.6` on `renewal/integration` with the `glance-harness` contract above and
merges `main`; (3) GATES adds `Mode::Shadow` against the `glance-harness` contract and merges;
(4) STAGE updates only `profiles/glance/shadow-gate.sh` (+ docs) and runs the live Shadow proof
with GATES and LEAD notified; (5) acceptance test before any live run: native shadow mode clean
on the real panel (no `libvsession.dylib`, memory and graphics within the current `release.toml`
ceilings read dynamically, latency within the dynamically read ceilings), Shadow `rc=0`, and
`stage compose` `overall=certified`.
