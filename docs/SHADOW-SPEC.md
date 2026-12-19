# Shadow Stage (Phase 1 spec)

Status: Phase 1 (Stage-side spec, policy guard, composite verifier, CLI) implemented. Phase 2
(Glance app contract + console runner wiring) is deferred and needs GATES/LEAD alignment.

## 1. Twin vs Shadow boundary (R10 / R11)

- **Twin** (`kind: "twin"`) is the existing Stage v0 account stage: a non-admin test account
  (`glance-stage`) logged in as a hidden background GUI session on a virtual display. It is
  isolated, can run visible/real-cursor checks, and on a Stage Host does paired A/B regression
  detection (ADR 0014). It is the default stage and the internal testbed.
- **Shadow** (`kind: "shadow"`) is the real-panel half, per R10. It runs in the console user's
  own session on the physical panel (real 120 Hz panel, real notch, real GPU/display memory, real
  Dock/menu bar visibleFrame); its windows stay below the desktop/wallpaper, never activate and
  never appear in the Dock or frontmost list. It is **not isolated**; the badge is exactly
  `hidden, not isolated`. It is off by default and requires per-run consent.
- **R11 composite certification**: neither half certifies a release alone. A release is
  `Certified` only when a Twin evidence verdict and a Shadow evidence verdict both pass for the
  same app commit and binary sha256 inside the age window, with explicit attribution; a missing
  half is `Incomplete`, never `Certified`. The Stage Host's absolute timing/memory checks do not
  become certification (ADR 0014); Shadow supplies the physical-panel checks Twin cannot
  reproduce.

## 2. Configuration and consent

`stage.toml` gains an optional `[shadow]` section (serde default keeps every existing config
valid):

```toml
[shadow]
enabled = false                         # off by default
protected_apps = ["Discord", "Glance"]  # never touched during a Shadow run
compose_max_age_hours = 24              # max skew between Twin and Shadow evidence
heartbeat_timeout_secs = 15             # app heartbeat staleness limit
```

`enabled = true` is necessary but not sufficient: every Shadow run also requires a **per-run
consent** string whose trimmed length is at least four Unicode characters. Blank or short
consent refuses the run. The badge and consent are recorded in evidence and checked by the
composite verifier.

## 3. App contract (`STAGE_SHADOW=1`)

The runner sets these environment variables for the app under test:

| Variable | Meaning |
|---|---|
| `STAGE_SHADOW=1` | Turns on the Shadow contract in the app/harness |
| `STAGE_SHADOW_RUN_ID` | Unique Shadow run id, recorded in evidence |
| `STAGE_SHADOW_HEARTBEAT` | Path the app must touch/update periodically while running |
| `STAGE_SHADOW_BADGE` | `hidden, not isolated` (shown/recorded verbatim) |
| `STAGE_SHADOW_BAND_TOP` | Optional notch band top in points (when the run needs it) |

Required app behaviour under the contract:

1. Windows use a below-desktop window level (below the wallpaper), never activate the app, never
   become the frontmost/key app, and do not steal focus.
2. Use an isolated data directory; never read or write the console user's Glance data.
3. Touch/update the heartbeat path at least once per `heartbeat_timeout_secs`.
4. Exit immediately on `SIGTERM` (cleanup windows and temporary files).
5. Never run `caffeinate -d` (a display assertion is machine-wide and would keep the owner's
   display awake); `caffeinate -i` is allowed if needed.
6. Never touch `/Applications/Glance.app` (production/installed app) or Discord (protected app).
7. Never modify machine-wide or console-user domains, and never escalate privileges.

`stage shadow contract --run-id ID --heartbeat PATH [--band-top N] [--json]` prints this
environment and the badge. `shadow_contract_env()` in `crates/stage-core/src/shadow.rs` is the
single source of truth for the variable names/values.

## 4. Stage-side guards

### 4.1 Preflight (`validate_shadow_preflight`)

Every Shadow run must pass all checks before launching:

- `config_enabled` is true (`shadow.enabled = true`).
- consent trimmed length >= 4 characters.
- hidden watcher is running and has no violation.
- console watchdog is alive.
- no active call/device or call-like activity (`active_call_or_device` false).
- no other Shadow run is active (`existing_shadow_running` false).

The CLI's `stage shadow check --consent ... [-f FILE | -- SCRIPT]` is an offline check (no Mac
access): it validates config enablement, consent and the script guard with the live guard fields
optimistically true, exits 97 on refusal and 0 on pass. The Mac runner fills the real live guard
fields for an actual run.

`stage shadow run` is **local-first**: it checks `shadow.enabled == true` and valid consent
before making any SSH call to `shadow-preflight`; a disabled config or unconsented run exits 97
with zero SSH traffic. It then runs the live preflight and the rest of `validate_shadow_preflight`.

### 4.2 Script guard (`check_shadow_script`)

Runs before any Shadow job and refuses (exit 97 in `stage shadow check`):

- `caffeinate -d` (including combined flags such as `-di`; display-sleep assertion is
  machine-wide);
- any reference to `/Applications/Glance.app`;
- any reference to `Discord` (case-insensitive);
- `sudo`;
- `osascript` with `administrator` (privilege escalation via AppleScript);
- name-based `killall`/`pkill`;
- `defaults write` to `NSGlobalDomain`, `-g`/`-globalDomain`, `com.apple.*`, or the production
  Glance domain (`com.heyimteee.glance*`).

### 4.3 Runtime guards

- The **hidden watcher** must be stopped before any visible/Shadow stage (it otherwise kills
  visible test windows) and restored afterwards; its violation count must be zero.
- The **console watchdog** must be alive; its frame/stall record and `console_verdict` must be
  `clean`.
- **Frontmost hijack guard**: only a Glance dev/test bundle stealing focus is a hijack.
  `is_shadow_frontmost_hijack(bundle)` is true when the trimmed lowercased frontmost bundle id
  starts with `com.heyimteee.glance.dev` (production `com.heyimteee.glance`, Finder, browser and
  other normal console-user app switching do not fail a non-away Shadow run). The runner records
  `frontmost_before` and `frontmost_after` in evidence notes and sets `frontmost_hijacked` from
  the post-run frontmost bundle; a dev-bundle hijack fails the Shadow verdict.
- **Protected apps**: never touch Discord or `/Applications/Glance.app`; never use machine-wide
  power/display/audio/network/security tools; kill only checked PIDs.
- No `caffeinate -d` anywhere; no display-sleep assertion is taken for a Shadow run.

## 5. Shadow evidence verdict schema

`stage_core::shadow::ShadowVerdict` (serde JSON):

```json
{
  "kind": "shadow",
  "run_id": "shadow-…",
  "app_commit": "<git commit>",
  "app_binary_sha256": "<sha256 of tested executable>",
  "consent": "<per-run consent>",
  "badge": "hidden, not isolated",
  "rc": 0,
  "console_verdict": "clean",
  "watcher_violations": 0,
  "frontmost_hijacked": false,
  "physical_panel_checks": [
    {"name": "notch_geometry", "passed": true, "detail": ""},
    {"name": "promotion_pacing", "passed": true, "detail": "120 Hz"},
    {"name": "display_memory", "passed": true, "detail": ""},
    {"name": "dock_visible_frame", "passed": true, "detail": ""}
  ],
  "finished_at_unix_ms": 0,
  "notes": []
}
```

`PanelCheck` is `{name, passed, detail}`. Physical-panel checks cover what Twin cannot prove:
real notch cutout geometry (oracle notch band, fidelity regions, gear click), ProMotion
refresh/pacing, real GPU/display pool memory, and real Dock/menu-bar `visibleFrame` occlusion.
The list must be non-empty and every check `passed: true` for Shadow to be proved.

Twin evidence (`TwinEvidence`) is read from the Stage Host verdict/run bundle fields:

```json
{
  "run_id": "…",
  "app_commit": "…",
  "app_binary_sha256": "…",
  "rc": 0,
  "console_verdict": "clean",
  "stage_notifications_onscreen": false,
  "stage_prompts_during": 0,
  "machine_state_changes": [{"key": "volume", "before": "…", "after": "…", "explained": true}],
  "finished_at_unix_ms": 0
}
```

`machine_state_changes` entries default `explained=false`; any unexplained change fails the
Twin side.

## 6. Composite certification rules (R8 / R11)

`stage_core::composite::compose(twin, shadow, policy)` returns `CompositeVerdict`:

- `overall`: `certified`, `incomplete`, or `failed`.
- `app_commit`, `app_binary_sha256`, `twin_run_id`, `shadow_run_id`.
- `twin_proved`, `shadow_proved`, `not_proved`, `problems` (explicit attribution).

Rules (evaluated in this order):

1. **Missing half → `Incomplete`** (never `Certified`): if either Twin or Shadow evidence is
   missing, the result is `Incomplete` with the missing side named in `problems` and
   `not_proved`. Both missing is also `Incomplete`.
2. **Both present and any failure → `Failed`**:
   - `app_commit` and `app_binary_sha256` must be non-empty on both halves and equal across Twin
     and Shadow (commit and binary identity must match).
   - Age skew: `abs(twin.finished_at_unix_ms - shadow.finished_at_unix_ms)` must not exceed
     `policy.max_age_secs` (from `compose_max_age_hours`); missing timestamps fail.
   - Twin: `rc == 0`, `console_verdict == "clean"` (case-insensitive trim),
     `stage_notifications_onscreen == false`, `stage_prompts_during == 0`, no unexplained
     `machine_state_changes`.
   - Shadow: `kind == "shadow"`, `badge == "hidden, not isolated"`, consent length >= 4,
     `rc == 0`, `console_verdict == "clean"`, `watcher_violations == 0`,
     `frontmost_hijacked == false`, `physical_panel_checks` non-empty and all passed.
3. **All clean → `Certified`** with attribution in `twin_proved` and `shadow_proved` and empty
   `not_proved`/`problems`.

CLI: `stage compose --twin TWIN --shadow SHADOW.json [--out OUT.json]
[--max-age-hours N] [--app-commit SHA --app-sha256 SHA256] [--json]` loads the evidence, applies
`shadow.compose_max_age_hours` when `--max-age-hours` is omitted, writes `OUT.json` if given, and
exits **0 only when `Certified`**, otherwise **1**.

`--twin` accepts either a direct `TwinEvidence` JSON file, a real Stage run bundle directory
(`~/.local/share/stage/evidence/runs/<stamp>-glance-away-gate/`, containing `verdict.json`), or
that `verdict.json` directly. Real Stage verdicts carry `job_id` (used as `run_id`, `bundle`
fallback), `ended` seconds (`finished_at_unix_ms = ended * 1000`), `rc`, `console_verdict`,
`stage_notifications_onscreen`, `stage_prompts_during`, and `machine_state_changes`; because the
raw run verdict has no app identity, pass `--app-commit` and `--app-sha256` to fill those fields.
Overrides are applied only when the field is empty, so a direct `TwinEvidence` JSON keeps its
own values. Example:

```sh
stage compose \
  --twin ~/.local/share/stage/evidence/runs/20261219-115830-glance-away-gate/verdict.json \
  --app-commit 8e3593f --app-sha256 <sha256> \
  --shadow /tmp/shadow-verdict.json --out /tmp/composite.json --json
```

## 7. Phase 2 Glance seam notes (for GATES and LEAD alignment)

Phase 1 here is Stage-only; no Glance edits were made. Proposed seam for Phase 2:

- Glance (harness builds only, dev/QA code) reads `STAGE_SHADOW=1` and implements the contract:
  below-desktop window level, never activate, isolated data root, heartbeat at
  `STAGE_SHADOW_HEARTBEAT`, immediate `SIGTERM` exit, optional `STAGE_SHADOW_BAND_TOP` band
  placement, and writes the Shadow evidence JSON with `kind: "shadow"`, badge, commit, binary
  sha256, `rc`, `console_verdict`, `watcher_violations`, `frontmost_hijacked`,
  `physical_panel_checks` (notch geometry, ProMotion/pacing, real display memory, Dock/menu-bar
  visibleFrame), `finished_at_unix_ms`.
- Same evidence contract already exists in Stage's `ShadowVerdict`; GATES/LEAD should agree on
  field names and on the physical check names before Glance implements the writer.
- The runner owns launch/env, stops the hidden watcher around visible/Shadow checks, keeps the
  console watchdog alive, snapshots/restores console state, and refuses protected-app or
  machine-wide operations. Production releases run Shadow only at release; daily runs stay on
  Twin.
- No production binary may enable Shadow behavior; keep the hook behind the dev/test feature or
  a harness-only flag (ADR 0009 test-hooks policy). `STAGE_SHADOW` is not read by production
  Glance builds.
- After GATES/LEAD align, add a small runner that emits Twin + Shadow JSON and invokes
  `stage compose --out ...`; until then `stage shadow check` and `stage compose` are testable
  offline with fixture JSON via unit tests/CLI.

## 8. Phase 1 files

- `crates/stage-core/src/shadow.rs` — constants, preflight, contract env, script guard,
  `PanelCheck`, `ShadowVerdict`, unit tests.
- `crates/stage-core/src/composite.rs` — `TwinEvidence`, `ComposePolicy`, `CompositeOverall`,
  `CompositeVerdict`, `compose`, unit tests.
- `crates/stage-core/src/config.rs` + `stage.example.toml` — `ShadowConfig`
  (`enabled`, `protected_apps`, `compose_max_age_hours`, `heartbeat_timeout_secs`), defaults and
  old-config compatibility tests.
- `crates/stage/src/main.rs` — `stage shadow contract`, `stage shadow check`, `stage compose`.

## 9. Phase 1b: runner, panelprobe, and real Twin bundle adapter

- **Panel geometry probe** (`mac/panelprobe.swift`): read-only AppKit + CoreGraphics tool; opens
  no windows, posts no events. Prints one JSON object matching `stage_core::shadow::PanelGeometry`
  (`is_builtin`, `display_id`, `width`, `height`, `visible_x`, `visible_y`, `visible_width`,
  `visible_height`, `backing_scale`, `max_fps`, `safe_area_top`, `aux_top_left_width`,
  `aux_top_right_width`) for `NSScreen.main`. `evaluate_panel_geometry` returns the four
  `PanelCheck`s: `physical_builtin_panel`, `promotion_refresh_hz` (>= 120),
  `hardware_notch_geometry` (safe area top > 0 and both auxiliary top widths > 0), and
  `dock_menubar_visible_frame` (visible_height < height).
- **Console lab** (`mac/lab.sh`): `panel-info` runs `panelprobe`; `shadow-preflight` is read-only
  and prints JSON with `watch_alive`, hidden-watch `pid`/`running`/`VIOLATION` (`SHADOW_HIDDEN_WATCH`
  defaults to `~/dev/glance-v13/hidden-watch`), `consolestate` + parsed `frontmost`, `panel` /
  `panel_error`, `shadow_lock_present` (lab dir `shadow.lock`) and a conservative
  `active_call_or_device` check. `mac::install` ships and compiles `panelprobe.swift` beside
  `watchprobe` and `consolestate`.
- **Shadow runner**: `stage shadow run NAME --consent REASON --app-commit SHA --app-sha256 SHA256
  --timeout S [--band-top Y] (-f FILE | -- SCRIPT)` runs only on the console side and:
  1. rejects forbidden script text via `check_shadow_script` (exit 97, no Mac access);
  2. reads live `shadow-preflight`, validates it with `validate_shadow_preflight` (config enabled,
     consent, watcher running/no violation, watchdog alive, no call/device, no existing lock);
     refusal exits 97;
  3. acquires `~/dev/stage-lab/shadow.lock` (removed on every exit path);
  4. takes before snap and machine-state snapshot;
  5. runs the script with the `STAGE_SHADOW` contract env (`STAGE_SHADOW=1`, run id, heartbeat
     path under `~/dev/stage-lab/`, badge, optional band top) and timeout;
  6. takes after snap, diff, machine-state snapshot/diff, watchdog report and post-preflight
     (frontmost/bundle+pid comparison for hijack, hidden watcher VIOLATION, panelprobe);
  7. writes a Shadow bundle under `<evidence>/shadow/<stamp>-<name>/` with `script.sh`,
     `script.out`, `preflight.json`, snaps, diffs, machine state, `watchdog.json`,
     `post-preflight.json` and `verdict.json` (the `ShadowVerdict` schema); and
  8. exits 0 only when the script rc is 0, no frontmost hijack, watcher_violations 0, watchdog
     report clean/alive, every physical-panel check passed, no machine-state changes, and app
     commit/sha256 are non-empty; otherwise exits 1.
- **Twin adapter**: `composite::load_twin_evidence(path, app_commit_override, app_sha256_override)`
  handles direct JSON, a real Stage run bundle directory, or `verdict.json`, mapping
  `job_id`/`bundle`, `ended*1000`, `rc`, `console_verdict`, `stage_notifications_onscreen`,
  `stage_prompts_during` and `machine_state_changes` (explained defaults false).
- **Glance Shadow payload**: `profiles/glance/shadow-gate.sh` (executable, passes
  `check_shadow_script`) is the Phase 2 payload for the console real panel. It requires
  `STAGE_SHADOW=1` and `STAGE_SHADOW_HEARTBEAT`; refuses `GLANCE_STAGE=1`,
  `GLANCE_SIMULATED_NOTCH`, `DYLD_INSERT_LIBRARIES`, `VSESSION_INJECT`, `GLANCE_HIDDEN_APP` and
  `GLANCE_VINJECT` with exit 64; defaults `STAGE_SHADOW_BAND_TOP` to `-2147483628`; verifies
  `CFBundleIdentifier == com.heyimteee.glance.dev` (refusing `com.heyimteee.glance` and
  `/Applications/*`) on `SHADOW_GLANCE_APP` (default `$SHADOW_GLANCE_ROOT/dist/Glance Dev.app`);
  creates the heartbeat parent directory for the harness-written heartbeat; and invokes native
  `glance-gate run --mode shadow --root ... --app ... --out ...` (`SHADOW_GLANCE_GATE_BIN`, then
  release/debug build, then `cargo run`), printing its `GATE` lines and `shadow-verdict.json`
  summary and propagating its exit code. It avoids display assertions, name-based kills,
  privilege escalations, protected-app paths and protected preferences.

## 10. Live Phase 3 proof (2026-12-19) and Fact 29

- Ran `stage shadow run glance-shadow-proof` on the console real panel with app commit `8e3593f`
  and dev bundle sha256 `897caebca28f89488ec82fbd387796f24471604c55d21bd65a3c8c945b3e4efe`
  (Shadow bundle
  `~/.local/share/stage/evidence/shadow/20261219-170329-glance-shadow-proof/verdict.json`).
- Runner evidence was clean: `console_verdict=clean`, `watcher_violations=0`,
  `frontmost_hijacked=false`, all four physical-panel checks passed (built-in panel, 120 Hz,
  notch geometry 38/790/790, dock/menu-bar visible frame), `machine_state_changes=[]`, and the
  console hidden-watch stopped cleanly. The Shadow verdict is `rc=1` because the payload exited
  75.
- Payload result: `profiles/glance/shadow-gate.sh` calls `scripts/gate-settings.sh --hidden`,
  which injects `libvsession.dylib`. Per **Fact 29** (SPEC), that injection adds ~10 MB of
  baseline memory overhead and exits 75 inconclusive under load; observed GATE failures were
  target2 preview (23 ms, 2 gaps), target3 dropped frames (1) and target7 memory (open 44.14 MB
  vs 33 MB ceiling; closed 42.74 MB vs 29.4 MB), `GATE FAIL count=6`.
- `stage compose` with the r5 Twin verdict (`20261219-115830-glance-away-gate`) produced
  `overall=failed` with problem `shadow rc is 1, expected 0` in
  `~/.local/share/stage/evidence/composite-20261219-8e3593f.json` (exit 1). This confirms Phase 2
  needs the native Glance `STAGE_SHADOW=1` hook without dylib injection for real-panel memory
  certification.
- The temporary Mac checkout `~/dev/glance-v13/shadow-stage` was removed and the R18 Mac lease
  was released after the run.
