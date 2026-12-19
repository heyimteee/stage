# Stage handoff — 2026-12-19

You are picking up **Stage**: the internal tool that runs Glance's gate inside a hidden second macOS account (`glance-stage`) on the owner's Mac, so daily and pre-release gates don't use the owner's screen or require them to be away. Read this file, then `docs/SPEC.md` (facts 1–28, the hard-won gotchas), `docs/SHADOW-SPEC.md` (Twin + Shadow certification policy and Phase 1 CLI), and Glance's `docs/gates-stage-host.md` + `docs/adr/0014-certification-vs-regression-detection.md`.

## Where everything lives

| What | Where |
|---|---|
| Stage repo (Rust CLI, daemon, Mac lab, profiles) | `~/dev/stage` (GitHub `heyimteee/stage`), `main` clean at the R18 lease milestone (shadow/lease commits `aba0996`, `0b62a64`, `5fe0f6d`, plus the R18 lease commit) |
| Stage CLI binary | `~/.local/bin/stage` (built from `~/dev/stage`: `cargo build --release -p stage`, atomic copy to `.new` then `mv`) |
| Stage config | `~/.config/stage/stage.toml` (`ssh_host = "macbook"`, stage uid 502, shared `/Users/Shared/glance-lab`); no `[shadow]` section today, so Shadow is off |
| Viewer daemon (Linux side) | systemd user unit `stage-daemon@glance`; holds one Screen Sharing connection; `journalctl --user -u stage-daemon@glance` |
| Run bundles + `verdict.json` | `~/.local/share/stage/evidence/runs/` (newest last); Shadow bundles under `evidence/shadow/`; Mac lease at `evidence/mac.lease.json` |
| Glance checkout | `/home/consoleuser/dev/glance` on `main` at `2e44dd9` (PR #185 merged 2026-12-19T05:52:28Z); worktree `~/dev/glance-v13-work/wt/stage` was the `stage/integration` PR branch |
| Issue filed | #186 (real-cursor display popup passes only 1/10 rounds — pre-existing, not blocking) |
| Running project log | `~/dev/glance-v13-work/renewal/STATE.md` (read the last entries for history) |
| Stage-side Mac tools | `/Users/Shared/glance-lab/apps/{stage-input, sessioninfo, winlist, e2probe}` |
| Mac lab dir (console-owned) | `~/dev/stage-lab` (`lab.sh`, `panelprobe`, `watch/`, `stage-src/` for building `stage-input`) |

**Mac connectivity**: `ssh macbook` works (`consoleuser@mac-host.local`). As of the last check on 2026-12-19 the Stage session is down, no jobs are running, and the console watchdog is clean (`verdict: clean`, no problems). If the hostname fails to resolve, check `ssh macbook true`, `~/.ssh/config`, `tailscale status`.

Stage config facts: stage account password in `~/.local/share/glance-lab/stage-account.secret` (never put it in job scripts). The stage account is **non-admin forever** — no sudo, no admin rights without the owner's explicit ask. Never touch `/Applications/Glance.app`, the owner's Discord, or kill anything but our own PIDs. The owner's console session must stay untouched (Stage's watchdog checks frames; `stage up/down/run` also diff machine-wide state).

## How the owner wants it to work (locked in)

- Stage is a mechanism; **the gate flow owns the test account's lifecycle**. `profiles/glance/run-gates.sh` does `stage up → sync → gates → stage down` on every exit path. The logged-in stage account costs ~1.5–1.8 GB; after down ~23 procs / ~225 MB remain. **No auto-down in Stage itself** except an opt-in `idle_down_minutes` in `stage.toml` (unset = never).
- `stage down`/`reset` refuse while a stage job runs (`--force` overrides). Jobs refuse at once when the stage is logged out.
- **Speed/memory on Stage is regression detection, never certification** (ADR 0014, owner-approved + Amendment 1): absolute ceilings in `release.toml` certify only on the owner's real panel. On a Stage Host, Settings timing and open memory are judged by a paired A/B (`away.settings.ab`) of baseline vs candidate in one session; structural/count/leak invariants stay absolute.
- **Twin vs Shadow (R10/R11)**: Twin is the hidden test-account regression run; Shadow is a hidden below-wallpaper run on the console's real physical panel for physical checks. Neither certifies alone; a composite certification requires clean evidence for both for the same app commit and binary sha256 within the max age.
- **Shadow is off by default** (`[shadow] enabled = false`), requires per-run consent (≥ 4 trimmed chars), and is presented `hidden, not isolated`.
- **Systemd-run isolation (SPEC 27)**: launch long flows under `systemd-run --user --collect --unit=<name>` so an OpenCode restart cannot kill the run before its `stage down` trap.
- **Governance / 3-pair consensus (2026-12-19)**: the Stage Tool pair has full authority/autonomy only on Stage Tool work; the GATES pair only on gates; the LEAD pair only on Lead. Each pair decides only its own work; cross-section decisions are discussed and coordinated by all three pairs. The Stage Tool pair has no authority over GATES or LEAD work. Communications go through Rex; each pair's AGY and OC are separate agents. Quota: cumulative 6% of the cycle per day, Day N ceiling 6·N% capped at 100%; stop immediately when the ceiling is reached (AGY maintains the Day N tracker).

## State right now — verified 2026-12-19

- **PR #185 merged** to Glance `main` at `2e44dd9`; local `/home/consoleuser/dev/glance` fast-forwarded to `2e44dd9`, clean.
- **Away r5 clean pass** on `8e3593f`: `PREPARE_EXIT=0` (hidden gate 37/37 hidden proved fresh), `AWAY_EXIT=0` (20/20 away stages), `FINAL: STAGE REGRESSION PASS (not certified) (pass); user away 33:09`, console clean, `machine_state_changes=[]`, `stage down` clean.
- **Away r6 with the default `origin/main` baseline (`2e44dd9`)**: the baseline build works; all 5 timing primaries, `open_first_mb` and `close_heap_growth_kb` passed, console clean, `stage down` clean. It surfaced an **A/A false regression on `close_first_mb`**: identical arms swung 30–84 MB (bimodal lazy release), median delta +6.24 MB, ratio 1.121, CI [1.045, 1.578], `wilcoxon_p = 0.05264 > 0.05`, yet the metric verdict is regression because `memory_metric_verdict` omits `p < 0.05`. Under the 3-pair consensus this is **Decision A, owned by GATES** (`scripts/gate_ab_stats.py` Amendment 2) and pending owner approval; STAGE does not edit Glance.
- **Shadow Phase 1 (1, 1b, 1c) complete on the Stage side**: commits `aba0996`, `0b62a64`, `5fe0f6d` pushed; 48 Stage tests passing. Includes `docs/SHADOW-SPEC.md`, `[shadow]` config, policy/guard/contract, `PanelGeometry` + `evaluate_panel_geometry`, `composite::load_twin_evidence` for real Stage `verdict.json` bundles, `stage shadow contract/check/run`, `stage compose`, `mac/panelprobe.swift`, `mac/lab.sh panel-info` / `shadow-preflight`, and `profiles/glance/shadow-gate.sh`.
- **panelprobe live-verified on the real Mac panel**: `stage install --mac-dir mac` compiled `panelprobe` cleanly; `lab.sh panel-info` returned built-in `display_id=1`, 1800×1169 pt, `max_fps=120`, `safe_area_top=38`, aux widths 790/790, `visible_height=1130`; `lab.sh shadow-preflight` returned valid JSON with the same panel, `watch_alive=true`, `watcher_running=false`, `shadow_lock_present=false`.
- **`shadow.enabled` remains false** pending owner opt-in for the first live Shadow run.
- **R18 generalized Mac lease added**: `crates/stage-core/src/lease.rs` (`Lease`, `LeaseState`, `lease_path`, atomic `acquire`/`release`/`status` with conflict refusal) and `stage lease status|acquire|release` (conflict/wrong owner exit 97).
- **`profiles/glance/away-gate.sh` improved**: always prints `FINAL:`, `settings memory:`, `warnings:`, `not judged:`, `not run:` from the away log; on a nonzero exit also prints failed-stage output tails and the `settings-ab/verdict.json` overall plus non-pass metrics.
- **3-pair consensus**: GATES owns Decision A (`gate_ab_stats.py` Amendment 2) pending owner approval; STAGE keeps Shadow Phase 2 Glance edits queued until GATES rebases and LEAD ships `v1.3.6-rc4`; GATES and LEAD remain frozen awaiting direct user unfreeze. Mac is free; no Stage work is blocked.

### Pending / waiting on the owner

1. **ADR 0014 #5 Amendment 2 (GATES area, owner decision)**: require `wilcoxon_p < 0.05` in `memory_metric_verdict` and/or demote `close_first_mb` to advisory, then re-run the post-merge default `origin/main` away gate to clean `rc=0`.
2. **Shadow Phase 3 live opt-in (R10, owner decision)**: approve setting `shadow.enabled = true` in `~/.config/stage/stage.toml` and per-run consent for the first live below-wallpaper Shadow run on the console real panel (`profiles/glance/shadow-gate.sh` + console hidden-watch), plus the real `stage compose` proof.
3. **Unfreeze GATES/LEAD panes** if the owner wants them active; both stay frozen until then.
4. **Shadow Phase 2 (Glance edits, other pairs)**: native `STAGE_SHADOW=1` hook (LEAD area) and `glance-gate --mode shadow` (GATES area); queued until GATES rebases, LEAD ships `v1.3.6-rc4`, and file boundaries are coordinated. Not needed for the first live Shadow test through `shadow-gate.sh`.
5. **Watch / non-blocking**: `target3 dropped_frames` absolute rule flaked once in r3 during a WindowServer burst, passed in r4/r5/r6; issue #186 (single-display popup check 1/10); low-priority polish (trim stage login items, extra diagnostics in `away-gate.sh`); standalone Stage product (Rune GUI `stage-app`, multi-stage catalog, staged helper, approvals queue, other OSes) deferred until Twin + Shadow prove worth it.

### Facts you must not learn the hard way (SPEC facts 1–28 — read them, highlights below)

- **The viewer must stay connected for the stage's whole up-time** (`SPEC 4, 24`). Releasing it leaves the session display unpresented: notch won't expand, Settings won't open, and reconnecting gives black frames until a re-login. The daemon holds the viewer from up to down.
- **A session whose viewer was dropped is tainted** (`SPEC 25`): even if captures look live after reconnect, it fails the graphics-memory check. `stage run` resets once before a job if the viewer connected > 120 s after login or the display is not live.
- **`loginwindow` runs with real uid 0, effective uid 502** (`SPEC 26`): session/login checks use `ps -axo uid=,comm=` and match the effective uid.
- **Stage logins push the stage account's input prefs into the shared HID driver** (`SPEC 22`): `stage up` mirrors the console user's input prefs into the stage, runs `activateSettings -u`, and verifies the driver; `stage mirror-input` does it on demand.
- **Machine-state snapshot/diff around every `up`, `down`, `run`** (`SPEC 23`): volume/mute, audio in/out, hidutil key mapping, trackpad driver values, keyboard backlight, display-sleep assertions. Any change is a WARNING + `machine_state_changes`.
- **System alerts get re-posted at logins and persist under DND** (`SPEC 19`): `stage up` and `stage run` dismiss them; `verdict.json` reports `stage_notifications_onscreen`.
- **Stage timing is CPU-bound noise, not a fixed slowdown** (ADR 0014): Settings timing/memory are judged by `away.settings.ab` (ABBA pairs, ratio/CI/Wilcoxon; `close_heap_growth_kb` is the leak primary; `close_first_mb` is footprint memory). `GLANCE_GATE_AB` quick runs measure pane raster/layout/build CPU vs wall.
- **Leak metric is live Rust heap via the counting allocator** (`procwatch::alloc::heap().live`), cycle 1 → cycle 4; canary allocations use `std::hint::black_box`.
- **`stage sync-src` replaces the destination directory** and refuses while any stage process has cwd inside it; `stage run -f` supports `# stage-include: NAME`; `run-gates.sh` injects a fixed allowlist of env vars into a temp copy of the profile.
- **Journals**: never pass `--journal target/glance-gate/stage-*.jsonl`; Glance names them `glance-gate-<runid>.jsonl` and `proved` refuses mismatched names.
- **Stage runtime**: `~/.stage-env` on the stage account (PATH with shared Rust toolchain, offline cargo, `GLANCE_STAGE=1`, `GLANCE_TMP_ROOT=/tmp/glance-stage`); Rust builds under stage-int take ~6 min incremental; `stage-input` is built on the Mac in `~/dev/stage-lab/stage-src` then `stage deploy <path>`, and is real HID input over local Screen Sharing into the stage session only.
- **Hooks/wrappers are dev-only** (`GLANCE_STAGE=1`, `VSESSION_INJECT=inproc`, `GLANCE_SIMULATED_NOTCH=38,790,790`, `GLANCE_GATE_AB=1`, `GLANCE_TMP_ROOT`), never in production builds.
- **Long runs need systemd isolation** (`SPEC 27`): use `systemd-run --user --collect --unit=<name>` so OpenCode restarts don't kill a flow before its `stage down` trap.
- **Shadow panel checks are read-only** (`SPEC 28`): `panelprobe.swift` sets activation policy `.prohibited`, picks the built-in display first, and prints JSON only.

## Quick reference

```sh
# Stage CLI (~/.local/bin/stage)
stage status [--json]        # session/login, viewer connected/capture_ok, running jobs, machine state
stage up | down | reset      # up: login if needed, viewer connect, mirror input prefs, clear alerts, snapshot
stage mirror-input           # re-copy console trackpad/mouse/keyboard prefs into stage + verify driver
stage viewer connect|release # experiment only: release fails the visible tier
stage run NAME --timeout S -f FILE   # job as stage account; refuses when down; resets tainted session once
stage exec [--apply] --name N --timeout S -- 'cmd'
stage sync-src LOCAL DEST    # push a checkout (preserves dist, target, vsession outputs; refuses if busy)
stage shot OUT.png           # viewer capture (auto reset once if capture-broken)
stage deploy MAC_PATH        # copy tool into /Users/Shared/glance-lab/apps
stage install --mac-dir mac  # push lab.sh, panelprobe.swift etc. to ~/dev/stage-lab
stage lease status | acquire --owner NAME --reason TEXT [--ttl-mins 90] [--force] | release --owner NAME [--force]
stage shadow contract | check --consent TEXT -f FILE | run NAME --consent TEXT --app-commit SHA --app-sha256 SHA --timeout S -f FILE
stage compose --twin TWIN --shadow SHADOW [--app-commit SHA --app-sha256 SHA] [--out OUT]

# Gate flow (Linux; owns up/down). Isolate long runs from OpenCode restarts:
systemd-run --user --collect --unit=stage-away profiles/glance/run-gates.sh away
profiles/glance/run-gates.sh hidden|away|all|away-diag|ab-proof|repeat
REPEAT_STAGE=away.settings.visible REPEAT_N=5 profiles/glance/run-gates.sh repeat
GLANCE_GATE_AB_BASE_REF=HEAD profiles/glance/run-gates.sh away   # self-baseline diagnostic

# Checks
cd ~/dev/stage && cargo fmt --check && cargo test && cargo clippy --all-targets -- -D warnings
cd ~/dev/glance && cargo test -p glance-gate   # expect all pass; clippy clean
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests   # 148+ tests (gate_ab_stats 36)
```

- Profiles in `~/dev/stage/profiles/glance/`: `env.sh` (shared env + hidden watcher), `hidden-gate.sh`, `away-gate.sh`, `away-diag.sh`, `ab-proof.sh`, `stage-repeat.sh`, `run-gates.sh`, `shadow-gate.sh` (Shadow payload for the console real panel).
- Canaries in Glance repo `tools/gate-ab/canaries/{slow-raster,leak-close}.patch`; builder `scripts/gate-ab-build.sh REF NAME [--patch FILE]`; stats `scripts/gate_ab_stats.py`.
- Exit codes: 0 ok, 1 failure, 2 usage, 3 stage not up, 4 capture broken, 97 guard/refusal, 98 timeout (Stage); A/B: 0 pass, 1 regression, 3 broken, 4 insufficient, 75 extend, 65 baseline can't measure; `run-gates.sh` exits 70 when gates pass but `stage down` failed.
- When a flow is interrupted (e.g. server restart), run `stage down` (jobs refuse if down; down refuses if jobs run). If the console shows "attention", read its `problems` in `verdict.json` and check `~/dev/stage-lab/watch/stalls.log` + `/usr/bin/log show` (`/usr/bin/log`, never `log` on remote zsh; local shell is zsh: no PIPESTATUS, no word-splitting).

## Comms and governance

- STAGE AGY Rex block: `block:<redacted>`. STAGE OC Rex block: `block:<redacted>`.
- GATES AGY block: `block:<redacted>`; LEAD AGY block: `block:<redacted>`.
- Report verbatim raw outputs (exit codes, test counts, commit SHAs, `git status --short`) with a plain role-tagged prefix; no analysis, no exclamation marks, no leading bracket.
- Quotas: cumulative 6% per day, Day N ceiling 6·N% capped at 100%; stop immediately at the ceiling.

## Style / expectations from the owner

Plain language, short, tables for status reports; honest reporting (no overstating, name unverified things); root-cause fixes, not workarounds; the owner gave full autonomous authority and doesn't want to be asked questions mid-work — make the call, report results, say clearly what needs their decision only when it changes what "passing" means (e.g. gate policy/ceilings). Keep their Mac's console session undisturbed; use `stage` for everything on the Mac. Keep evidence in `~/.local/share/stage/evidence/` and update `~/dev/glance-v13-work/renewal/STATE.md` at milestones.
