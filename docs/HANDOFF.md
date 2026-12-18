# Stage handoff — 2026-12-18

You are picking up **Stage**: the internal tool that runs Glance's gate inside a hidden second macOS account (`glance-stage`) on the owner's Mac, so daily and pre-release gates don't use the owner's screen or require them to be away. You have full autonomous authority on this project — make engineering and architecture calls yourself. Read this file, then `docs/SPEC.md` (facts 1–26, the hard-won gotchas) and Glance's `docs/gates-stage-host.md` + `docs/adr/0014-certification-vs-regression-detection.md`.

## Where everything lives

| What | Where |
|---|---|
| Stage repo (Rust CLI, daemon, Mac lab, profiles) | `~/dev/stage` (GitHub `heyimteee/stage`), clean at `156ee98` |
| Stage CLI binary | `~/.local/bin/stage` (built from `~/dev/stage`: `cargo build --release`, copy `target/release/stage`) |
| Stage config | `~/.config/stage/stage.toml` (`ssh_host = "macbook"`, `vnc_host = "192.0.2.10"`, stage uid 502, shared `/Users/Shared/glance-lab`) |
| Viewer daemon (Linux side) | systemd user unit `stage-daemon@glance`; holds one Screen Sharing connection; `journalctl --user -u stage-daemon@glance` |
| Run bundles + `verdict.json` | `~/.local/share/stage/evidence/runs/` (newest last; `ls -t`) |
| Glance worktree (branch `stage/integration`) | `~/dev/glance-v13-work/wt/stage`; pushed; **draft PR #185** on `heyimteee/glance`; 35 commits ahead of `origin/main` |
| Issue filed | #186 (real-cursor display popup passes only 1/10 rounds — pre-existing, not blocking) |
| Running project log | `~/dev/glance-v13-work/renewal/STATE.md` (read the last entries for history) |
| Stage-side Mac tools | `/Users/Shared/glance-lab/apps/{stage-input, sessioninfo, winlist, e2probe}` |
| Mac lab dir (console-owned) | `~/dev/stage-lab` (`lab.sh`, `watch/`, `stage-src/` for building `stage-input`) |

**As of 2026-12-18 the Mac is unreachable from this Linux host**: `stage status` fails with `ssh: Could not resolve hostname mac-host.local`. The daemon is active; the `macbook` ssh alias resolves to a Tailscale name that isn't resolving right now. Check `ssh macbook true`, `~/.ssh/config`, `tailscale status` — fix that first, nothing runs until it's back.

Stage config facts: stage account password in `~/.local/share/glance-lab/stage-account.secret` (never put it in job scripts). The stage account is **non-admin forever** — no sudo, no admin rights without the owner's explicit ask. Never touch `/Applications/Glance.app`, the owner's Discord, or kill anything but our own PIDs. The owner's console session must stay untouched (Stage's watchdog checks frames; `stage up/down/run` also diff machine-wide state).

## How the owner wants it to work (locked in)

- Stage is a mechanism; **the gate flow owns the test account's lifecycle**. `profiles/glance/run-gates.sh` does `stage up → sync → gates → stage down` on every exit path. The logged-in stage account costs ~1.5–1.8 GB; after down ~23 procs / ~225 MB remain (macOS keeps some). **No auto-down in Stage itself** except an opt-in `idle_down_minutes` in `stage.toml` (unset = never).
- `stage down`/`reset` refuse while a stage job runs (`--force` overrides). Jobs refuse at once when the stage is logged out (`stage exec`, `stage run`, `stage sync-src`, etc. all use `stage-core job::run`).
- **Speed/memory on Stage is regression detection, never certification** (ADR 0014, owner-approved + Amendment 1): absolute ceilings in `release.toml` certify only on the owner's real panel. On a Stage Host, Settings timing and open memory are judged by a paired A/B (`away.settings.ab`) of baseline vs candidate in one session; structural/count/leak invariants stay absolute.

## State right now — what works

**All the pieces are built and verified on Stage.** The last full away run (attempt 8, 2026-12-14 04:36) passed **every away stage except one pre-existing flaky memory check**; then that check was moved to the A/B under ADR 0014 Amendment 1, the A/B proofs were rebuilt, and the **A/B proof now passes completely** (`ab-proof-6`, 2026-12-14 16:03–18:17 UTC, `AB_PROOF PASS`). Nothing has run since (Mac unreachable as of Dec 18).

### Latest proof results (`profiles/glance/run-gates.sh ab-proof`, 24-pair ABBA, one Stage session)

| Comparison | Verdict |
|---|---|
| Quick run smoke (`GLANCE_GATE_AB=1`) | GATE_AB line valid, 27 s |
| Leak canary self-check | `close_heap_growth_kb = 1811` at one close (must be > 1000) |
| A/A: candidate vs itself | **pass** (extended 24→60 pairs once because the owner was active; pass at 60) |
| candidate vs `slow-raster` (+18 % busy work in raster) | **regression on `pane_raster_us`**, ratio 1.22 [1.08, 1.33], p = 0.00024; all other primaries pass, heap growth passes |
| candidate vs `leak-close` (600 KB leaked per close) | **regression on `close_heap_growth_kb`**, baseline 10.96 → candidate 1811 KB, CI [1800, 1800], p = 1.2e-7; raster passes |
| `stage down` at the end | ✅ `machine_state_changes: []`, console session clean (only "attention" note was the owner's own audio changes: volume keys + SOUNDPEATS earbuds connecting; log confirmed ControlCenter[654] console user did it) |

### What passed on Stage in the last full away run (attempt 8, `away-8`)

`prepare --for away: ready` (hidden gate 37/37 proved, rehearsal OK) then `run --mode away` passed **21 of 21 stages**: `away.settings.visible` WARN (timing is evidence only), `away.settings.check` pass (incl. graphics 0 MB), **`away.settings.ab` pass**, window-order, real-cursor ×10, real.check, oracle (1536 decisions), **peer.tie pass**, **fidelity.visible pass**, evidence, focus probes, front checks. The run ended as harness failure only because the final verdict still demanded a calibration record — fixed in `49bed03` (a Stage Host's away run is a regression verdict, never "not certified"). **It has not yet been re-run end-to-end since that fix.**

### Facts you must not learn the hard way (SPEC facts 1–26 — read them, highlights below)

- **The viewer must stay connected for the stage's whole up-time** (`SPEC 4, 24`). Releasing it (`stage viewer release`) leaves the session display unpresented: notch doesn't expand, Settings won't open from the gear, WindowServer logs synchronize-timeout bursts on the console, and reconnecting gives black frames until a re-login. Daemon now holds the viewer from up to down (no linger).
- **A session whose viewer was dropped is tainted** (`SPEC 25`): even if captures look live after reconnect, it fails the graphics-memory check. `stage run` resets once before a job if the viewer connected > 120 s after login (`stage_login_epoch` via loginwindow etime) or display not live (`capture_ok=false`).
- **`loginwindow` runs with real uid 0, effective uid 502**: `pgrep -U`/`ps -U` never see it. Session/login checks use `ps -axo uid=,comm=` and match the **effective** uid. (This exact bug broke `stage up` once — SPEC 26.)
- **Stage logins push the stage account's trackpad/mouse/keyboard prefs into the shared HID driver** (once turned the owner's tap-to-click and three-finger drag off). `stage up` now mirrors the console user's input prefs into the stage (`stage mirror-input`), runs `activateSettings -u`, and verifies the driver (`driver_matches_console`).
- **Machine-state snapshot/diff around every `up`, `down`, `run`**: volume/mute, audio in/out, hidutil key mapping, trackpad driver values, keyboard backlight, display-sleep assertions. Any change is a WARNING + `machine_state_changes`. `run` also notes when the console user was active (`console_input_windows`) — the owner's own volume keys/earbuds produced warnings twice; `log show` with ControlCenter/console pid settles it.
- **System alerts ("App Background Activity") get re-posted at logins and persist even under DND**; they cover the top right and break hit tests. `stage up` and `stage run` dismiss them (`clear_notifications`), `verdict.json` reports `stage_notifications_onscreen`.
- **Stage timing is CPU-bound noise, not a fixed slowdown** (ADR 0014): App Nap ruled out; `GLANCE_GATE_AB` quick run measures `pane_raster_us/pane_layout_us/pane_build_us` (max over open build stages), CPU time beside wall (`StageClock`, `GATE build_stages_cpu`), `switch_visible_ms`, `preview_visible_ms`, `open_first_mb`, `close_first_mb`, `close_growth_mb` (advisory), `close_heap_growth_kb` (primary), `controllers/telemetry_workers_after_close` (must be 0).
- **Leak metric is live Rust heap via the counting allocator** (`procwatch::alloc::heap().live`), cycle 1 → cycle 4, warm caches excluded. Footprint growth swings ±10 MB with lazy release/compression and is NOT gated. Canary allocations must use `std::hint::black_box` or the optimizer elides them.
- **`stage sync-src` replaces the destination directory** and refuses while any stage process has cwd inside it; the hidden watcher is started in its own dir so it doesn't pin the checkout. `stage run -f` supports `# stage-include: NAME`; `run-gates.sh` injects a fixed allowlist (`GATE_ARGS GLANCE_GATE_AB_BASE_REF GLANCE_GATE_AB_PAIRS GLANCE_GATE_AB_MAX_PAIRS AB_PAIRS REPEAT_STAGE REPEAT_N`) into a temp copy of the profile.
- **Journals**: never pass `--journal target/glance-gate/stage-*.jsonl`; Glance names them `glance-gate-<runid>.jsonl` and `proved` refuses journals whose name doesn't match their run id. (Old Stage-named ones are archived in `target/glance-gate-stage-legacy/`.)
- Stage runtime facts: `~/.stage-env` on the stage account (PATH with shared Rust 1.100.0 toolchain, offline cargo, `GLANCE_STAGE=1`, `GLANCE_TMP_ROOT=/tmp/glance-stage`); Rust builds under stage-int take ~6 min incremental; `stage-input` is built on the Mac (`~/dev/stage-lab/stage-src`, `~/.cargo/bin/cargo build --release -p stage-input`) then `stage deploy <path>`. `stage-input` is real HID input over local Screen Sharing into the stage session only; `serve` line protocol; proves input is live before acting.
- Hooks/wrappers are approved as dev-only (`GLANCE_STAGE=1`, `VSESSION_INJECT=inproc`, `GLANCE_SIMULATED_NOTCH=38,790,790`, `GLANCE_GATE_AB=1`, `GLANCE_TMP_ROOT`), never in production builds; `GLANCE_STAGE` is allowlisted in `crates/glance-gate/src/environment.rs`.
- Real input: `stage-input` for level-order + real-cursor (`stage-input serve`, one connection, menu bar layout settled by connecting at preflight). On a Stage host `SSMenuAgent` windows are ignored as user windows; Discord/prod-Glance checks use own uid; approval is synthesized (`stage-host`); `away.quiet` and `away.record.calibration`/`away.final` and `scenario.reg157.negative.*` are N/A on a Stage Host.

## What's left to do (in order)

1. **Verify the Mac is reachable** (`ssh macbook true`), fix ssh/Tailscale if not.
2. **Run the full away gate to a clean pass** in the test account:
   ```sh
   cd ~/dev/stage
   GLANCE_GATE_AB_BASE_REF=HEAD profiles/glance/run-gates.sh away   # ~55 min; HEAD because origin/main lacks the A/B harness until #185 merges
   ```
   Expect `prepare --for away: ready`, `AWAY_EXIT=0`, all stages pass or WARN, `verdict` not "not certified" (fixed in `49bed03`), `stage down` clean with `machine_state_changes: []`. Confirm the console watchdog is clean/explained, notifications cleared, `stage --json status` shows session false afterward. If something fails, read the stage line in `target/glance-gate/stage-away-<stamp>.log` (it prints each stage's pass/fail and any `check ...: FAIL` details) and, for the tool's own output, `target/glance-gate/away/glance-gate-<pid>/<stage>.txt` (e.g. `settings-visible.log`, `settings-ab/verdict.json`). Adding a failed-output tail to `away-gate.sh` is a nice-to-have, not done yet. Remember: the away run's A/B with `HEAD` is an A/A-style sanity check (same build both arms), not a real regression comparison.
   - If it stops at `away.settings.ab` with exit 65 ("baseline predates the A/B harness"), that's expected if `GLANCE_GATE_AB_BASE_REF` defaulted to `origin/main` before #185 merges — set `HEAD` or wait for merge.
3. **Merge PR #185** (draft; `stage/integration` → `main`). Review is the owner's call but they gave full autonomy; check CI/labels per repo conventions if any. After merge, the default `GLANCE_GATE_AB_BASE_REF=origin/main` becomes a genuine old-vs-new comparison baseline (as long as origin/main includes the A/B harness — i.e. only after the merge, or pin to the merge-base/release ref). Re-run `run-gates.sh away` without the override to confirm the real baseline path builds (the baseline arm builds its own worktree/target under `target/gate-ab/`, ~5 min first time, cached).
4. **Close the loop on #185/#186**: #186 (popup check) is filed; fix it or leave for the owner. PR body has evidence; update if needed.
5. **Repeatable usage**: `profiles/glance/run-gates.sh hidden` (~16 min) and `away` (~55 min) are the daily commands; `away-diag`, `repeat`, `ab-proof` exist for diagnosis. `profiles/glance/README` doesn't exist — `docs/SPEC.md` and Glance's `docs/gates-stage-host.md` document it.
6. **The release-time check on the owner's real panel** stays the console away gate (`glance-gate run --mode away` on the console), unchanged and unchallenged by Stage. If asked, make it a short explicit release step (hidden Shadow check on the real panel) — currently no new code exists for it.
7. **Optional/low priority**: trim the stage account's login items/agents to cut its ~1.5–1.8 GB logged-in memory (don't change measurement conditions without re-checking); make `away-gate.sh` print failed-stage details; document new facts in SPEC as discovered.

## Quick reference

```sh
# Stage CLI (~/.local/bin/stage)
stage status [--json]        # session/login, viewer connected/capture_ok, running jobs, machine state
stage up | down | reset      # up: login if needed, viewer connect, mirror input prefs, clear alerts, snapshot
stage mirror-input           # re-copy console trackpad/mouse/keyboard prefs into stage + verify driver
stage viewer connect|release # experiment only: release fails the visible tier
stage run NAME --timeout S -f FILE   # job as stage account; refuses when down; resets tainted session once
stage exec [--apply] --name N --timeout S -- 'cmd'
stage sync-src LOCAL DEST    # push a checkout (preserves dist, target, vsession build outputs; refuses if busy)
stage shot OUT.png           # viewer capture (auto reset once if capture-broken)
stage deploy MAC_PATH        # copy tool into /Users/Shared/glance-lab/apps
stage install --mac-dir mac  # push lab.sh etc. to ~/dev/stage-lab; needs the stage up (jobs now refuse when down)

# Gate flow (Linux; owns up/down)
profiles/glance/run-gates.sh hidden|away|away-diag|ab-proof|repeat
REPEAT_STAGE=away.settings.visible REPEAT_N=5 run-gates.sh repeat
GLANCE_GATE_AB_BASE_REF=HEAD run-gates.sh away

# Checks
cd ~/dev/glance-v13-work/wt/stage && cargo test -p glance-gate   # expect all pass; clippy clean
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/tests   # 143+ tests, gate_ab_stats 36
```
- Profiles in `~/dev/stage/profiles/glance/`: `env.sh` (shared env: GLANCE_STAGE, VSESSION_INJECT=inproc, simulated notch, VSESSION_FIXED etc. + hidden watcher), `hidden-gate.sh`, `away-gate.sh`, `away-diag.sh`, `ab-proof.sh`, `stage-repeat.sh`, `run-gates.sh`.
- Canaries in Glance repo `tools/gate-ab/canaries/{slow-raster,leak-close}.patch`; builder `scripts/gate-ab-build.sh REF NAME [--patch FILE]` builds "Glance Dev.app" per arm in its own worktree/target under `target/gate-ab/`; stats `scripts/gate_ab_stats.py`.
- Exit codes for A/B: 0 pass, 1 regression, 3 broken, 4 insufficient, 75 extend (stats); `gate-ab.sh` exits with stats code; 65 = baseline can't measure (predates A/B harness).
- When a flow is interrupted (e.g. server restart), run `stage down` (jobs refuse if down; down refuses if jobs run). If the console shows "attention", read its `problems` in `verdict.json` and check `~/dev/stage-lab/watch/stalls.log` + `/usr/bin/log show` (`/usr/bin/log`, never `log` on remote zsh; local shell is zsh: no PIPESTATUS, no word-splitting).

## Style / expectations from the owner

Plain language, short, tables for status reports; honest reporting (no overstating, name unverified things); root-cause fixes, not workarounds; the owner gave full autonomous authority and doesn't want to be asked questions mid-work — make the call, report results, say clearly what needs their decision only when it changes what "passing" means (e.g. gate policy/ceilings). Keep their Mac's console session undisturbed; use `stage` for everything on the Mac. Keep evidence in `~/.local/share/stage/evidence/runs/` and update `~/dev/glance-v13-work/renewal/STATE.md` at milestones.
