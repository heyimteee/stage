# Stage v0 — spec

Stage gives agents a hidden, isolated macOS GUI session ("a stage") on the user's Mac, so every Glance
test and gate runs there instead of in the user's own session. v0 is an internal tool for Glance:
CLI first, one stage (`glance`), macOS only. A Rune GUI and other OSes come only after v0 proves its
worth (see `docs/PLAN.md`).

## Terms

- **Console session**: the user's own login session on the Mac (account `consoleuser`). Never touched.
- **Stage**: a dedicated non-admin macOS account (`glance-stage`, uid 502) logged in as a background
  GUI session through Screen Sharing. It has its own WindowServer session and a virtual 120 Hz display
  (1800×1169 pt @2x, no notch).
- **Viewer**: Stage's one persistent Screen Sharing (RFB) connection to the stage. All screenshots and
  input go through it. Keeping it connected is mandatory (see Rules R7).
- **Runner**: the launchd agent inside the stage (`dev.glance.lab.twin-runner`) that executes job
  scripts dropped into `/Users/Shared/glance-lab/jobs`.
- **Job**: a POSIX sh script run as the stage account through the runner, checked by the guard first.
- **Watchdog**: read-only monitors in the console session (frame timing, WindowServer stalls,
  console state) plus before/after process snapshots of the console session.

## Facts v0 is built on (all measured 2026-12-12, macOS 27.2.1, M4, 16 GB)

1. Logging in as a non-console user over Screen Sharing (ARD auth, RFB 003.889) creates that user's
   background GUI session; it persists after disconnect.
2. Real cost of a stage: ~1.8 GB (`footprint` sum), idle CPU ≈ 0.
3. Metal renders and animates in the stage; `NSView.displayLink` ticks at 8.33 ms; windows become key.
   `CVDisplayLink` is throttled (~10 Hz) there.
4. Screen Sharing's capture agent in the stage exits 15 s after the last viewer disconnects; any later
   agent can't find the stage's virtual display ("display index not found") and returns black frames
   until the stage logs out and in. → one persistent viewer.
5. Every stage login causes one WindowServer stall burst (35–50 log lines in ~2 s) with no dropped
   frames on the console panel. The first ever login of an account restarted ~39 console services.
   → log in rarely; keep the stage up.
6. Apple launchd agents cannot be disabled per account (SIP; even root overrides are pruned at login).
   Only third-party labels and preference/feature switches work.
7. RFB input is real input in the stage session and never moves the console cursor. RFB framebuffer
   capture needs no Screen Recording grant.
8. `CGEvent.postToPid` does NOT deliver to apps in the stage (off-console) session: 0/50 moves and
   0/10 clicks arrived, while RFB clicks through the viewer arrived 10/10. Anything that injects
   input by posting CGEvents (Glance's vsession hidden tier) needs an in-process path or Stage's
   viewer input inside a stage.
9. The stage session locks itself after ~25 min idle (screen saver + password) unless the stage's
   screen saver is off; `stage unlock` types the stored password into the lock screen.
10. A Glance test build launched directly (not hidden) in the stage is SIGKILLed by Glance's
   hidden watcher, by design (visible window above the hidden band).
11. The stage session also locks on Mac sleep/wake even with its screen saver off. `stage up` and
   `stage run` check `CGSSessionScreenIsLocked` and unlock first (recorded in the run bundle).
12. Privacy prompts ("X would like to control this Mac", one per new ad-hoc binary identity that
   asks for Events/Input Monitoring) queue up in the stage's foreground and cascade 29 pt apart.
   A foreground prompt changes menu-bar ownership and made Glance's hidden consistency check fail
   1-3 times in 6 (a Rune helper window placed 30 pt lower); with the prompts cleared it passed
   8/8. `stage run` denies queued prompts before a run and counts any that appear during it.

13. The runner's launchd ProcessType decides the performance class of everything a job starts.
   `Background` (the first runner) throttled CPU/IO and coalesced timers for the gate, its tools
   and the app under test: runs ~3.5x slower, timing checks failing. The runner is `Interactive`.
14. Tooling written for a single account breaks in a second one in predictable ways: fixed `/tmp`
   paths owned by the first account, CGEventPostToPid (dropped off-console), fixed sleeps tuned to
   the console, and safety guards that sample the console user (Discord, HID idle). Each needs a
   per-account or Stage-aware form.

15. A connected Screen Sharing viewer makes screensharingd hold a machine-wide PreventSystemSleep
   assertion ("Remote user is connected"). An always-on viewer therefore kept the console user's Mac
   from ever idle-sleeping. The daemon connects on demand and closes the viewer after 30 min idle (2 min made
   every check-in reconnect cold: black frames, fact 4);
   a later screenshot that comes back black (fact 4) triggers one automatic `stage reset`.
16. Jobs hold `caffeinate -i` (no idle sleep under a running job) and never a display assertion;
   scripts on a Stage host must not hold one either (`caffeinate -d` keeps the console display on).

17. `push`/`sync-src` replace the destination directory (rm + rename). Done under a running gate
   it orphaned the gate's working directory: the run passed but its final journal copy failed
   (exit 2). Pushes now refuse while any stage process has its cwd inside the destination.

18. With no other viewer connected, the first Screen Sharing connection's input is silently
   dropped for a while (a cold agent; cf. fact 4): `stage-input move` left the cursor unmoved,
   a later one sometimes worked. Measured: input goes live ~1.24 s after a 1 s settle (~2.2 s after
   connecting), consistently from cold. stage-input now proves input is live (1-point nudge read back via
   CGEventGetLocation, up to 5 s) before any action, and fails loudly otherwise.

19. Nobody dismisses notifications in the stage session. System alerts ("Extensions Added",
   "App Background Activity", one per app installed machine-wide) stack up on the right and
   persist even under Do Not Disturb (now on, per user, in the stage). Notification Center then
   holds a full-screen layer-23 window and its banners answer WindowServer hit tests in the top
   right, which failed Glance's real-cursor level check. `stage run` reports
   `stage_notifications_onscreen`; dismiss with the hover close button (2888,96 px for the top
   alert, repeat). The stage's Control Center shows machine-wide Wi-Fi/Bluetooth/display/sound
   controls: never click those.
20. A Screen Sharing connection adds a menu-bar item to the stage session (and shows the "screen
   is being controlled" popover), shifting every status item to its left. Tools must connect
   before reading status-item positions and stay connected.

21. Lifecycle belongs to the caller. A logged-in stage costs ~1.5-1.8 GB whether or not it is
   used, so the gate flow (profiles/glance/run-gates.sh) runs `stage up` -> sync -> gates ->
   `stage down` on every exit path. Stage itself never logs out on its own unless the host opts in
   (`idle_down_minutes` in stage.toml; unset by default). `stage down`/`reset` refuse while any
   stage job runs (`--force` overrides), so overlapping flows cannot cut each other off.

22. Input settings are machine-wide at the driver. A stage login pushes the stage account's own
   trackpad/mouse/keyboard preferences into the shared HID driver: with the stage's defaults it
   turned the console user's tap to click and three-finger drag off (their preference files
   untouched, so the settings looked on but did nothing). `stage up` now mirrors the console
   user's input domains (built-in/Bluetooth trackpad and mouse) and global input keys into the
   stage, re-applies them in the stage session (activateSettings -u), and verifies the driver's
   active values against the console's (`driver_matches_console`); `stage mirror-input` does it
   on demand. Other machine-wide state a login may push needs the same treatment when found.

23. Machine-wide state is snapshotted around every `stage up`, `stage down` and `stage run`
   (console side, read-only): volume/mute, default audio output/input, hidutil key mapping, the
   trackpad driver's active values, keyboard backlight, display-sleep assertions held by stage
   processes. Any change is printed as a WARNING and recorded as `machine_state_changes`.
   Brightness is recorded only (ambient light moves it); Night Shift/True Tone are not monitored
   (private API). App Nap was ruled out as the cause of the ~30% visible-tier slowdown
   (NSAppSleepDisabled: raster 9.7-11.4 ms vs 10.4-12.6 baseline).

24. The visible tier needs a connected viewer for the stage's whole up-time. With the viewer
   released, the stage session's display is not presented: Glance's notch did not expand
   (fidelity "Rune regions differ"), Settings did not open from the gear (peer tie), and
   WindowServer logged synchronize-timeout bursts on the console (the unexplained 20:52/21:26
   bursts of 2026-12-13 fell in such windows). Reproduced on demand with `stage viewer release`;
   a reconnect then captured only black until a re-login (fact 4). So the daemon holds the viewer
   from up to down (no idle linger; supersedes fact 15's linger), `stage run` connects it and
   resets once if the display is not live, and the Mac sleeps again because the gate flow takes
   the stage down (fact 21). The hidden tier does not depend on it.

25. A stage session whose viewer was dropped is tainted even when captures look live again after a
   reconnect: an away run on such a revived session failed target7 graphics-after-close
   (54.9 MB at close2s, ceiling 0) while the same run from a fresh login passed every stage
   (21/21, 2026-12-14 03:42). `stage run` resets the session once before a job when the viewer's
   current connection started more than 120 s after the session's login (loginwindow start), or
   when its display is not live. `stage up` also dismisses the alerts a login re-posts.

26. The stage session's loginwindow runs with real uid 0 and effective uid = the stage account:
   `pgrep -U`/`ps -U` (real uid) never see it. Session checks match the effective uid
   (`ps -axo uid=,comm=`). A first version of the jobs' "stage is down" check used `pgrep -U`
   and refused every job; the login-time read used `ps -U` and silently never saw a login.

27. Anything launched directly inside an agent pane dies when that pane's process group or
   OpenCode itself restarts, mid-run, before the flow's cleanup trap can take the stage down.
   Long-running Mac work must be isolated under the systemd user manager: the viewer daemon runs
   as the `stage-daemon@glance` user unit, and long gate flows/soaks are launched with
   `systemd-run --user --collect --unit=<name> ...` (e.g.
   `systemd-run --user --collect --unit=stage-away profiles/glance/run-gates.sh away`). Then an
   OpenCode restart leaves the daemon and the run alive and `run-gates.sh` still owns its
   `stage up` -> gates -> `stage down` cleanup.

28. Shadow's physical checks come from `mac/panelprobe.swift`, a read-only AppKit + CoreGraphics
   probe run on the console. It initializes `NSApplication.shared` and calls
   `setActivationPolicy(.prohibited)` before reading screens (no Dock icon, no menu-bar
   activation), prefers the built-in display (`CGDisplayIsBuiltin`), falls back to
   `NSScreen.main ?? NSScreen.screens.first`, and prints one JSON object (`is_builtin`,
   `display_id`, `width`, `height`, visible frame, `backing_scale`, `max_fps`, `safe_area_top`,
   auxiliary top widths) without opening windows or posting events. Verified on the real Mac
   panel 2026-12-19: built-in display id 1, 1800x1169 pt, 120 Hz, safe area top 38, auxiliary
   top widths 790/790, visible height 1130.

29. The 2026-12-19 live Shadow Phase 3 proof on the real Mac panel (commit `8e3593f`, dev bundle
   sha256 `897caebca28f89488ec82fbd387796f24471604c55d21bd65a3c8c945b3e4efe`, bundle
   `~/.local/share/stage/evidence/shadow/20261219-170329-glance-shadow-proof/verdict.json`)
   passed every Shadow runner check: console `clean`, `watcher_violations=0`,
   `frontmost_hijacked=false`, all four physical panel checks, `machine_state_changes=[]`, and
   clean hidden-watch stop afterward. The payload exited 75 (inconclusive) with
   `GATE FAIL count=6`: `profiles/glance/shadow-gate.sh` runs `scripts/gate-settings.sh --hidden`,
   which injects `libvsession.dylib` into the app. That injection adds ~10 MB of baseline memory
   overhead and exits 75 inconclusive under load (observed target7 memory open 44.14 MB vs 33 MB
   ceiling and closed 42.74 MB vs 29.4 MB; target2 preview and target3 dropped frames also
   failed), so the composite verdict is failed (`shadow rc is 1` in
   `~/.local/share/stage/evidence/composite-20261219-8e3593f.json`). This confirms Shadow Phase 2
   needs the native `STAGE_SHADOW=1` hook in Glance without dylib injection for real-panel memory
   certification.

30. Bare Aqua / SIP footprint floor (measured 2026-12-19 on macOS 27.2.1 build 26B131):
   `stage status --footprint` dropped from 2309 MB untrimmed (360 procs, 4213.5 MB RSS) to
   1961 MB (-348 MB / -15 percent, 302 procs) with the 33-label Lean overrides, and to 1811 MB
   (-498 MB / -22 percent, 297 procs) with `com.apple.Finder` and `com.apple.Dock.agent` unloaded.
   44 of 46 Apple `/System/Library/LaunchAgents` returned exit 150 under SIP on `launchctl bootout`
   and kept spawning via MachServices/XPC after re-login despite `launchctl disable` returning 0;
   only `com.apple.Finder` and `com.apple.Dock.agent` accepted bootout (rc=0) and stayed absent
   across re-login (requiring `launchctl bootstrap` rather than `kickstart` to revive).
   Consequently the Twin hard floor on SIP-enabled macOS is ~1.8 GB active (0 MB active GUI at
   rest), while Shadow (`STAGE_SHADOW=1`) is the ~30-100 MB low-RAM path.

## Rules (hard; enforced in code where possible)

- R1 Never act on the console user's account, apps, files, or `/Applications/Glance.app`.
- R2 Jobs run only as the stage account; the guard refuses privilege escalation, other launchd
  domains, the console home, machine-wide state (power, network, audio, display, location), Discord,
  network access from the stage, name-based kills. Every job and its output is audited.
- R3 Kill only PIDs Stage started or that belong to the stage account.
- R4 The watchdog's verdict is attached to every run. Awake WindowServer stalls outside a stage
  login/logout window, console display mode changes, or console frames > 50 ms attributable to a run
  fail that run.
- R5 Console process snapshot before and after every `up`, `down`, `reset`, and `run`; restarts,
  extra copies, and memory change are reported.
- R6 Admin for the stage account only with the user's explicit approval, asked when needed.
- R7 The viewer stays connected while the stage is up; a reconnect gap must stay < 10 s. A black
  frame on a connected viewer marks the stage `capture-broken`; recovery is `stage reset`.
- R8 Honest output: a check that did not run is reported as not run, never as pass.

## Architecture

```
Linux (agents)                                    Mac
┌──────────────────────────┐   RFB/ARD (tailnet)  ┌─────────────────────────────────────┐
│ stage daemon  (systemd)  │◄────────────────────►│ screensharingd → stage session      │
│  - holds the viewer      │                      │   (glance-stage, uid 502)           │
│  - unix socket API       │   ssh as consoleuser     │   runner (launchd WatchPaths)       │
│ stage CLI ───────────────┼─────────────────────►│ /Users/Shared/glance-lab/{jobs,     │
│  - jobs, deploy, watch,  │  (jobs, deploy,      │     results,apps}  (group glancelab)│
│    snapshots, evidence   │   watchdog, snaps)   │ console: watchprobe, stall stream,  │
└──────────────────────────┘                      │   consolestate, snap (read-only)    │
                                                  └─────────────────────────────────────┘
```

- `crates/stage-rfb`: RFB client library (ARD auth, framebuffer, input).
- `crates/stage-core`: config, job transport + guard, console snapshots/diff, evidence bundles.
- `crates/stage`: the `stage` binary (CLI + `stage daemon`).
- `mac/`: files installed on the Mac (runner, bootstrap, watchdog probe, console state, snapshot).

## Config (`~/.config/stage/stage.toml`)

```toml
[mac]
ssh_host = "macbook"
vnc_host = "192.0.2.10"
vnc_port = 5900
console_user = "consoleuser"
lab_dir = "dev/stage-lab"          # relative to the console home: watchdog + snapshots live here

[stage]
name = "glance"
account = "glance-stage"
uid = 502
secret_file = "~/.local/share/glance-lab/stage-account.secret"
shared = "/Users/Shared/glance-lab"
evidence = "~/.local/share/stage/evidence"
```

## CLI (v0)

All commands accept `--json` (machine output) and exit non-zero on failure. Exit codes: 0 ok,
1 failure, 2 usage, 3 stage not up, 4 capture broken, 97 guard refused, 98 timeout.

| Command | Does |
|---|---|
| `stage status` | daemon/viewer state, stage session present, capture ok, stage footprint, watchdog alive + verdict |
| `stage up` | console snapshot; start watchdog if needed; daemon connects (creates the session if absent); wait for runner; snapshot again |
| `stage down` | snapshot; log the stage out via a job; viewer disconnects; snapshot |
| `stage reset` | `down` + `up` |
| `stage exec [--apply] [--timeout S] [-f FILE \| -- SCRIPT]` | run a job (readonly mode unless `--apply`) |
| `stage shot OUT.png [--scale N]` | full-resolution or scaled screenshot through the viewer |
| `stage click X Y`, `move X Y`, `drag X1 Y1 X2 Y2`, `type TEXT`, `key NAME`, `combo MOD+KEY` | input through the viewer (framebuffer pixel coordinates) |
| `stage deploy MAC_PATH [--name N]` | copy an app/tool already on the Mac into `shared/apps/N` with group read/exec |
| `stage watch start\|stop\|report` | console watchdog control and summary |
| `stage snap LABEL`, `stage diff A B` | console + stage process snapshots and their diff |
| `stage run NAME [--timeout S] -- SCRIPT` | evidence-wrapped job: snapshot, watchdog mark, job, snapshot, verdict → bundle |
| `stage shadow contract`, `stage shadow check --consent TEXT [-f FILE \| -- SCRIPT]`, `stage shadow run NAME --consent TEXT --app-commit SHA --app-sha256 SHA [--timeout S] [--band-top Y] [-f FILE \| -- SCRIPT]` | Shadow policy/contract; offline consent + script guard check; live console real-panel run (`hidden, not isolated`) writing a Shadow bundle and verdict (off by default, local-first refusal exit 97) |
| `stage compose --twin TWIN --shadow SHADOW [--out OUT] [--max-age-hours N] [--app-commit SHA --app-sha256 SHA]` | compose Twin + Shadow evidence into a certification verdict (accepts direct JSON, bundle dir, or real Stage `verdict.json`; exit 0 only when certified) |
| `stage lease status`, `stage lease acquire --owner NAME --reason TEXT [--ttl-mins N] [--force]`, `stage lease release --owner NAME [--force]` | R18 generalized Mac lease under the evidence root: atomic acquire/renew, conflict or wrong owner refuses with exit 97 |
| `stage profile catalog` | print the built-in toggle catalog (measured RSS, scope, mechanism, effect, dependencies, verified macOS build) |
| `stage profile preset <lean\|realistic\|custom> --name NAME --kind <twin\|shadow> --out FILE` | write a preset Stage profile as TOML or JSON |
| `stage profile validate FILE` | validate a profile: badges, warnings, errors, estimated RSS, deterministic profile hash; invalid profiles exit 97 via guard refusal |
| `stage profile diff FILE_A FILE_B` | compare profile hashes, changed fields, toggle additions/removals and RSS delta |
| `stage profile plan FILE --uid U [--account A --full-name F --approval ID]` | compile a validated profile into a shell-free apply plan (verified 26B131 launchctl/defaults/manual steps, KEEP floor protected, uid >= 502) and, with `--account`, the full provisioning plan with helper create/seed-golden plans (admin requires an approved matching approval ID); refusal exits 97 |
| `stage evidence list --kind <all\|twin\|shadow\|composite> --limit N` | list Twin `runs/*/verdict.json`, Shadow `shadow/*/verdict.json` and `composite-*.json` newest-first |
| `stage evidence show ID_OR_PATH` | print one verdict JSON by file path, bundle directory or listed evidence id |
| `stage evidence prune --kind <twin\|shadow\|composite> --keep N` | prune the oldest entries of one evidence kind to the newest N (missing directories are a no-op) |
| `stage evidence export ID_OR_PATH --out FILE [--include-events N]` | write an R23 redacted export bundle (schema_version 1; home/console-user/tokens/password-secret values scrubbed with `<HOME>`/`<USER>`/`<REDACTED>`; includes artifact, lease, stages, approvals and newest N events, default 50) atomically |
| `stage helper plan --op <create\|remove\|seed-golden\|reset-home\|firewall\|tcc> --account A --uid U [--full-name F] [--admin] [--profile-hash H] [--disable-label L ...] [--golden-tag T] [--allow-localhost-only] [--service S] [--bundle-id B] [--approval ID]` | plan one narrow allowlisted stage-helper operation: validates uid >= 502, account/reserved names, TCC service/bundle policy, and R21 approval for admin create/remove/seed-TCC; prints shell-free argv JSON/human summary; refusal exits 97 |
| `stage doctor --offline` | local diagnostics without SSH: config validity, shadow off-by-default safety, lease status, stages registry + 16 GB concurrency budget, approval pending/expired counts, evidence counts by kind, events count, and daemon socket presence |
| `stage approvals list [--status <all\|pending\|approved\|denied\|expired>] [--stage S]` | list the R21 durable approvals queue newest fields; expired pending requests are classified `expired` |
| `stage approvals request --stage S --kind <tcc_grant\|admin_escalation\|gui_setting\|login_item\|helper_action> --by ACTOR --reason R --command CMD --ttl-mins N` | create a durable human-approval request with risk badge (`elevated`, `privacy`, or `session`) |
| `stage approvals approve ID --by HUMAN --note N`, `stage approvals deny ID --by HUMAN --note N` | decide a pending unexpired request as a human different from the requester; self-approval, double-decision and expired requests refuse with exit 97 |
| `stage approvals expire` | persist `Pending -> Expired` transitions for expired requests |
| `stage stages list [--all]` | list registered stages (active only unless `--all` includes destroyed) |
| `stage stages show NAME` | show one stage registry record |
| `stage stages create --profile FILE --account ACCT --uid UID` | validate and register a new stage from a profile; refuses invalid profiles, uid < 502 (R1 console/system protection), bad accounts, and duplicate active names/accounts/uids with exit 97 |
| `stage stages clone SRC --name NEW --account ACCT --uid UID` | clone from a live source's validated profile and golden-home tag into a new stage record |
| `stage stages transition NAME --to <running\|stopped\|resetting\|tainted\|destroyed> --reason R` | enforce the lifecycle state machine; invalid transitions and any transition from `destroyed` refuse with exit 97 |
| `stage stages budget --host-ram-gb N` | sum running-stage RSS against 50% of host RAM and report warnings/errors |
| `stage events [--since SEQ] [--category <lease\|stage\|approval\|shadow\|evidence\|helper>] [--stage S] [--limit N]` | replay the durable append-only JSONL event stream (`<evidence_root>/events.jsonl`) in chronological `seq` order after an optional cursor; lease, approval and stage CLI actions append best-effort events |
| `stage daemon` | run the viewer daemon (foreground; systemd user unit provided) |

## Daemon socket API

Unix socket `$XDG_RUNTIME_DIR/stage/<name>.sock`, one JSON object per line each way.
Responses always carry `ok` and, on failure, `error`.

Control-plane ops are handled **before** the `want_up` viewer gate, so they never touch SSH or
Screen Sharing and work while the stage is down:

- `{"op":"hello"}` → `{"ok":true,"protocol_version":1,"stage":"<name>","ops":[...]}` listing the
  control-plane and viewer ops.
- `{"op":"profiles.catalog"}` → `{"ok":true,"catalog":[...]}` built-in profile toggle catalog.
- `{"op":"profiles.validate","profile":PROFILE}` → `{"ok":true,"validation":{...}}`.
- `{"op":"profiles.plan","profile":PROFILE,"uid":U,"account":A?,"full_name":F?,"approval_id":ID?}`
  → `{"ok":true,"apply_plan":{...}}` plus `"helper_plans":[...]` when `account` is given.
- `{"op":"leases.status"}` → `{"ok":true,"held":bool,"state":...,"path":...,"lease":...}`.
- `{"op":"leases.acquire","owner":O,"reason":R,"ttl_mins":N,"force":bool?}` →
  `{"ok":true,"path":...,"lease":{...}}`; `{"op":"leases.release","owner":O,"force":bool?}` →
  `{"ok":true,"path":...,"released":true}`.
- `{"op":"stages.list","include_destroyed":bool}` → `{"ok":true,"stages":[...]}`.
- `{"op":"stages.create","profile":PROFILE,"account":A,"uid":U}` →
  `{"ok":true,"stage":{...}}`; `{"op":"stages.clone","source":S,"name":N,"account":A,"uid":U}` →
  `{"ok":true,"stage":{...}}`; `{"op":"stages.transition","name":N,"to":STATE,"reason":R}` →
  `{"ok":true,"stage":{...}}`.
- `{"op":"approvals.list","status":"all|pending|approved|denied|expired","stage":S}` →
  `{"ok":true,"requests":[...]}`.
- `{"op":"approvals.request","stage":S,"kind":K,"by":ACTOR,"reason":R,"command":CMD,"ttl_mins":N}`
  → `{"ok":true,"request":{...}}`; `{"op":"approvals.approve"|"approvals.deny","id":ID,"by":HUMAN,"note":N}`
  → `{"ok":true,"request":{...}}`; `{"op":"approvals.expire"}` → `{"ok":true,"expired":N}`.
- `{"op":"evidence.list","kind":"all|twin|shadow|composite","limit":N}` →
  `{"ok":true,"evidence":[...]}`.
- `{"op":"events.list","since":SEQ,"category":CAT,"stage":S,"limit":N}` →
  `{"ok":true,"events":[...]}`.

Write-side control-plane ops mutate the same on-disk lease/registry/approvals files as the CLI and
emit best-effort events into `events.jsonl`. Any op hitting `Error::Refused` (R1/R21 policy refusal,
lease conflict, invalid stage transition, etc.) returns `{"ok":false,"error":...,"error_code":"refused"}`
so typed clients (`stage_core::rpc::DaemonClient`) can distinguish policy refusals (`Error::Refused`)
from I/O/protocol errors (`error_code:"error"`).

Viewer ops require the stage to be up: `{"op":"status"}`, `{"op":"shot","scale":4}` →
`{"ok":true,"png_path":...}`, `{"op":"click","x":..,"y":..}`, `{"op":"move",..}`,
`{"op":"drag",..}`, `{"op":"type","text":..}`, `{"op":"key","name":..}`,
`{"op":"combo","keys":"Command+space"}`, `{"op":"connect"}`, `{"op":"release"}`,
`{"op":"disconnect"}`, `{"op":"unlock"}`.

## Helper binary (`stage-helper`)

`crates/stage-helper` is a separate workspace member binary (`#![forbid(unsafe_code)]`) depending
only on `stage-core`, `serde_json`, `clap` and `anyhow`. Subcommands match `stage_core::helper::HelperOp`:
`create-account`, `remove-account`, `seed-golden-home`, `reset-home`, `apply-firewall`, `seed-tcc`.
Global flags: `--approvals-file <PATH>`, `--approval-id <ID>`, `--dry-run`, `--execute`, `--json`.
Every operation is validated through `stage_core::helper::plan_helper_op`; operations requiring R21
approval (admin create, remove, seed-tcc) load and verify the approval via
`stage_core::approvals::verify_executable` and refuse R1/R21 violations (uid < 502, reserved account,
protected bundle, missing/unapproved/expired/wrong-stage approval) with exit 97. `--dry-run` is the
default on non-macOS and prints the exact shell-free macOS system commands (`sysadminctl`, `dscl`,
`launchctl`, `pfctl`, `tccutil`, `sqlite3`, …) as structured JSON/human argv arrays without
executing; `--execute` on non-macOS fails closed with exit 97. No command is ever run through a
shell. Integration tests in `crates/stage-helper/tests/` run the compiled binary with temp approval
files covering uid 501 refusal, unapproved remove refusal, approved remove dry-run shell-free argv,
and Linux `--execute` refusal.
