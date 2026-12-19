# Stage standalone architecture

Status: foundation design grounded in the v0 Twin and Shadow Phase 1–3 facts (2026-12-19).
Stage v0 deliberately proves one macOS stage (the Glance hidden background GUI account) with a
Linux-side CLI and daemon. The standalone product generalises the same model to multiple stages,
profiles, a Rune GUI and a privileged helper without weakening the v0 safety rules.

## 1. Current v0 foundation

Stage v0 is a working reference implementation, not a mock-up:

- **Twin stage**: a dedicated non-admin macOS account (`glance-stage`, uid 502) logged in as a
  hidden background GUI session through Screen Sharing, with a virtual 120 Hz display
  (1800x1169 pt, no notch) when it is a Stage Host. The console user's session, apps, files and
  `/Applications/Glance.app` are never touched.
- **Linux-side daemon**: `stage daemon` is a systemd user unit (`stage-daemon@glance`) that holds
  one persistent Screen Sharing/RFB connection to the stage from up to down (SPEC fact 24). Long
  flows must be started under `systemd-run --user` so an OpenCode restart cannot kill them before
  their `stage down` cleanup (SPEC fact 27).
- **Mac-side lab**: a WatchPaths runner, console watchdog (`watchprobe`), `consolestate`,
  snapshots/diffs, `panelprobe.swift` (SPEC fact 28), `hidden-watch`, and the job guard/audit.
- **Leases (R18)**: `mac.lease.json` under the evidence root is an atomic tmp+rename lease with
  owner/reason/acquired/expires, same-owner renewal, expired-lease reclaim and conflict exit 97.
  `profiles/glance/run-gates.sh` acquires a lease before `stage up`, releases it after `stage down`
  and fails fast on conflict without touching the stage.
- **Evidence**: Twin bundles under `evidence/runs/<stamp>-<name>/verdict.json`, Shadow bundles under
  `evidence/shadow/<stamp>-<name>/verdict.json`, composite certification verdicts at
  `evidence/composite-*.json`, and `stage evidence list|show|prune` with newest-first ordering.
- **Shadow Phase 1–3** (`docs/SHADOW-SPEC.md`): Shadow runs on the console user's real physical
  panel, hidden below the wallpaper; it is off by default, needs per-run consent (>= 4 trimmed
  chars), is badged `hidden, not isolated`, and is controlled by a preflight/script guard with a
  Shadow lock and clean evidence bundle. `stage shadow run` enforces guards, snapshots machine
  state, runs the payload with the `STAGE_SHADOW` contract environment, and records
  `ShadowVerdict`. `stage compose` certifies only when both Twin and Shadow evidence are clean for
  the same app commit and binary sha256 within the max age; neither half certifies alone.
- **Phase 3 live proof (2026-12-19)**: the Shadow runner proved the real Mac panel cleanly
  (built-in 1800x1169 @ 120 Hz, notch 38/790/790, four physical checks, watcher clean, frontmost
  clean, `machine_state_changes=[]`). The Glance payload through `scripts/gate-settings.sh --hidden`
  failed because its harness injects `libvsession.dylib`: ~10 MB baseline memory overhead and exit
  75 inconclusive under load (Fact 29). This confirms Shadow Phase 2 needs a native
  `STAGE_SHADOW=1` hook in the app without dylib injection for real-panel certification.
- **Twin footprint floor (Fact 30, macOS 27.2.1 build 26B131)**: measured `stage status
  --footprint` fell from 2309 MB untrimmed (360 procs, 4213.5 MB RSS) to 1961 MB (-348 MB /
  -15 percent, 302 procs) with 33-label Lean overrides, and 1811 MB (-498 MB / -22 percent, 297
  procs) with Finder and Dock unloaded. Under SIP, 44 of 46 Apple launch agents refused
  `launchctl bootout` with exit 150 and respawned via MachServices/XPC after re-login despite
  `launchctl disable` returning 0; only Finder and Dock accepted bootout and stayed absent across
  re-login (needing `launchctl bootstrap`, not `kickstart`, to revive). The Twin hard floor on
  SIP-enabled macOS is therefore ~1.8 GB active (0 MB active GUI at rest); Shadow
  (`STAGE_SHADOW=1`) is the ~30-100 MB low-RAM path.
- **Profiles (new foundation)**: `crates/stage-core/src/profile.rs` defines the measured toggle
  catalog, presets (Lean/Realistic/Custom), resource budgets, validation badges/warnings/errors,
  deterministic 128-bit FNV-1a profile hashes and profile diffs, all pure and Linux-testable.

## 2. Workspace and component boundaries

| Component | Platform | Responsibility | Must never |
|---|---|---|---|
| `stage-core` | OS-neutral Rust, no `unsafe` | Config, profiles/catalog/validation/hash/diff, guard/policy, leases, evidence schemas/listing/pruning, Shadow/composite validation, job transport types | Call platform APIs directly or add UI/network dependencies |
| `stage-macos` | macOS backend crate (objc2, like Glance) | Account create/remove, launchd/LaunchAgents, login/session inspection, input mirroring, HID/console snapshots, watchdog, Screen Sharing/RFB viewer helpers, `panelprobe`/`hidden-watch`, privileged-helper client | Act on the console user's apps/files or `/Applications/Glance.app` |
| `staged` | Linux-side daemon (unprivileged) | Owns per-stage viewer connections and lifecycle state, serves the Unix socket, schedules jobs, leases, evidence, approvals, export | Hold root privileges or talk to the Mac except through the guarded transport |
| `stage-helper` (`crates/stage-helper`) | macOS privileged helper binary (root, launchd; Linux dry-run/testable) | Narrow allowlisted privileged operations implemented as subcommands `create-account`, `remove-account`, `seed-golden-home`, `reset-home`, `apply-firewall`, `seed-tcc`; validates every op through `stage_core::helper::plan_helper_op`, verifies R21 approvals via `verify_executable`, prints shell-free macOS argv (`sysadminctl`/`dscl`/`launchctl`/`pfctl`/`tccutil`/`sqlite3`) in dry-run and fails closed on non-macOS `--execute` with exit 97 | Offer a general root shell, bypass policy/audit/approvals, execute on non-macOS, or modify the console account |
| `stage` CLI | Linux/macOS CLI | Stable scriptable client for all daemon/local-core commands, `--json`, documented exit codes | Have hidden state or bypass daemon policy |
| `stage-app` | Rune GUI | Stage list, profile editor with catalog toggles/costs/badges, live view/take-over, run timeline, evidence browser, watchdog panel, approvals queue, menu-bar kill switch | Be a second source of truth (it is a daemon client) |

`stage-core` is the contract boundary: profile validation, catalog, hashing, lease logic, evidence
listing/pruning and Shadow/composite composition are testable on Linux with temp directories and
no Mac SSH. Platform code stays behind the Mac backend.

## 3. Daemon and socket protocol

The CLI and GUI are both clients of `staged`. The v0 socket is
`$XDG_RUNTIME_DIR/stage/<name>.sock` with one JSON object per line each way; every response carries
`ok` and, on failure, `error`. Current ops: `status`, `shot`, `click`, `move`, `drag`, `type`,
`key`, `combo`, `connect`, `disconnect`.

Complete v1 read+write control-plane protocol (same JSON-lines envelope, versioned handshake,
local peer authentication, no network listener by default, all handled before the `want_up` viewer
gate and emitting best-effort `events.jsonl` records on state mutations):

- `hello` (`protocol_version=1`, stage, full ops list), `profiles.catalog`,
  `profiles.validate {profile}`, `profiles.plan {profile, uid, account?, full_name?, approval_id?}`
  (`profiles.diff`/`profiles.hash` remain pure core/CLI helpers in v1).
- `leases.status|acquire|release` with the same atomic semantics as the CLI.
- `stages.list`, `stages.create {profile, account, uid}`, `stages.clone {source, name, account, uid}`,
  `stages.transition {name, to, reason}` (start/stop/reset/destroy later map onto transitions).
- `approvals.list|request|approve|deny|expire` (R21).
- `evidence.list` and `events.list` with cursor/category/stage/limit filters.
- Policy refusals (`Error::Refused`) return `ok:false` with `error_code:"refused"` alongside the
  error text; I/O/protocol failures use `error_code:"error"`. `stage_core::rpc::DaemonClient`
  exposes typed methods (`hello`, `status`, `profiles_catalog`, `validate_profile`, `plan_profile`,
  `leases_status`, `lease_acquire`, `lease_release`, `stages_list`, `stage_create`, `stage_clone`,
  `stage_transition`, `approvals_list`, `approval_request`, `approval_decide`, `approval_expire`,
  `evidence_list`, `events_list`) and maps `error_code:"refused"` back to `Error::Refused`.
- Future additions (not in v1): `stages.start|stop|reset|destroy`, `stages.health`, `evidence.show/prune`
  daemon ops, `jobs.run/status/cancel`, subscriptions/stream events for a live GUI timeline.

The daemon owns viewer lifetime (hold from up to down, reconnect/reset once if capture is broken),
leases and stage locks. CLI and GUI commands are thin RPC calls plus local pure `stage-core`
operations.

## 4. Multi-stage lifecycle

Stages are declarative objects built from a validated profile; no mutation happens outside explicit
lifecycle operations.

1. **Create** (`stages.create`): validate the profile (`stage profile validate`: name, catalog
   ids, duplicates, dependencies, machine-wide blocks, budgets, badges). `stage-helper` creates a
   unique non-admin stage account/uid, writes the pre-login disable list and Setup-Assistant
   skips, seeds a clean home template (no widgets, no accounts), installs the stage runner and
   records a golden-home snapshot plus profile hash/estimated RSS. Admin is opt-in per stage at
   creation (badge `reduced isolation`, warning), changeable later with re-login; non-admin stages
   route privacy grants to the approvals queue.
2. **Start**: acquire the Mac lease, connect the retained viewer, log in the stage account, mirror
   console input preferences (fact 22), dismiss login alerts, snapshot machine state and console
   processes (fact 23), then mark the stage ready. Start is refused while another job or a tainted
   session state exists; viewer broken/tainted sessions reset once first.
3. **Reset**: log out, return the home to the golden-home snapshot (fast creation-time reset),
   re-apply the pre-login disable list and profile toggles, then start fresh. Used to recover
   `capture-broken`, tainted sessions and drift after macOS updates. The privileged steps map to
   `stage-helper reset-home` / `seed-golden-home` plans.
4. **Clone**: create a new unique stage account from another stage's golden home + profile
   (independent viewer/lifecycle); clone never copies live home state or credentials.
5. **Destroy**: log out, stop jobs/leases, have `stage-helper remove-account` remove the stage
   account, home, LaunchAgents and golden snapshot, verify clean; report console/machine-state
   snapshots. Never removes the console account or protected apps.
6. **Health/re-provision**: verify catalog entries against the current macOS build (`26B131`
   baseline; re-verify after updates), compare live drift to profile (`stage profile diff`),
   surface stale toggles and offer golden-home re-provision.

All stage transitions are policy-checked, rate-limited and audited with evidence bundles. Concurrent
stages are bounded by free RAM (16 GB Mac → 1–2 stages in v0 measurements) and lease/lock rules.

## 5. R21 approvals queue

Some operations cannot be automated safely or at all without human presence (Accessibility/Input
Monitoring TCC grants on non-admin stages, GUI-only settings, admin escalation, login-item/BTM
changes, privileged helper actions beyond the allowlist). R21 defines a durable approvals queue in
`staged`:

- A request records id, stage, kind, requested_by, reason, payload/diff, created_at, expiry and
  status (`pending`, `approved`, `denied`, `expired`). Agents can only create requests and observe
  status; they cannot self-approve.
- The Rune GUI and `stage approvals` list requests with context, risk badge and the exact command
  the helper/agent will run. A human decision is recorded once with audit fields.
- `stage-helper` executes only explicitly approved, unexpired requests through its fixed
  allowlist, then records the result and closes the request. Denied/expired requests execute
  nothing. Non-admin stages use this path instead of granting admin rights.
- Requests are visible in the same daemon event stream as stage lifecycle and evidence, so the GUI
  approvals panel and CLI agree.

## 6. Profiles and Glance `stage.toml` integration

A standalone profile is a validated, hashed document:

- `StageProfile`: name (`[a-z0-9_-]+`), `kind` (`twin`/`shadow`), `preset`
  (`lean`/`realistic`/`custom`), `admin`, `budget` (`max_rss_mb`, `max_idle_cpu_pct`, both
  optional), `enabled_toggles`, `protected_apps`.
- `builtin_catalog()` carries measured entries (macOS 26B131 from
  `prototypes/trim-proposal.md`) with scope (`stage_only` / `machine_wide_blocked`), mechanism
  (`launchd` / `defaults` / `scripted_gui` / `needs_admin`), effect (`live` / `after_relogin` /
  `creation_only`), estimated RSS, dependencies and default off. Machine-wide entries (Night Shift,
  True Tone, Wi-Fi, Bluetooth, system volume, display sleep assertions) are always rejected.
- Presets: Lean (no toggles, 2500 MB RSS cap, 5% idle CPU cap), Realistic (`now_playing`,
  `batteries`, `finder_quicklook`, `notifications`, `spotlight`, 3800 MB, 10% CPU), Custom (no
  toggles, no caps). Validation computes estimated RSS (Twin base 1650 MB, Shadow base 0 MB, plus
  unique enabled toggles), warns over budget, adds badges (`hidden, not isolated` for Shadow;
  `reduced isolation` + warning for `admin=true`), and emits a deterministic 128-bit FNV-1a
  32-char lowercase hex `profile_hash` over canonical sorted fields. `diff_profiles` reports
  hashes, changed fields, toggle additions/removals and RSS delta. `load_profile`/`save_profile`
  choose TOML or JSON by extension.
- Glance integration: Glance's `stage.toml` keeps `[mac]`, `[stage]` and `[shadow]` (off by
  default, consent per run, protected apps). A future `[profile]`/profile reference selects the
  stage profile the same way: presets can be written by `stage profile preset` and validated
  before `run-gates.sh` acquires the R18 lease and starts a stage. `run-gates.sh` already passes
  only allowlisted env (`GATE_ARGS`, A/B knobs, repeat knobs), never console home secrets; lease
  ownership defaults to `stage-gates` with `STAGE_LEASE_OWNER`/`STAGE_LEASE_TTL_MINS` overrides
  and `STAGE_SKIP_LEASE=1` escape hatch. Evidence bundles record profile hash, app commit,
  binary sha256 and console/machine-state facts so certification and regression claims stay
  tied to an exact measured artifact.

## 7. Shadow implementation constraints for standalone

From Phase 1–3 and Fact 29:

- Twin and Shadow are distinct kinds: Twin measures in a hidden test account (regression
  detection only); Shadow runs hidden below the wallpaper on the console real panel (physical
  checks only: built-in panel, >= 120 Hz, hardware notch geometry, dock/menu-bar visible frame via
  read-only `panelprobe.swift`). Composite certification requires both clean for the same app
  commit + binary sha256 within the configured max age.
- Shadow is off by default and local-first: disabled config or missing per-run consent refuses
  with exit 97 before any SSH; the script guard rejects display assertions, machine-wide writes,
  name-based kills, privilege escalation, protected apps and Discord; a Shadow lock prevents
  concurrent runs; the hidden watcher must be running with no `VIOLATION`; a Glance dev bundle
  prefix (`com.heyimteee.glance.dev`) winning frontmost is a hijack while ordinary user app
  switching is recorded and allowed.
- Native `STAGE_SHADOW=1` support in the app (hidden below wallpaper, never activate, heartbeat)
  is required for the first genuinely clean real-panel memory certification. Dylib-injected
  harness runs (`scripts/gate-settings.sh --hidden` injecting `libvsession.dylib`) add ~10 MB
  baseline overhead and exit 75 inconclusive under load; standalone Shadow verification must not
  reuse that injection path.
- Panel/geometry and machine-state readings come from read-only probes; Shadow never edits the
  console's protected preferences or leaves hidden watchers running after cleanup.

## 8. Safety and verification invariants

- Hard rules R1–R8 remain binding in every component: never touch the console user, run guarded
  jobs only as the stage account, kill only checked PIDs Stage started, attach the watchdog
  verdict to every run, snapshot console processes before/after transitions, ask for admin only
  when needed, keep the viewer connected, and never report a check that did not run as pass.
- Leases serialise Mac use between agents; conflicts exit 97; a flow that failed to acquire a
  lease never starts or stops a stage and never releases another owner's lease. Release failures
  warn on stderr without clobbering a gate exit code.
- Evidence is append-only per run under the evidence root; listing/pruning degrades gracefully
  when a kind directory is missing; composite verdicts enumerate what Twin proved, what Shadow
  proved and what remains unproved.
- Core logic (profile catalog/presets/validation/hash/diff, evidence listing/show/prune, leases,
  Shadow policy/composition) is verified in Linux unit tests and offline temp-config smokes;
  only real Mac panel runs (probe/live Shadow/Twin gates) require the owner's Mac and its lease.
