# Stage standalone architecture

Status: foundation design grounded in the v0 Twin and Shadow Phase 1–3 facts (2026-12-19).
Stage v0 deliberately proves one macOS stage (the Glance hidden background GUI account) with a
Linux-side CLI and daemon. The standalone product generalises the same model to multiple stages,
profiles, a Rune GUI and a privileged helper without weakening the v0 safety rules.

## 1. Workspace and component boundaries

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

Distribution/signing: Stage is signed with a local stable self-signed code-signing identity
created or reused at install (in the owner's login keychain or a Stage-owned keychain) so TCC
grants persist across Stage updates; there is no Developer ID and no notarization. Upgrade
re-signs with the same identity, uninstall offers to remove it, and `doctor` reports identity
presence/validity and grant state.

## 2. Daemon and socket protocol

The CLI and GUI are both clients of `staged` over a local JSON-lines socket (no network listener by
default). Policy refusals (`Error::Refused`) are distinguishable from I/O/protocol errors, and state
mutations emit best-effort event records. The daemon owns viewer lifetime (hold from up to down,
reconnect/reset once if capture is broken), leases and stage locks. CLI and GUI commands are thin
RPC calls plus local pure `stage-core` operations.

## 3. Multi-stage lifecycle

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

## 4. R21 approvals queue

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

Separately, shared-session macOS TCC permissions use an owner-initiated setup step (`stage
permissions`, onboarding or `stage doctor` remediation) that triggers prompts for Stage's own
Accessibility, Screen Recording and Input Monitoring (listen-only owner-input detector) and the
app under test's declared permissions; approvals yield real (`native`) grants. Real runs preflight
all required grants and never prompt (missing grants refuse before launch with "run the permission
setup"; a prompt during a run fails the run). Shared-session denied/not-determined `tcc-isolated`
states are emulated through the in-app adapter for app-handling tests (none for non-cooperating
apps; OS enforcement requires `fidelity: native`); isolated accounts keep native helper seeding.
Apps launch via LaunchServices as their own responsible process, and setup warns on ad-hoc-signed
apps (grants reset each rebuild) recommending a stable signing identity.

## 5. Profiles and Glance `stage.toml` integration

A standalone profile is a validated, hashed document:

- `StageProfile`: name (`[a-z0-9_-]+`), `kind` (`twin`/`shadow`), `preset`
  (`lean`/`realistic`/`custom`), `admin`, `budget` (`max_rss_mb`, `max_idle_cpu_pct`, both
  optional), `enabled_toggles`, `protected_apps`.
- `builtin_catalog()` carries measured entries (macOS 26B131) with scope (`stage_only` /
  `machine_wide_blocked`), mechanism (`launchd` / `defaults` / `scripted_gui` / `needs_admin`),
  effect (`live` / `after_relogin` / `creation_only`), estimated RSS, dependencies and default
  off. Machine-wide entries (Night Shift, True Tone, Wi-Fi, Bluetooth, system volume, display
  sleep assertions) are always rejected.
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

## 6. Shadow implementation constraints for standalone

From Phase 1–3 and Fact 29:

- Twin and Shadow are distinct kinds: Twin measures in a hidden test account (regression
  detection only); Shadow runs in the console session while the owner is active on the real
  built-in panel, never taking the cursor or keyboard focus and never showing on screen (a
  below-wallpaper window level is an implementation detail). Shadow supplies the real-panel
  checks (built-in panel, observed refresh, hardware notch geometry, dock/menu-bar visible frame
  via read-only `panelprobe.swift`); a virtual-display mechanism can only yield emulated
  panel/notch fidelity. Composite certification requires both clean for the same app commit +
  binary sha256 within the configured max age.
- Shadow is off by default and local-first: disabled config or missing per-run consent refuses
  with exit 97 before any SSH; the script guard rejects display assertions, machine-wide writes,
  name-based kills, privilege escalation, protected apps and Discord; a Shadow lock prevents
  concurrent runs; the hidden watcher must be running with no `VIOLATION`; a Glance dev bundle
  prefix (`com.heyimteee.glance.dev`) winning frontmost is a hijack while ordinary user app
  switching is recorded and allowed.
- Support for the mode-neutral in-app adapter contract (the three coexistence guarantees in the
  console presentation, heartbeat, and the authenticated in-process adapter for native
  click/typing plus emulated foreground/real-cursor) is required for the first genuinely clean
  real-panel memory certification; below-wallpaper window level is the reference technique, not
  the contract. Dylib-injected harness runs (`scripts/gate-settings.sh --hidden`
  injecting `libvsession.dylib`) add ~10 MB baseline overhead and exit 75 inconclusive under load;
  standalone Shadow verification must not reuse that injection path.
- Panel/geometry and machine-state readings come from read-only probes; Shadow never edits the
  console's protected preferences or leaves hidden watchers running after cleanup.
