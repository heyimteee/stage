# Stage

**Isolated, hidden macOS GUI test sessions and real-panel certification for automated agents, without stealing your keyboard, cursor, or desktop.**

Stage is a Rust workspace that runs demanding macOS GUI tests and gates inside a hidden, isolated background account — or, when explicitly opted in, hidden below the desktop wallpaper on the real physical panel — and records auditable evidence for both.

- Rust workspace, **5 crates** (`stage-core`, `stage`, `stage-helper`, `stage-rfb`, `stage-input`), **109 passing tests**
- Safe Rust: `#![forbid(unsafe_code)]` in `stage-core` and `stage-helper`
- Linux host control plane + macOS target lab; no VM required
- CLI-first, JSON output, stable exit codes, versioned daemon RPC

---

## Why Stage

Automating a macOS GUI app on the machine you are actually using breaks down quickly:

| Problem | What happens on a normal desktop | Stage's approach |
|---|---|---|
| Focus theft | Test windows, dialogs and menus steal focus and interrupt typing | Twin runs in a separate hidden account; Shadow keeps windows below the wallpaper and never activates |
| Cursor hijacking | Synthetic input moves the real pointer or clicks the wrong target | Twin input goes through its isolated Screen Sharing session; Shadow never touches the pointer |
| Preference and state drift | Tests mutate the console user's defaults, Dock, widgets and display state | Dedicated non-admin account; before/after machine-state and process snapshots every transition |
| Heavy VM overhead | Full virtual machines are slow, memory-hungry, and do not reproduce the physical panel | Native macOS sessions; a virtual display for Twin and direct real-panel execution for Shadow |

### Twin vs Shadow vs Composite

Stage uses three explicit concepts so regression detection and release certification never get confused:

- **Twin** — a dedicated non-admin macOS account (`uid >= 502`) logged in as a background GUI session over a persistent Screen Sharing/RFB connection. It has its own virtual display (`3600x2338` pixels at `120 Hz`, i.e. `1800x1169 pt @2x`) and no notch. The gate flow owns the lifecycle (`stage up` -> work -> `stage down`), so the active GUI footprint at rest is **0 MB** — no logged-in stage account remains between runs.
- **Shadow** — opt-in, per-run-consent execution hidden below the desktop wallpaper on the **real physical panel** via the app's native `STAGE_SHADOW=1` contract. It measures the real GPU/display, real notch geometry and real `visibleFrame`. It is badged **`hidden, not isolated`** because it runs in the console user's session; Stage verifies the hardware panel (`120 Hz`, notch safe area and auxiliary bands, visible frame) and refuses to run when Shadow is disabled or consent is missing.
- **Composite certification** — neither half certifies alone. `stage compose` requires clean Twin evidence **and** clean Shadow evidence for the **same app commit and binary sha256** within the configured max-age window, with explicit attribution of what each half proved.

---

## Architecture

```
┌─────────────────────────────────────────────┐
│  stage CLI        │        future Rune GUI   │
│                   │        (stage-app)       │
└─────────┬─────────┴───────────┬─────────────┘
          │ Unix socket JSON-lines RPC (protocol v1)
          ▼
┌─────────────────────────────────────────────┐
│  stage daemon (staged)                      │
│  control plane + persistent viewer lifecycle│
└───────┬─────────────────────────────┬───────┘
        │ SSH (jobs, snapshots,       │ RFB / Screen Sharing
        │ watchdog, install)          │ (held up -> down)
        ▼                             ▼
┌─────────────────────────────────────────────┐
│  macOS target host lab                      │
│  watchprobe · panelprobe · hidden-watch ·   │
│  stage-helper                               │
│    ├─ Twin   (non-admin account, hidden)    │
│    └─ Shadow (real panel, opt-in consent)   │
└─────────────────────────────────────────────┘
```

### Workspace crates

| Crate | Role |
|---|---|
| **`stage-core`** | OS-neutral core: config, guard, job transport, profiles/catalog/apply plans, leases, approvals queue, stage registry, evidence, event stream, RPC client + schemas, Shadow composite verifier, redacted export. `#![forbid(unsafe_code)]`. |
| **`stage`** | `stage` binary: CLI commands and the viewer daemon exposing the Unix-socket JSON-lines control plane and viewer ops. |
| **`stage-helper`** | Narrow allowlisted privileged-helper planner/binary: validates every operation through `stage-core` R1/R21 rules, verifies approvals, prints shell-free macOS argv in dry-run and fails closed on non-macOS `--execute`. `#![forbid(unsafe_code)]`. |
| **`stage-rfb`** | RFB client library: ARD authentication, framebuffer capture and input encoding for the persistent Screen Sharing viewer. |
| **`stage-input`** | In-stage HID input helper used for real-cursor and level-order input proofs. |

---

## Safety and Isolation Invariants

- **Non-admin floor**: stage accounts require `uid >= 502`; the console user (`uid 501`) and system UIDs are hard-blocked by every Stage path. Protected apps and the installed `/Applications` bundle are never touched.
- **Ephemeral lifecycle**: the gate flow owns `stage up` -> sync -> tests -> `stage down` on every exit path. No logged-in stage account lingers after a run.
- **Watchdog and snapshots**: `watchprobe` monitors console frames and WindowServer stalls; console process snapshots, machine-state diffs and stage synced snapshots bracket every transition. Unexplained interference fails the run.
- **Fail-closed defaults**:
  - Shadow is disabled by default (`shadow.enabled = false`) and additionally requires per-run consent.
  - R18 Mac lease: atomic acquire/release under the evidence root; lease conflicts exit **97** before any stage action, with no accidental release of another owner's lease.
  - R21 approvals queue: durable requests for human-only steps; self-approval (case-insensitive), double decisions and expired requests are refused.
  - R23 export: recursive redaction of home paths, console-user mentions, Bearer tokens, `sk-`/API-key-like secrets and password/secret key-value lines before evidence leaves the host.
  - `stage-helper`: shell-free argv only (never `sh -c`); dry-run prints exact macOS command vectors; non-macOS `--execute` fails closed with exit **97**.
- **Evidence honesty**: missing checks are reported as not run, never as passed; `stage compose` can return only `certified`, `incomplete` or `failed` with explicit reasons.

---

## Measured Reference Benchmarks

Reference workload: **Glance** on **macOS 27.2.1 / Apple Silicon** (M4, 16 GB).

| Benchmark | Verified result |
|---|---|
| Twin away regression run | **37/37** hidden checks + **20/20** away stages in **33 min**; `AWAY_EXIT=0`; 0 unexplained console stalls, 0 notifications/prompts, 0 machine-state changes |
| Twin footprint at rest | **0 MB** active GUI footprint between runs (ephemeral `up`/`down`) |
| Twin memory: untrimmed baseline | **2309 MB** |
| Twin memory: Lean overrides (33 labels) | **1961 MB** (**-15%**) |
| Twin memory: Bare Aqua (Finder + Dock unloaded) | **1811 MB** (**-22%**) on SIP-enabled macOS 26B131 |
| Shadow panelprobe (live real panel) | **4/4** physical checks passed: built-in `1800x1169 @ 2x`, `120 Hz`, `38 pt` notch safe area, `790/790` auxiliary top bands, `1130 pt` visible frame |
| Shadow live run integrity | **0** watcher violations, **0** focus hijacks, **0 MB** owned graphics memory |

---

## Quick Start

### Prerequisites

- Linux host with a user systemd manager (viewer daemon runs as a user service)
- SSH key access to the Mac under an SSH alias configured by you
- macOS target with Screen Sharing / Remote Management enabled for the stage account
- Rust toolchain (workspace `rust-toolchain.toml`)

### Build and test

```sh
cargo test --workspace
cargo build --release -p stage
cargo build --release -p stage-helper   # helper binary stays uninstalled on Linux
```

### Configuration

```sh
mkdir -p ~/.config/stage
cp stage.example.toml ~/.config/stage/stage.toml
$EDITOR ~/.config/stage/stage.toml
```

Replace the example machine-specific values in `stage.example.toml` (`ssh_host`, `vnc_host`, `console_user`, account paths) with your own environment. Keep `[shadow] enabled = false` until you have reviewed the Shadow contract and opted in.

Install/refresh Mac-side helpers and run the first stage session:

```sh
stage install --mac-dir mac
stage up
stage status --footprint
stage down
```

### CLI reference

All commands accept `--json`. Exit codes: `0` ok, `1` failure, `2` usage, `3` stage not up, `4` capture broken, `97` guard/policy refused, `98` timeout.

```sh
# Session and jobs
stage status --json
stage up | down | reset
stage run NAME --timeout 1800 -f profile.sh
stage exec [--apply] --name NAME --timeout 300 -- 'script'
stage shot out.png

# Shadow real-panel run and composite certification
stage shadow contract --run-id ID --heartbeat PATH
stage shadow check --consent "release shadow run" -f shadow-payload.sh
stage shadow run NAME --consent "release shadow run" \
  --app-commit COMMIT --app-sha256 SHA256 -f shadow-payload.sh
stage compose --twin TWIN.json --shadow SHADOW.json \
  --app-commit COMMIT --app-sha256 SHA256 --out composite.json

# Control plane: leases, profiles, stages, approvals, evidence, events, helper, doctor
stage lease status | acquire --owner NAME --reason TEXT --ttl-mins 90 | release --owner NAME
stage profile catalog | preset lean --name lean --kind twin --out lean.toml
stage profile validate lean.toml | diff a.toml b.toml | plan lean.toml --uid 502
stage stages list --all | show NAME | create --profile FILE --account ACCT --uid 502
stage stages clone SRC --name NEW --account ACCT --uid 503
stage stages transition NAME --to running --reason "start"
stage stages budget --host-ram-gb 16
stage approvals list --status pending --stage S
stage approvals request --stage S --kind tcc_grant --by ACTOR --reason R --command CMD --ttl-mins 30
stage approvals approve ID --by HUMAN --note "ok"
stage approvals deny ID --by HUMAN --note "no"
stage approvals expire
stage evidence list --kind all --limit 20 | show ID_OR_PATH | prune --kind twin --keep 10
stage evidence export ID_OR_PATH --out export.json --include-events 50
stage events --since 2 --category stage --limit 50
stage helper plan --op remove --account ACCT --uid 502 --approval ID
stage doctor --offline
```

### Daemon RPC (v1)

`stage daemon` exposes a Unix-socket JSON-lines protocol at `$XDG_RUNTIME_DIR/stage/<name>.sock`. Typed clients live in `stage_core::rpc::DaemonClient` (`PROTOCOL_VERSION = 1`). Control-plane ops run before the viewer gate and work while the stage is down:

- `hello`, `status`
- `profiles.catalog`, `profiles.validate`, `profiles.plan`
- `leases.status`, `leases.acquire`, `leases.release`
- `stages.list`, `stages.create`, `stages.clone`, `stages.transition`
- `approvals.list`, `approvals.request`, `approvals.approve`, `approvals.deny`, `approvals.expire`
- `evidence.list`, `events.list`
- Viewer ops: `connect`, `release`, `disconnect`, `shot`, `click`, `move`, `drag`, `type`, `key`, `combo`, `unlock`

Policy refusals return `{"ok":false,"error_code":"refused",...}` and map to `Error::Refused` in typed clients.

---

## Project Status and Roadmap

| Item | Status |
|---|---|
| Twin hidden/visible/away gate flow with guard, watchdog, snapshots and evidence bundles | **Implemented and verified today** |
| Shadow Phase 1: policy, contract, runner, preflight, script guard, Shadow lock, panelprobe, evidence + composite verifier | **Implemented and verified today** |
| Profile catalog/presets/validation/hash/diff + apply-plan compiler (`Lean`, `Realistic`, `Custom`) | **Implemented and verified today** |
| Control-plane foundation: stage registry, R18 lease, R21 approvals, event stream, typed RPC, daemon write ops | **Implemented and verified today** |
| `stage-helper` crate: allowlisted op planner, R21 verification, dry-run shell-free commands, Linux fail-closed execution | **Implemented and verified today** |
| R23 redacted evidence export and offline `stage doctor --offline` | **Implemented and verified today** |
| Native `STAGE_SHADOW=1` Phase 2 integration in the app under test (no dylib injection) | **Planned** |
| Standalone Rune GUI `stage-app` consuming `DaemonClient` | **Planned** |
| macOS `stage-helper` LaunchDaemon + multi-stage golden-home provisioning | **Planned** |

---

## Documentation Index

- [`docs/SPEC.md`](docs/SPEC.md) — Stage v0 specification, measured platform facts, rules, CLI and daemon protocol.
- [`docs/SHADOW-SPEC.md`](docs/SHADOW-SPEC.md) — Twin vs Shadow vs Composite model, Shadow policy/guards, runner, evidence schema and live Phase 3 record.
- [`docs/SHADOW-PHASE2-GLANCE.md`](docs/SHADOW-PHASE2-GLANCE.md) — native app `STAGE_SHADOW=1` contract, gate shadow submode and ownership boundaries for app/gate integration.
- [`docs/STANDALONE-ARCHITECTURE.md`](docs/STANDALONE-ARCHITECTURE.md) — standalone Stage architecture: crates, daemon protocol, multi-stage lifecycle, R21 approvals queue, profiles and safety invariants.

## License

UNLICENSED — all rights reserved (see `Cargo.toml`).
