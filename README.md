<p align="center">
  <img src="https://raw.githubusercontent.com/heyimteee/stage/main/assets/logo.svg?v=4135eaf" alt="Stage logo" width="168">
</p>

<h1 align="center">Stage</h1>

---

<p align="center">
  <strong>A general-purpose macOS GUI testing runtime — isolated Shadow, Twin, and Bare sessions with one declarative test contract, auditable evidence, and an agent-first API.</strong>
</p>

<p align="center">
  <img alt="status" src="https://img.shields.io/badge/status-planning-blue">
  <img alt="platform" src="https://img.shields.io/badge/platform-macOS-lightgrey">
  <img alt="rust" src="https://img.shields.io/badge/Rust-2021-orange">
  <img alt="license" src="https://img.shields.io/badge/license-UNLICENSED-lightgrey">
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#modes">Modes</a> ·
  <a href="#workflow">Workflow</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#safety--evidence">Safety &amp; Evidence</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#development">Development</a> ·
  <a href="https://github.com/heyimteee/stage/issues/1">Spec</a>
</p>

---

## Overview

Stage runs macOS applications and GUI workflows inside disposable sessions instead of interrupting the desktop you are using. It is being built as a native, local macOS testing runtime for developers and AI agents: one declarative test definition, three independent execution modes, deterministic cleanup, and evidence that can be audited offline.

The intentional differences between modes are memory class, isolation level, SIP posture, and the capabilities derived from them. Tests declare requirements from a closed capability catalog and never branch on mode. Stage owns orchestration, leases, sessions, driver operations, artifacts, and evidence; shell scripts and adapters contain only test logic.

The planning set is complete and consistent. The checked-in code is currently the v0 internal baseline being migrated to the architecture below; planned features should not be treated as shipped until their tracking issues are implemented.

## Modes

| Mode | Isolation | SIP posture | Memory class | Display | Intended use |
|---|---|---|---|---|---|
| **Shadow** | Console session, hidden below the wallpaper, non-activating | Reported; `full-sip` only when observed full | ~30–100 MB incremental | Real physical panel | Real-panel verification, hardware checks, fast local iteration |
| **Twin** | Dedicated hidden Aqua account/session | Reported; allowed on `custom_without_fs` with `full-sip` observed false | 0 MB at rest; ~1.6–1.8 GB active | Virtual display | Isolated functional and regression runs; secure default |
| **Bare** | Dedicated hidden Aqua account/session with validated login-safe trim | Required `csrutil enable --without fs` (`custom_without_fs`) | Target ≤550 MB active (interim ≤600 MB; measured before availability) | Virtual display | Low-memory isolated local runs; explicit operator opt-in |

Bare is never enabled automatically. It requires an operator-created per-machine consent record, a protected login/session/capture catalog that is never disabled, a pre-login restore guard, and repeated fresh-login validation. Stage never changes SIP; RecoveryOS actions remain manual.

## Workflow

Projects declare what to run in `Stagefile.yaml`:

```yaml
version: 1
name: my-app

app:
  bundle: ./build/My App.app
  bundle_id: com.example.myapp

modes:
  allowed: [shadow, twin, bare]
  default: twin

tests:
  - name: settings-flow
    run: ./tests/settings.sh
    timeout: 5m
    requires: [gui, clipboard]
    artifacts: [reports/, screenshots/]
    on_failure: [screenshot]
```

```sh
stage init
stage modes
stage plan --mode twin
stage test --mode twin settings-flow   # plan → lease → up → tests → evidence → down
stage test --modes shadow,twin,bare --all
stage evidence show latest
```

`stage test` owns planning, leasing, session startup, hooks, ordered tests, artifact capture, evidence sealing, cleanup, and teardown. Executable scripts, XCTest, pytest, and future adapters are test bodies; they never call `stage up`/`down` or acquire leases.

## Architecture

- **Core contracts and engine** — OS-neutral schemas, mode/capability negotiation, Stagefile planner, errors, lifecycle reducer, journal, leases, cleanup, and evidence staging.
- **`staged`** — per-user local daemon and single source of live lifecycle state, operations, events, and idempotency.
- **`stage-viewerd`** — persistent local Screen Sharing/RFB viewer per stage, owning capture and input.
- **`stage-driver` / `stage-driverd`** — mode-neutral local driver protocol and CLI/in-session agent for app lifecycle, AX, capture, input, clipboard, notifications, windows, and waits.
- **`stage-helper` / `stage-guard`** — signed, allowlisted privileged helper and pre-login restore guard; no generic root shell and no SIP changes.
- **`stage` CLI / `stage-mcp`** — thin local clients over one operation registry: JSON envelopes, NDJSON events, and stdio MCP tools.
- **Future GUI** — thin daemon client consuming the same schemas, never a second source of truth.

The v1 runtime is local to macOS with no network listener or SSH control plane. Linux remains the development and CI environment for OS-neutral core contracts and deterministic fake backends.

## Safety & evidence

- **Deterministic cleanup** — stop jobs, close capture/viewer, restore labels/profile baseline, verify, log out, remove temporary state, release locks/lease only when safe, and finalize evidence even on failure.
- **Protected login quorum** — compiled login/session/capture catalog is enforced at validation, compilation, helper execution, preflight, apply, and restore with no bypass.
- **Least privilege** — shell-free allowlisted helper operations, local-TTY human approvals, operator-only Bare consent, and no automatic SIP or privilege escalation.
- **Evidence v2** — immutable, integrity-checked per-run bundles with provenance, mode/SIP/display fingerprints, measurements, events, artifacts, cleanup reports, diagnostics, retention, and redaction. Legacy v1 evidence stays readable.
- **Verification** — cross-mode conformance, fault injection, soak tests, memory benchmarks, and clean-machine install/uninstall are release gates. A check that did not run is never reported as passed.

## Documentation

- [Grand Plan](docs/plan/GRAND-PLAN.md) — product principles, architecture, sprints, and resolved contracts.
- Planning areas: [01 Error model](docs/plan/areas/01-error-model.md) · [02 Mode contract](docs/plan/areas/02-mode-contract-parity.md) · [03 Stagefile](docs/plan/areas/03-stagefile-declarative.md) · [04 Runtime](docs/plan/areas/04-runtime-architecture.md) · [05 Driver](docs/plan/areas/05-generic-driver-adapters.md) · [06 Security](docs/plan/areas/06-security-sip-trim-safety.md) · [07 Agent API](docs/plan/areas/07-agent-api-protocol.md) · [08 CLI/onboarding](docs/plan/areas/08-cli-onboarding-lifecycle.md) · [09 Evidence](docs/plan/areas/09-evidence-observability.md) · [10 Reliability](docs/plan/areas/10-reliability-conformance.md)
- Implementation tracking: [Spec #1](https://github.com/heyimteee/stage/issues/1) and its sub-issue tickets.
- Current v0 references: [SPEC](docs/SPEC.md) · [Standalone architecture](docs/STANDALONE-ARCHITECTURE.md) · [Shadow spec](docs/SHADOW-SPEC.md) · [Shadow Phase 2](docs/SHADOW-PHASE2-GLANCE.md)

## Development

```sh
cargo test --workspace
cargo build --release -p stage
```

The workspace uses Rust with `#![forbid(unsafe_code)]` in OS-neutral and helper crates. See [`AGENTS.md`](AGENTS.md) for contributor safety rules.

## License

UNLICENSED — all rights reserved (see `Cargo.toml`).
