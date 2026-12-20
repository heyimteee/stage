<p align="center">
  <img src="assets/logo.svg" alt="Stage logo" width="160">
</p>

# Stage

**General-purpose macOS GUI testing software for developers and AI agents: one declarative test definition, three independent execution modes, and auditable evidence.**

Stage runs macOS applications and workflows in disposable sessions instead of disturbing the desktop you are using. It is being built as a native, local macOS test runtime with a scriptable CLI, a local JSON-RPC/NDJSON API, and stdio MCP support. The product direction is defined in [`docs/plan/GRAND-PLAN.md`](docs/plan/GRAND-PLAN.md) and its ten scoped area plans.

## Modes

Every mode is independently usable. The same test definition, commands, API, and evidence structure apply everywhere; the intentional differences are memory class, isolation level, SIP posture, and the capabilities derived from them.

| Mode | Isolation | SIP posture | Memory class | Display | Intended use |
|---|---|---|---|---|---|
| **Shadow** | Existing console session, hidden below the wallpaper, non-activating | Any recognized posture, reported; `full-sip` capability only when observed full | ~30–100 MB incremental | Real physical panel | Real-panel verification, hardware/display checks, fast local iteration |
| **Twin** | Dedicated hidden Aqua account/session | Any recognized posture, reported; allowed on `custom_without_fs` with `full-sip` observed false | 0 MB at rest; ~1.6–1.8 GB active | Virtual display | Isolated functional and regression runs; secure default |
| **Bare** | Dedicated hidden Aqua account/session with validated login-safe trim | Required `csrutil enable --without fs` (`custom_without_fs`) | Target ≤550 MB active (interim ≤600 MB; login-safe measurement required before availability) | Virtual display | Low-memory isolated local runs; explicit operator opt-in |

Bare is never enabled automatically. It requires an operator-created per-machine consent record, a protected login/session/capture catalog (never disabled), a pre-login restore guard (`stage-guard`), and repeated fresh-login validation. Stage never changes SIP; RecoveryOS actions remain manual.

## One test contract

Projects declare what to run in `Stagefile.yaml`. The manifest is the source of truth for the CLI, API, MCP, and any future GUI.

```yaml
version: 1
name: my-app

app:
  bundle: ./build/My App.app
  bundle_id: com.example.myapp

modes:
  allowed: [shadow, twin, bare]
  default: twin

environment:
  display: 1800x1169@120
  locale: en_US.UTF-8
  fixture_home: ./fixtures/home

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
stage doctor
stage plan --mode bare
stage test --mode twin settings-flow   # managed: plan → lease → up → tests → evidence → down
stage test --modes shadow,twin,bare --all
stage evidence show latest
```

`stage test` owns lifecycle orchestration: planning, lease acquisition, session creation, setup/teardown, ordered tests, artifact capture, evidence sealing, cleanup, and release. Shell scripts (`.sh`), XCTest/pytest adapters, and future adapters are executable test bodies—not lifecycle managers. They run through the same mode-neutral driver contract and never call `stage up`/`down`, acquire leases, or branch on mode.

Tests declare required capabilities from one closed catalog. Unsupported capabilities fail fast with `capability.missing` before any session or host mutation; unsupported modes are never silently substituted.

## Architecture

The target v1 runtime is macOS-local, with no network listener and no SSH control plane. Linux is supported as the development/CI environment for OS-neutral core tests against fake backends.

| Component | Responsibility |
|---|---|
| Core contract crates | Modes/capability negotiation, Stagefile/plan/lock, canonical errors, lifecycle state machine, lease/journal primitives, evidence schemas, RPC/agent API |
| `staged` | Per-user local daemon; the only owner of live lifecycle state, leases, idempotency, event cursors, and operations |
| `stage-viewerd` | One persistent Screen Sharing/RFB viewer per stage, owning capture/input and surviving reconnects within grace |
| `stage-driver` / `stage-driverd` | Mode-neutral driver protocol, CLI client, and in-session agent for app launch, AX, capture, input, clipboard, notifications, windows, waits |
| `stage-helper` / `stage-guard` | Signed, allowlisted privileged helper and pre-login restore guard; no generic root shell, no SIP changes |
| `stage` CLI / `stage-mcp` | Thin local clients over the shared operation registry: JSON envelopes, NDJSON events, and stdio MCP tools |
| Future GUI | Thin daemon client over the same operations and schemas, never a second source of truth |

The public interaction surface is one operation registry shared by CLI, local Unix-socket RPC v2, NDJSON events, and MCP. Agents can discover modes, plan, run managed tests, follow events, inspect evidence, and clean up without interactive prompts.

## Evidence, safety, and reliability

- **Canonical error contract:** one dotted error catalog and exit-code policy across CLI, RPC, MCP, and evidence; cleanup failures are first-class and never reported as success.
- **Evidence v2:** immutable, integrity-checked bundles under a per-mode/per-run layout with provenance, mode fingerprints, measurements, events, artifacts, cleanup reports, and redaction. Legacy v1 evidence remains readable.
- **Safety invariants:** no console-user mutations; no automatic privilege escalation or SIP modification; protected login-quorum/session/capture labels are rejected at validation, compilation, helper execution, and preflight; Bare consent is operator-only; human approvals require local TTY confirmation and are never exposed as agent/MCP decisions.
- **Deterministic cleanup:** jobs stop, capture/viewer closes, labels restore before logout, residual state is verified, and the host lease is retained if cleanup cannot be verified; evidence finalizes even on failure.
- **Verification:** cross-mode conformance, fault injection, soak tests, and measured memory budgets are release gates. A check that did not run is never reported as passed.

## Product direction and current status

The planning set is complete and consistent:

- [`docs/plan/GRAND-PLAN.md`](docs/plan/GRAND-PLAN.md) — product principles, modes, architecture, sprints, and resolved cross-area contracts.
- [`docs/plan/areas/01-error-model.md`](docs/plan/areas/01-error-model.md)
- [`docs/plan/areas/02-mode-contract-parity.md`](docs/plan/areas/02-mode-contract-parity.md)
- [`docs/plan/areas/03-stagefile-declarative.md`](docs/plan/areas/03-stagefile-declarative.md)
- [`docs/plan/areas/04-runtime-architecture.md`](docs/plan/areas/04-runtime-architecture.md)
- [`docs/plan/areas/05-generic-driver-adapters.md`](docs/plan/areas/05-generic-driver-adapters.md)
- [`docs/plan/areas/06-security-sip-trim-safety.md`](docs/plan/areas/06-security-sip-trim-safety.md)
- [`docs/plan/areas/07-agent-api-protocol.md`](docs/plan/areas/07-agent-api-protocol.md)
- [`docs/plan/areas/08-cli-onboarding-lifecycle.md`](docs/plan/areas/08-cli-onboarding-lifecycle.md)
- [`docs/plan/areas/09-evidence-observability.md`](docs/plan/areas/09-evidence-observability.md)
- [`docs/plan/areas/10-reliability-conformance.md`](docs/plan/areas/10-reliability-conformance.md)

The checked-in codebase is still the v0 internal Stage baseline being refactored into the product architecture above; planned capabilities should not be treated as shipped until their tracking issues are implemented. Implementation tracking lives in GitHub Issues: the consolidated spec is [#1](https://github.com/heyimteee/stage/issues/1), with vertical-slice tickets linked as its sub-issues. Current v0 contract and lab notes remain in [`docs/SPEC.md`](docs/SPEC.md), [`docs/STANDALONE-ARCHITECTURE.md`](docs/STANDALONE-ARCHITECTURE.md), and the Shadow docs.

## Development

```sh
cargo test --workspace
cargo build --release -p stage
```

The workspace uses Rust with `#![forbid(unsafe_code)]` in OS-neutral and helper crates. See `AGENTS.md` for contributor safety rules.

## License

UNLICENSED — all rights reserved (see `Cargo.toml`).
