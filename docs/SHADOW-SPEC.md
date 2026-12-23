# Shadow stage

Shadow runs hidden below the wallpaper in the console user's own session on the physical panel.
Machine-checked policy, evidence schemas and composite rules live in
`crates/stage-core/src/shadow.rs` and `crates/stage-core/src/composite.rs`.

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

## 2. App contract (`STAGE_SHADOW=1`)

The runner sets the contract environment defined by `shadow_contract_env()` in
`crates/stage-core/src/shadow.rs`; the app/harness under test must:

1. Use a below-desktop window level (below the wallpaper), never activate, never become the
   frontmost/key app, and not steal focus.
2. Use an isolated data directory; never read or write the console user's Glance data.
3. Touch/update the heartbeat path at least once per `heartbeat_timeout_secs`.
4. Exit immediately on `SIGTERM` (cleanup windows and temporary files).
5. Never run `caffeinate -d` (a display assertion is machine-wide and would keep the owner's
   display awake); `caffeinate -i` is allowed if needed.
6. Never touch `/Applications/Glance.app` (production/installed app) or Discord (protected app).
7. Never modify machine-wide or console-user domains, and never escalate privileges.
