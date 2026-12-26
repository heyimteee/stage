# Shadow stage

Shadow runs in the console user's own session on the physical panel without taking the owner's
cursor or keyboard focus and without showing on screen; a below-wallpaper window level is an
implementation detail, not the contract. Machine-checked policy, evidence schemas and composite rules live in
`crates/stage-core/src/shadow.rs` and `crates/stage-core/src/composite.rs`.

## 1. Twin vs Shadow boundary (R10 / R11)

- **Twin** (`kind: "twin"`) is the existing Stage v0 account stage: a non-admin test account
  (`glance-stage`) logged in as a hidden background GUI session on a virtual display. It is
  isolated, can run visible/real-cursor checks, and on a Stage Host does paired A/B regression
  detection (ADR 0014). It is the default stage and the internal testbed.
- **Shadow** (`kind: "shadow"`) is the real-panel half, per R10. It runs in the console user's
  own session on the physical panel (real 120 Hz panel, real notch, real GPU/display memory, real
  Dock/menu bar visibleFrame) and satisfies the §1a coexistence guarantees: it never takes or
  moves the cursor, never takes keyboard focus or changes the frontmost/key app, and never shows
  on screen. A below-desktop window level is the reference technique, not the contract. It is
  **not isolated**; the badge is exactly `hidden, not isolated`. It is off by default and
  requires per-run consent.
- **R11 composite certification**: neither half certifies a release alone. A release is
  `Certified` only when a Twin evidence verdict and a Shadow evidence verdict both pass for the
  same app commit and binary sha256 inside the age window, with explicit attribution; a missing
  half is `Incomplete`, never `Certified`. The Stage Host's absolute timing/memory checks do not
  become certification (ADR 0014); Shadow supplies the real built-in panel checks, while a
  virtual-display mechanism can only yield emulated panel/notch fidelity.

## 1a. Coexistence requirement (binding; supersedes conflicting plan text)

Shadow runs while the owner is actively using the Mac. Needing the owner to step away means the
mode has failed, so there is no console-idle preflight. A Shadow run must securely, reliably and
performantly:

1. never take or move the cursor;
2. never take keyboard focus or change the frontmost/key app;
3. never show up on screen;

while still providing click/typing delivery and observed panel, notch and refresh facts with
recorded fidelity: native in-app dispatch for cooperating apps, Accessibility actions (emulated
for pointer/keyboard/text) otherwise, and whatever cadence/geometry was actually observed. Each
guarantee is verified per run by observation (cursor position, frontmost and key app, on-screen
window list) and a violation fails the run.

Input: the in-app adapter contract is a mode-neutral delivery mechanism usable by a cooperating
app in any mode. It delivers native click and typing in-process through an authenticated local
adapter (AppKit event dispatch, hit-testing, first responder, text input and IME), with no cursor,
focus or TCC change; where a native system mechanism would break isolation or console coexistence
it delivers the same feature emulated (in-app active/key state as the app sees it, app-local
pointer position/hover/readback, and dismissal of only test-created notifications, never the
owner's). Any other app receives Accessibility actions only; where no non-intrusive mechanism
exists the result is `none` with a clear reason. Shadow never uses system-wide or private
per-process event injection.

## 2. In-app adapter contract

The contract is usable in every mode. The runner sets the contract environment defined by
`shadow_contract_env()` in `crates/stage-core/src/shadow.rs`; the environment variable names keep
the v0 `STAGE_SHADOW*` prefix so existing apps continue to work. The app/harness under test must:

1. Satisfy the §1a guarantees when launched in the console presentation: never take or move the
   cursor, never take keyboard focus or become the frontmost/key app, and never show up on screen
   (a below-desktop window level is the reference technique, not the contract). Accept the
   authenticated in-app adapter for native click/typing in-process (AppKit event dispatch,
   hit-testing, first responder, text input and IME) and for emulated foreground/real-cursor
   delivery without touching the owner's focus or cursor; without it the app receives
   Accessibility actions only.
2. Use an isolated data directory; never read or write the console user's Glance data.
3. Touch/update the heartbeat path at least once per `heartbeat_timeout_secs`.
4. Exit immediately on `SIGTERM` (cleanup windows and temporary files).
5. Never run `caffeinate -d` (a display assertion is machine-wide and would keep the owner's
   display awake); `caffeinate -i` is allowed if needed.
6. Never touch `/Applications/Glance.app` (production/installed app) or Discord (protected app).
7. Never modify machine-wide or console-user domains, and never escalate privileges.
