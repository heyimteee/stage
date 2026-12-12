# Stage — agent instructions

Stage runs Glance's Mac tests and gates in a hidden macOS session (`glance-stage`) instead of the
user's own session. Read `docs/SPEC.md` (contract, rules R1–R8) before changing anything.

- Never act on the console user (`consoleuser`), their apps, files, or `/Applications/Glance.app`.
  "Discord must not be disturbed."
- All work inside the stage goes through `stage exec` / `stage run` (guarded, audited) and the viewer
  (`stage shot/click/type/...`). Never ssh to the Mac to start GUI things in the console session.
- Log the stage in/out only via `stage up/down/reset` (each login costs the console one short
  WindowServer stall burst; keep the stage up).
- Admin rights for `glance-stage` only with the user's explicit approval.
- Report honestly: a check that didn't run is "not run".
- `prototypes/` holds the lab code Stage was derived from; it's reference, not runtime.
