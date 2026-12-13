# S5 plan: visible / real-cursor / away tiers and the final stage on a Stage host

Source: read-only map of `crates/glance-gate/src/away.rs` and the scripts it runs (2026-12-13),
on Glance branch `stage/integration`. Ordered changes (C = Glance code, S = Stage config):

1. C: HostProfile::Stage in away planning: synthesize the approval ("stage-host", now) inside
   plan_away so scripts receive the usual token; freshness check stays.
2. C: Stage guard: session-local snapshot instead of machine-wide Discord/mic/camera/lock/video
   (mac.rs sample); skip the user-Glance quit/reopen seam and the hidden-watcher stop/restart;
   omit away.quiet (no user at a Stage host's input; detector needs Input Monitoring).
3. C: paths: focusprobe -> `vsessionctl focusprobe`; VSSession allowed-root -> checkout/env;
   peer-tie root check -> repo; /tmp/opencode -> $GLANCE_TMP_ROOT in real_input_gate.swift and
   vsession-peer-tie.py.
4. C: real input backend: real_input_gate.swift (all CGEvent post sites) and
   settings-level-order.swift:386-407 use `stage-input` on GLANCE_STAGE=1; skip
   CGPreflightPostEventAccess and CGWarpMouseCursorPosition there; restore the cursor with
   `stage-input move`. stage-input grows `scroll`.
5. C: script guards: skip Discord/prod-Glance pgrep in settings-level-order on Stage; skip
   `caffeinate -di` in verify-release-gate.sh on Stage (machine-wide power assertion: it would keep
   the console display awake).
6. S: env GLANCE_STAGE=1 VSESSION_INJECT=inproc GLANCE_SIMULATED_NOTCH GLANCE_TMP_ROOT
   VSESSION_FIXED; Stage-local HOME.
7. S: run `glance-gate prepare --for away` in the stage (display-bound identities: hidden half,
   fidelity), then `run --mode away`; label calibration/final as Stage-virtual certification.

Physical-panel-only (cannot be equivalent in Stage; release-time Shadow check on the console,
hidden, no user away): real notch cutout placement (oracle notch band, fidelity regions, real
gear click), ProMotion refresh/pacing, GPU/display pool memory on the real panel, real Dock/menu
bar visibleFrame occlusion.

## Progress (2026-12-13 21:00)
- [x] 1 approval synthesized on a Stage host (glance 5339bdf)
- [x] 2 Stage guard: own-session lock only; user-Glance seam lists own uid; away.quiet N/A (5339bdf)
- [x] 3 paths: focusprobe built from repo source (ca1cd0b); /tmp/opencode -> GLANCE_TMP_ROOT in
      real_input_gate.swift (fb10af1) and peer-tie (8f931e0). VSSession/peer-tie root checks
      already hold (the stage checkout lives under ~/dev/glance-v13).
- [x] 4 real input: stage-input `serve` (line protocol, one connection) + Swift backends in
      real_input_gate.swift and settings-level-order.swift (fb10af1). Not yet run live.
- [x] 5 caffeinate -di skipped on Stage; Discord/prod-Glance pgrep limited to own uid.
- [x] AX focus queries no longer prompt without a grant (5ad5a14); `stage run` restores the
      front app if a prompt server holds it.
- [ ] 6/7 live: level-order, real-cursor, oracle, peer-tie, fidelity, final on Stage.
