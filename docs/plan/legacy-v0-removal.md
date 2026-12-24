# Legacy v0 Linux-to-Mac fallback removal tracker

The legacy v0 paths remain only when `[stage].legacy_v0 = true` is explicitly set in the host
config; otherwise v2 commands return canonical `daemon.unavailable` when `staged` is not running
(`crates/stage/src/main.rs` gates all post-local-config v0 fallbacks behind this flag).
Remove these paths (and ratchet `crates/stage-policy/baseline/console-session-invocation.toml`
to zero) after v2 lab acceptance:

- `crates/stage/src/main.rs` legacy `stage down`/up/login/logout flows using `stage_core::mac`
  SSH jobs and `osascript` loginwindow `aevtrlgo` events (policy baseline `console-session-invocation`).
- Legacy `stage_core::mac`/`guard.rs` AppleScript query/event paths recorded in the same baseline.
- Legacy SSH job/scp runner and `stage exec`/`run`/`shadow`/`compose` fallbacks that require the
  Linux-to-Mac transport instead of the v2 daemon/helper channel.
