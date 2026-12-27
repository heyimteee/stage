# Legacy v0 Linux-to-Mac fallback removal tracker

Host topology is an explicit typed decision derived only from config, never from daemon
reachability: `[mac].ssh_host` present selects remote-controller (v0 SSH transport) for
transport/lifecycle commands (`up/down/exec/status`, etc.); absence selects local v2. Local v2
commands with no daemon return canonical `daemon.unavailable`, and local-daemon-only operations
(`runs`, `logs`, `selftest`, `daemon`) under a remote-controller config return canonical
`config.option_conflict`. There is no `[stage].legacy_v0` flag; unknown config keys do not
select topology. Remove these paths (and ratchet
`crates/stage-policy/baseline/console-session-invocation.toml` to zero) after v2 lab acceptance:

- `crates/stage/src/main.rs` legacy `stage down`/up/login/logout flows using `stage_core::mac`
  SSH jobs and `osascript` loginwindow `aevtrlgo` events (policy baseline `console-session-invocation`).
- Legacy `stage_core::mac`/`guard.rs` AppleScript query/event paths recorded in the same baseline.
- Legacy SSH job/scp runner and `stage exec`/`run`/`shadow`/`compose` fallbacks that require the
  Linux-to-Mac transport instead of the v2 daemon/helper channel.
