# Driver contract (#6: protocol v1, in-session agent, shell adapter)

Normative target for ticket #6. Builds on Area 05 (§4.1–4.7), Area 03 §4.6, Area 04 §4.9–4.11,
Area 07 error table and Area 09 evidence. Where this document is more specific than Area 05 it
wins for #6; deliberate deviations are listed in §0. The executable form of §9 is
`crates/stage-driver/tests/driver_corpus.rs` (Linux) plus the lab cases marked `lab-only`.

Terms: **agent** = `stage-driverd`, the per-run in-session server. **client** = anything that
connects to the run socket (the `stage-driver` CLI, future pytest/XCTest clients). **broker** = the
engine (`staged`) on the separate broker channel the agent dials (§2.5). **target account** = the account
whose GUI session the run uses (`glance-stage` in Twin). **owner** = the console user `staged` runs
as. MUST/MUST NOT are binding; anything not listed as allowed is refused.

## 0. Decisions and deviations from Area 05

1. The agent mints the driver token itself; the daemon never holds it (Area 05 §4.1 had the daemon
   issue it). Reason: the daemon runs as the owner and cannot write a file only the target account
   can read without root, and it never uses the driver socket. The daemon mints a separate
   **broker token** for its own channel (§2.5).
2. The daemon writes a **policy file** the agent validates by ownership, not by signature (§3.2).
3. `STAGE_DRIVER` points at the installed CLI, not a per-run copy: `RunPaths::driver_cli()`
   changes. A per-run copy sits in a target-writable dir and cannot be integrity-checked. The installed path
   is `EngineRoots::driver_cli` (`<stage home>/bin/stage-driver`, placed there by `stage-install`).
4. Pointer/keyboard/text input, `notifications.dismiss`, recording and the in-app adapter are #7.
   Their op names are reserved; `capabilities.get` reports them `unavailable` with reason
   `not implemented by this agent`, never `unprobed` or `available`.
5. Screenshots have two sources, selected by the Stagefile's fidelity requirement (§4.4): the
   viewer framebuffer (default, `emulated`, no grant) and ScreenCaptureKit in the agent (opt-in
   `fidelity: native`, Screen Recording grant). Area 05 labelled framebuffer capture `native`;
   this contract labels it `emulated` because it is the session display re-encoded over RFB and
   window capture is a crop, not window content.
6. Three new error codes (§1.6): `driver.protocol_unsupported`, `policy.capability_undeclared`,
   `test.residual_processes`. Every other failure maps onto the existing
   `stage_core::error::ErrorCode` catalog.
7. The broker channel is a second, engine-hosted socket the agent dials out to (§2.5). The owner
   uid cannot connect to the 0600 target-owned driver socket, and the driver socket stays 0600.
8. The agent is Rust (Area 05 §6 had a Swift package): the protocol, auth, ref table, predicates
   and dispatch are one implementation shared with the Linux fake; macOS frameworks are reached
   through `objc2` in the `stage-driverd` crate, the only driver crate allowed `unsafe`.
9. Undeclared capabilities are refused (§4.0): `requires` is the complete list of what a test may
   use, enforced by the agent and the broker, not by the CLI.
10. One agent instance per test or hook attempt (Area 05 said per run): each attempt has its own
    declared capability set, token, ref table and residue baseline.
11. The shipped agent is a signed `.app` bundle (`Stage Driver.app`) so TCC and notification
    grants bind to a stable identity. Grants are obtained once, owner-initiated, through the viewer
    in the stage account (§4.6, slice 9/10 lab acceptance).

## 1. Protocol

### 1.1 Versioning and negotiation

- Protocol versions are positive integers. v1 is this document. Any removal, rename, semantic
  change of an op/field/code, or change of a §1.3 limit is a new major version. Additive optional
  result fields are allowed within v1; additive request fields are not (requests are
  `deny_unknown_fields`).
- The first frame on every connection MUST be `hello`:
  `{"v":1,"id":"h","op":"hello","args":{"protocol":{"min":1,"max":1},"run_id":"run-…",
  "role":"client","token":"<64 lowercase hex>","client":{"name":"…","version":"…"}}}`.
  On the broker channel (§2.5) the agent sends `hello` with `role:"agent"` and the broker token;
  the driver socket accepts only `role:"client"` and the broker socket only `role:"agent"`.
- The agent selects the highest version in both ranges. No overlap → `driver.protocol_unsupported`
  with `details:{agent:{min,max}, client:{min,max}}`, then close.
- `hello` result: `{protocol, agent:{version, build_sha}, session_id, limits:{…every §1.3 value…},
  conn_id}`. After `hello`, every frame's `v` MUST equal the negotiated version, else
  `request.invalid`.
- Any op before a successful `hello`, or a second `hello` → `policy.peer_denied`, then close.

### 1.2 Framing (NDJSON)

- One frame = one UTF-8 JSON object followed by exactly one `\n` (0x0A). JSON whitespace
  (including `\r`) before the `\n` is allowed. Nothing else is a frame.
- The agent reads with a capped reader (`stage_engine::line_reader::read_capped_line` extended
  with a `Partial` variant). A byte sequence that ends at EOF without `\n` is a **partial frame**:
  it MUST NOT be parsed or executed; the agent journals `frame.partial` (length only) and treats
  the connection as disconnected (§6).
- Frame-level faults close the connection after one error frame with `"id":null`:
  oversize (`request.invalid`, `details.reason:"frame_too_large"`, `details.limit`), invalid UTF-8
  (`reason:"invalid_utf8"`), not JSON / not an object (`reason:"invalid_json"`), duplicate object
  keys at any depth (`reason:"duplicate_key"`), nesting deeper than `max_json_depth`
  (`reason:"too_deep"`). An oversize frame MUST be rejected as soon as the cap is crossed, without
  buffering the rest.
- Envelope-level faults keep the connection: unknown envelope key or bad `id` → `request.invalid`;
  unknown op → `request.unknown_op`; bad `args` (unknown field, wrong type, out-of-range) →
  `driver.invalid_argument` with a JSON pointer in `details.pointer`.
- `id`: 1–64 chars of `[A-Za-z0-9._:-]`, unique among this connection's queued and in-flight
  requests; a duplicate → `driver.conflict` (`reason:"duplicate_id"`).

### 1.3 Limits

Limits are protocol constants in `stage_driver::limits` (advertised in `hello`); tunables are
config keys under `[driver]` in `stage.toml`, validated into the stated range at load
(`config.invalid_toml` otherwise). No other literal timeout or size may appear in driver code.

| Name | Kind | v1 value / default (range) |
|---|---|---|
| `max_request_frame_bytes` | constant | 2 MiB |
| `max_response_frame_bytes` | constant | 4 MiB |
| `max_json_depth` | constant | 32 |
| `max_connections` | constant | 16 |
| `max_queued_per_conn` | constant | 8 |
| `max_queued_bytes_per_conn` (queued plus in-flight requests, estimated parsed size) | constant | 8 MiB |
| `max_request_parsed_bytes` (one request, estimated parsed size) | constant | 4 MiB |
| `max_refs` (AX + window + display refs per run) | constant | 65 536 |
| `event_ring_capacity` | constant | 4 096 |
| `clipboard_max_bytes` (decoded UTF-8) | constant | 1 MiB |
| `ax_max_nodes` / `ax_max_depth` | constant | 10 000 / 64 |
| `handshake_timeout_ms` | config | 2 000 (100–10 000) |
| `frame_read_timeout_ms` (first byte → `\n`) | config | 5 000 (100–60 000) |
| `write_timeout_ms` (response blocked on client) | config | 5 000 (100–60 000) |
| `idle_timeout_ms` (no queued/in-flight op) | config | 300 000 (1 000–3 600 000) |
| `default_op_timeout_ms` | config | 10 000 (1–test deadline) |
| `poll_ms` default / min / max | config | 100 / 20 / 2 000 |
| `agent_ready_timeout_ms` | config | 15 000 (1 000–120 000) |
| `hang_window_ms` | config | 5 000 (500–60 000) |
| `release_deadline_ms` (held state after disconnect) | config | 500 (50–5 000) |
| `cleanup_grace_ms` (agent past deadline) | config | 10 000 (1 000–60 000) |

**Request memory ceiling.** A request is charged its estimated parsed size (`wire::estimate_value_bytes`:
96 bytes per JSON node, which is three `Value`s because a growing `Vec` can hold twice its length and
keeps the old buffer while it moves, plus string and key bytes, plus 48 per object entry) from the
moment it is queued until its response is written. The parser charges every node before allocating
it and stops at `max_request_parsed_bytes` (`request.invalid`, `too_complex`, which closes the
connection like any frame fault), so a larger tree never exists and no agent-wide parse lock is
needed. One connection therefore holds at most: queued and in-flight requests (8 MiB), the line being
read (2 MiB), the tree being parsed (4 MiB) and the parser's one scratch string (2 MiB) = 16 MiB.
The documented ceiling is `max_connections` × 16 MiB = **256 MiB**
(`limits::REQUEST_MEMORY_CEILING_BYTES`, advertised in `hello`). It excludes responses, journal and
backend state. `Agent::request_memory_high_water` reports the charged high-water mark; the corpus
fills all 16 connections and asserts it stays under `max_connections × max_queued_bytes_per_conn`.

### 1.4 Shapes

Request: `{"v":1,"id":"c17","op":"ax.query","args":{…},"timeout_ms":5000}`. `timeout_ms` is
optional; absent means `default_op_timeout_ms`; every effective timeout is
`min(requested, remaining test deadline)`; `0` is valid only for `assert.that` and `app.state`
(single evaluation) and is `driver.invalid_argument` elsewhere. No value ever means infinite.

Success: `{"v":1,"id":"c17","ok":true,"result":{…},"elapsed_ms":14,
"delivery":{"capability":"ax","fidelity":"native","mechanism":"AXUIElement",
"observation_source":"agent AX query"}}`. `delivery` is required on every op that touches a
capability and absent on protocol ops (`hello`, `cancel`, `events.poll`) and on `session.info`
(display facts, not a capability delivery). `args` is required on every request and MUST be an
object (absent or other → `request.invalid`, `reason:"bad_args"`); `hello.args.client` is optional.

Failure: `{"v":1,"id":"c17","ok":false,"error":<Area 01 StageError JSON>}` produced by
`StageError` serialization and passed through `Redactor::redact_envelope_value`. `context` carries
`operation` and `run_id`; it MUST NOT carry `mode`.

Event (only inside an `events.poll` result): `{"seq":42,"ts_mono_ms":…,"ts_unix_ms":…,
"kind":"app.exited","op_id":"c17"|null,"data":{…}}`. Kinds in v1: `app.launching`, `app.running`,
`app.not_responding`, `app.exited`, `app.crashed`, `app.terminated`, `display.changed`,
`permission.prompt_seen`, `viewer.capture_broken`, `session.tainted`, `input.released`,
`events.gap`.

### 1.5 Ordering, concurrency, backpressure

- Per connection, requests execute strictly in arrival order and responses are written in the
  same order. Only `cancel` bypasses the queue.
- Across connections, ops that mutate session state (app lifecycle, `ax.action`, `ax.set_value`,
  `ax.focus`, clipboard write/clear, notification post/clear, future input) pass one run-wide FIFO
  **mutation lane**; read ops run concurrently with each other and with the lane.
- The agent journals `op.start` before any side effect and `op.end` before writing the response;
  an op's events get `seq` values lower than any event emitted after its response is written.
- `seq` is per run, starts at 1, strictly increasing. Ring overflow drops the oldest events and
  inserts one `events.gap {from,to}`; a poll with `after_seq` below the floor gets that gap first.
  Events are never dropped silently.
- Backpressure: when a connection has `max_queued_per_conn` queued requests the agent stops
  reading that socket (the client's write blocks). A response that cannot be written within
  `write_timeout_ms` closes the connection (disconnect semantics, §6). Connection
  `max_connections + 1` gets one `driver.conflict` (`reason:"too_many_connections"`) frame and
  is closed.

### 1.6 Error mapping

| Situation | Code (exit) |
|---|---|
| frame/JSON/envelope fault | `request.invalid` (2) |
| unknown op | `request.unknown_op` (2) |
| bad args, point off display by > 1 pt, unsettable attribute, unsupported action | `driver.invalid_argument` (2) |
| no version overlap | **new** `driver.protocol_unsupported` (harness_failure, 5, never retryable) |
| missing/wrong hello, token, run_id, role, peer uid/pid | `policy.peer_denied` (97) |
| launch/attach target refused by guard (console home, Glance.app, Discord, foreign uid, not allowlisted) | `policy.guard_refused` (97) |
| op needs a capability the Stagefile entry did not declare | **new** `policy.capability_undeclared` (policy_refusal, 97, never retryable) |
| capability unavailable, or `fidelity: native` required and not delivered | `capability.missing` (7) |
| TCC/notification permission not granted (preflight or dispatch), including the opt-in ScreenCaptureKit source | `capability.tcc_grant_missing` (7, the catalog's permission error) |
| leftover processes after an attempt with `cleanup.residual_processes: fail` | **new** `test.residual_processes` (product_failure, 1, never retryable) |
| display pixel size ≠ frame × scale | `capability.display_geometry_mismatch` (7) |
| element/window/app not found by query | `driver.not_found` (1) |
| ref from another run, evicted, invalidated by relaunch/close/display change | `driver.stale_ref` (1) |
| duplicate id, lane conflict, too many connections, existing `driver/` dir, clipboard unrestorable | `driver.conflict` (6) |
| app crashed / not responding during an op or wait | `test.app_crashed` / `test.app_hung` (1) |
| `assert.that` evaluated false | `test.assertion_failed` (1) |
| op or wait deadline | `timeout.operation` (98) |
| op cancelled by `cancel`, disconnect or `run.close` | `cancel.requested` (9) |
| agent shutting down | `cancel.shutdown` (9) |
| black frame on connected viewer | `viewer.capture_broken` (4) |
| broker lost, agent tainted, display reconfigured | `session.tainted` / `session.drift` (6) |
| CLI: socket absent or connection refused | `session.not_up` (3) |
| internal invariant broken (journal write failed, ref table corrupt) | `harness.invariant_violation` (5) |

The three additions, each added to `define_error_codes!` with an Area 01 catalog row in the slice
that first emits it:
- `driver.protocol_unsupported` (slice 1): `daemon.protocol_unsupported` names the control daemon
  and would point remediation at the wrong process.
- `policy.capability_undeclared` (slice 4): `policy.guard_refused` cannot carry the precise
  remediation (which capability, which Stagefile entry). `details:{capability, op, declared[],
  entry:{kind:"test"|"hook"|"profile", name, pointer}}`; `remediation.steps[0]` is a `doc` step:
  "add `<capability>` to `requires` at `<pointer>` in `Stagefile.yaml`" (`pointer` = the
  attempt's own entry, e.g. `/tests/2/requires`).
- `test.residual_processes` (slice 4): a leftover is the suite's failure, not a harness or cleanup
  failure; `test.assertion_failed` would hide the cause. `details.processes[]` = pid, start,
  argv sha256.

### 1.7 Cancellation and timeouts

- `cancel {target_id}` targets a request on the same connection. In-flight: the op stops at its
  next cancellation point (every poll, every backend call boundary), releases what it holds and
  replies `cancel.requested`; `cancel` itself replies `{state:"cancelled"}`. Queued: removed,
  replies `cancel.requested`. Completed or unknown id: `{state:"not_found"}`, not an error.
- Timeouts use the monotonic clock (`stage_engine::platform::Clock::monotonic_ms`). On expiry the
  op is cancelled as above and replies `timeout.operation` with `details.last` (the last
  observation, §4.7). Wall-clock changes never affect deadlines.
- Every backend call made by an op is bounded by the op deadline (AX calls use
  `AXUIElementSetMessagingTimeout` with the remaining budget). No unbounded wait exists anywhere
  in the agent.

## 2. Transport and authentication

### 2.1 Layout

`driver/` is `RunPaths::driver` (`<run_root>/driver`):

| Entry | Owner / mode | Written by | Content |
|---|---|---|---|
| `driver/` | target uid / 0700 | agent, `mkdir` exclusive | nothing else lives here |
| `driver/token` | target uid / 0600, nlink 1 | agent, `O_CREAT|O_EXCL|O_NOFOLLOW` via dirfd, fsync | 64 lowercase hex + `\n` |
| `driver/driver.sock` | target uid / 0600 | agent `bind` | Unix stream socket |
| `driver/ready.json` | target uid / 0600 | agent, `write_atomic_private` last | `{schema_version, run_id, protocol:{min,max}, pid, start_identity, euid, socket:{dev,ino}}` |

- Slice 1 omits `start_identity` from `ready.json` (it needs `ProcessIdentity`, slice 2) and the
  client does not yet verify the peer pid/identity (§2.3 step 4, slice 2). The agent does not dial the
  broker until slice 3, so clients are served as soon as `ready.json` exists.
- The full socket path MUST fit `stage_platform::paths::MAX_UNIX_SOCKET_PATH_BYTES`; otherwise the
  engine refuses before spawning the agent with `config.usage_invalid` naming path and limit.
- There is no TCP/UDP/vsock listener, no SSH tunnel and no other socket. A test asserts the agent
  opens no `AF_INET`/`AF_INET6` socket (Linux: `/proc/<pid>/net`, macOS lab: `lsof -a -p`).

### 2.2 Agent bring-up order

1. Validate the policy file (§3.2) and own identity (§3.1). Any failure: exit without creating
   anything, exit code from the error class, one JSON error line on stderr.
2. `setrlimit(RLIMIT_CORE, 0)`; `umask(0o077)`. These are process-global, so the `stage-driverd`
   process entry does them (slice 5) before calling `Agent::start`; the library never changes
   process state, which keeps the in-process Linux fake honest.
3. Create `driver/` with `secure_fs::create_fresh_private_dir(path, euid)`. If it exists for any
   reason → `driver.conflict`; the agent never unlinks or reuses anything it did not create in
   this process.
4. Open `driver/` with `secure_fs::open_dir_path_nofollow`, `fstat`: owner = euid, mode 0700.
5. Draw 32 bytes from the OS CSPRNG (`/dev/urandom` through `stage_platform::secret::os_random`;
   `rustix::rand` has no macOS support, and the device is the kernel generator on both OSes). Failure → `harness.internal_error`;
   no fallback source.
6. Write `token` via the dirfd (`openat` exclusive, nofollow, 0600), fsync file and dir.
7. Bind `driver.sock` inside the verified dir; `chmod 0600`; `listen`. Record `{dev, ino}`.
8. Write `ready.json` atomically, then dial the broker (§2.5). Client connections are served only
   after the broker channel is up; earlier ones get `session.not_up` and are closed.

### 2.3 Client side (CLI and every client library)

1. Read `STAGE_DRIVER_SOCK` and `STAGE_DRIVER_TOKEN_FILE`; both MUST be inside one directory that
   passes `store::verify_private_dir` for the client's euid (owner = euid, 0700, not a symlink).
2. Read `ready.json` and `token` through that dirfd with `O_NOFOLLOW`; the token file MUST be a
   regular file, owner = euid, `mode & 0o077 == 0`, nlink 1, exactly 65 bytes matching
   `^[0-9a-f]{64}\n$` (`unix::read_private_secret_file` semantics plus the nlink and format checks).
3. `connect`. ECONNREFUSED/ENOENT → `session.not_up`.
4. **Before sending the token**, read the server's peer credentials: uid MUST equal the client's
   euid; pid MUST equal `ready.json.pid`; `ProcessIdentity::of(pid)` MUST equal
   `ready.json.start_identity`. Any mismatch or unknown value → `policy.peer_denied`, close, token
   never sent.
5. Send `hello`. The token is never placed in argv, env values, stdout, stderr, the journal,
   evidence or error text, and is zeroized after use.

### 2.4 Agent side per connection

1. Peer credentials: uid MUST equal the agent's euid. Peer pid is recorded in the journal. A
   failed or unsupported credential read is a denial, never an allow.
2. `hello` MUST arrive within `handshake_timeout_ms`.
3. Client auth: `run_id` equals the policy `run_id`; token decodes to 32 bytes and equals the
   minted token under a constant-time comparison of the two fixed-length arrays
   (`stage_platform::secret::ct_eq_32`, new; or the `subtle` crate). Format check before compare
   is allowed (the format is public). Wrong format, wrong value and wrong run id return the same
   `policy.peer_denied` message; the journal records which check failed, never token material.
4. Failures write one error frame and close. Denials are counted in the driver evidence record.
   No lockout (an attacker that can reach the socket already has the target uid).
5. A token is valid for any number of connections for the life of this agent instance (one CLI
   invocation = one connection). It is never valid for another attempt or run: every agent
   instance mints a new one, and the previous instance is gone (it removed `driver/` before the
   next attempt could create it) or answers a different `run_id`.

### 2.5 Broker

- Layout, all created by the engine before spawning the agent and owned by the owner uid, group =
  the configured lab group shared by owner and target account (`glancelab` today), resolved with
  `unix::group_gid`:

  | Entry | Mode | Content |
  |---|---|---|
  | `broker/` | 0750 | nothing else lives here |
  | `broker/broker.sock` | 0660 | Unix stream socket, bound to a temp name then renamed in |
  | `broker/token` | 0640, nlink 1 | 64 lowercase hex + `\n`, 32 CSPRNG bytes minted by the engine per agent instance |

  Group membership never authorizes by itself: every connection needs the broker token **and**
  matching peer credentials. The lab group MUST contain only the owner and target accounts; the
  engine verifies this at start (`policy.guard_refused` otherwise).
- The agent reads `broker/token` through a nofollow dirfd and requires owner = `policy.owner_uid`,
  group = lab gid, mode exactly 0640, regular file, nlink 1, exact format. It dials after
  `ready.json` (bring-up step 8) and, **before sending the token**, verifies the server: peer uid =
  `policy.owner_uid`, peer pid = `policy.broker.pid`, `ProcessIdentity::of(pid)` =
  `policy.broker.start_identity`; any mismatch → `policy.peer_denied`, token never sent.
- The engine verifies the caller: peer uid = target uid, peer pid and identity = the agent it
  recorded in the ledger (§3.1), `hello` within `handshake_timeout_ms` with `role:"agent"`,
  matching `run_id` and the broker token under `ct_eq_32`. Exactly one agent connection per
  instance; a second, or any failed check → `policy.peer_denied` (identical message for token
  format/value), close. The driver token is never accepted here and the broker token never on
  the driver socket.
- After `hello {role:"agent"}` the channel is bidirectional with the same envelope: engine
  requests use ids prefixed `b:` (`capabilities.get`, `permissions.status`, `session.info`,
  `run.close`, `session.taint`), agent requests use `a:` (`host.capture`). Each side answers its
  peer's requests in order. Neither side forwards client frames.
- `run.close` and `session.taint` exist only on this channel; on the driver socket they are
  `policy.peer_denied` (connection kept).
- The engine removes `broker/` on every exit path with `remove_tree_no_follow` (it owns it).
- Broker EOF → the agent taints the session (`session.tainted` event, every later op on any
  connection fails `session.tainted`) and runs close semantics (§6) after finishing or cancelling
  in-flight ops. There is no broker reattach in v1.

### 2.6 Threat model boundary

These defences stop other uids, stale or crashed runs, path collisions and accidental
cross-run use. They do not stop malicious code already running as the target account: it can
read the token file by design, exactly like the test itself. It can also read `broker/token`
(group read), so impersonating the agent on the broker channel is blocked by the peer pid +
`ProcessIdentity` check, not by the token. The target account is the trust boundary (SPEC R2);
nothing in the agent may assume otherwise or widen what that account can do. In particular the
declared-capability check (§4.0) lives in the agent and broker, so a test that bypasses the CLI
gains nothing.

### 2.7 Stale state from a crashed run

- Paths are run-scoped, so a new run never reads another run's `driver/`. A CLI pointed at an old
  socket gets `session.not_up` (dead) or `policy.peer_denied` (live agent, other `run_id`).
- Reaping is engine recovery (Area 04 §4.11): for every non-terminal run in the journal, read the
  agent `ProcessLedgerRecord`; if `ProcessIdentity` still matches, SIGTERM the verified pid (the
  agent cleans itself up within `cleanup_grace_ms`), then SIGKILL if it remains; then remove
  `driver/` through the target-account session job path (`remove_tree_no_follow`); then verify
  absence. Unverifiable absence → `cleanup.verification_failed`, never "clean".
- Within one run an existing `driver/` is never reused (§2.2 step 3): if a previous attempt's
  instance did not remove it, the next attempt fails `driver.conflict` until the engine has
  reaped it as above.

## 3. In-session agent

### 3.1 Identity

- Process: `stage-driverd`, a Rust binary shipped as the executable of the signed
  `Stage Driver.app` bundle in the install layout (not in any run dir), one instance per test or
  hook attempt, running as the target account inside the target GUI session. In Twin it is spawned by the runner launchd agent
  (`dev.glance.lab.twin-runner`, ProcessType Interactive) in `gui/<target uid>`; Shadow (#8) uses
  the same binary as the console user under its own contract.
- Self-checks before bring-up: euid = `policy.target_uid`; real uid = euid; not setuid/setgid;
  macOS: audit session id equals `policy.session.asid` and the session has an Aqua GUI
  (`CGSessionCopyCurrentDictionary` non-null). Mismatch → `session.not_up`, nothing created.
- Engine verification when the agent dials the broker socket (the engine cannot read the 0700
  `driver/`): peer uid = target uid; executable path of the peer pid = installed agent path;
  `ProcessIdentity.start` ≥ launch request time; ancestry contains the runner job for this run's
  job id. The engine records it in the process ledger (new `ProcessKind::DriverAgent`) with the
  identity string before answering `hello`. Unknown identity → refuse and tear down. No agent
  connection within `agent_ready_timeout_ms` → `session.start_failed`, agent reaped (§2.7).
- `ProcessIdentity` (new, `stage_platform::process`): `{pid, start_us}` from
  `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID)` (`kp_proc.p_starttime`, readable for any uid) on macOS, `/proc/<pid>/stat` start
  ticks plus boot id on Linux. `ProcessProbe::start_identity` is reimplemented on it (the current
  `ps -o lstart=` has one-second resolution). `None` is never equal to anything.

### 3.2 Policy file

`<run_root>/meta/driver-policy-<attempt_id>.json`, written by the engine with
`write_atomic_private`, owner = owner uid, group = lab gid, mode 0640: readable by the target uid,
writable only by the owner, unreadable by other uids. The agent refuses to start
(`policy.guard_refused`) if the file is writable by its euid, is a symlink, or fails strict
(`deny_unknown_fields`) parsing. Fields: `schema_version, run_id, attempt_id, target_uid,
owner_uid, lab_gid, session:{asid}, broker:{pid, start_identity}, run_root, workspace, artifacts,
deadline_unix_ms, launch:{allowed_paths[], allowed_bundle_ids[]}, attach:{allowed_bundle_ids[]},
declared:{requirements[] (CapabilityRequirement), entry:{kind, name, pointer}},
limits (§1.3 tunables), redaction:{known_secrets_sha256[]}`.

`declared.requirements` is the attempt's resolved set exactly as `stage_core::stagefile::plan`
resolves it today: profile `requires` ∪ the test's (or hook's) own `requires`. `entry.pointer` is
the JSON pointer of that test's or hook's `requires` in the normalized manifest. The test
process cannot change it: the file is owner-written and the agent reads it once at start.

### 3.3 Lifetime

The agent exits after `run.close`, SIGTERM, SIGINT, broker EOF, or
`deadline_unix_ms + cleanup_grace_ms` (self-close), whichever is first, always through close
semantics (§6). It never outlives its attempt and has no restart: agent death taints the attempt
(test result `error`, `session.tainted`).

### 3.4 What the agent may and may not touch

| Rule | Agent obligation |
|---|---|
| R1 | Never reads or writes the owner's home, files or processes. `app.launch`/`app.attach` refuse paths resolving (realpath, no symlink escape) outside `launch.allowed_paths`, anything under the console home, `/Applications/Glance.app` and Discord, via `stage_core::guard` → `policy.guard_refused`. |
| R2 | Runs only as the target account; never calls `sudo`, setuid helpers, `AuthorizationExecute*`, `launchctl` or any other launchd domain; offers no op touching power, network, audio, display mode, location, DND or preferences; opens no network socket; every op is journaled. |
| R3 | Signals only processes it launched or attached in this run, re-verified by `ProcessIdentity` immediately before each signal; never by name; never a process group it did not create. Residue reaping (§5.4) is the engine's, under R3's stage-account clause. |
| R4/R5 | No WindowServer, display-mode or console interaction. Agent spawn and exit fall inside the engine's console snapshots and watchdog window. |
| R6 | Never requests admin. Permission ops are read-only probes; no TCC database read or write; never clicks a prompt (a prompt observed mid-run emits `permission.prompt_seen` and fails the run). |
| R7 | Never connects, disconnects or reconfigures the viewer; capture goes through the broker; a black frame taints the session. |
| R8 | Every result is observed or an error; unknown, unreadable and not-run values are explicit (`"status":"unknown","reason":…`), never `true`/`0`/`""`/`null`/`[]`/default. |

## 4. Capability families

### 4.0 Declared capabilities (enforcement)

- Every op except the protocol/session set (`hello`, `cancel`, `events.poll`, `session.info`,
  `capabilities.get`, `coords.convert`) names one or more capability IDs from
  `stage_core::mode::CapabilityId` (the op tables below; `wait.for`/`assert.that` need `gui` plus
  the condition's subject capability, §4.7).
- Each named capability MUST be in `policy.declared.requirements`. Otherwise the op fails
  `policy.capability_undeclared` (§1.6) before any probe, backend call or side effect.
- Enforcement points, all authoritative:
  1. **Agent dispatch** (`stage-driver` server core, shared by the real agent and the fake): the
     check runs on the parsed request before it enters the queue or mutation lane, for every
     connection, whatever the client. A test that writes raw NDJSON to the socket gets the same
     refusal as the CLI.
  2. **Broker**: the engine re-checks every agent→broker request (`host.capture` needs
     `capture-screenshot`) against the declared set it wrote, and refuses with the same code. A
     compromised or buggy agent cannot get host-side work for an undeclared capability.
  3. **Engine preflight** (§5.2) checks only that declared capabilities are available; it does
     not and cannot know which ops a script will call.
  The CLI MAY pre-check for a faster message but is never the only check, and has no flag to
  skip the agent's check.
- Refusals are journaled and listed in `DriverRecord.undeclared_refusals[]` (op, capability).
  A test that exits 0 after a refusal still passes only if §5.3 holds; the refusal itself is
  visible in evidence.

Common rules:
- At dispatch (after §4.0) the agent resolves each capability's `CapabilityResult`:
  `Unavailable` → `capability.missing`; `Unprobed` → probe now, never treat as available;
  delivered fidelity below a declared `fidelity: native` → `capability.missing` before side
  effects.
- The Linux fake backend reports every delivery as `fidelity:"emulated"`,
  `mechanism:"fake:<name>"`, `observation_source:"fake backend"`; it can never satisfy a native
  requirement. It lives in `stage-testkit` only; `stage-driverd` has no flag, env var or feature
  that selects it.
- Refs are instance-scoped opaque strings `<kind>:<inst8>:<n>` (`inst8` = 8 hex chars drawn
  from the CSPRNG at agent start); kinds `app`, `ax`, `win`, `d`. A ref from another agent
  instance (earlier attempt or other run) → `driver.stale_ref` (`reason:"foreign_instance"`). Table full → oldest refs evicted; an evicted ref → `driver.stale_ref`
  (`reason:"evicted"`).
- Twin fidelity column is what the macOS backend must report on the lab Mac; evidence emission is
  always one journal `op.start`/`op.end` pair plus what the row lists.

### 4.1 Session, display, coordinates

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `session.info` | none | — | display facts per descriptor (virtual display: `emulated` panel/notch/refresh) | display descriptor in `DriverRecord.display` |
| `capabilities.get` | none | — | per capability | full map in `DriverRecord.capabilities` |
| `coords.convert {point, from:"display_pt"\|"global_pt"\|"pixel", to, display}` | display ref current | `driver.stale_ref`, `driver.invalid_argument` | n/a (pure) | none |

- Display descriptor = Area 05 §4.2 with `ref` (`d:…`). Coordinates in every request and result
  are logical points, top-left origin, display-local. Pixel = `round_half_up((p - origin) *
  scale)`; back = `floor(px / scale) + origin`; pinned by fixture tests at scale 1, 2, 3 and
  negative global origins.
- A point outside `frame_pt` by more than 1 pt → `driver.invalid_argument`; within 1 pt → clamped
  and `details.clamped:true` in the result.
- The descriptor is fixed per run. A display reconfiguration (`CGDisplayRegisterReconfigurationCallback`)
  emits `display.changed`, marks every `d:` and `win:` ref stale and taints the session
  (`session.drift`); a request naming a display that no longer exists → `driver.stale_ref`
  (`reason:"display_disconnected"`).
- Viewer framebuffer size MUST equal `pixel_size`; otherwise screenshots fail
  `capability.display_geometry_mismatch`.

### 4.2 App lifecycle (`app-launch`; foreground also `app-foreground`)

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `app.launch {bundle:{path}\|{id}, args[], env{}, activation:"hidden"\|"background"\|"foreground", capture_stdio:bool, wait:"none"\|"running"\|"window"}` | path/id allowed (R1 row); env keys match `^[A-Z_][A-Z0-9_]*$`, not `STAGE_*`, not `DYLD_*`, values ≤ 32 KiB | `policy.guard_refused`, `driver.invalid_argument`, `capability.missing`, `test.app_crashed` (dies before `wait`), `timeout.operation` | native (LaunchServices) | `app.launching`/`app.running`; `apps[]` entry: bundle id, path sha256, launch ms, stdio paths |
| `app.attach {pid}\|{bundle_id}` | uid = target uid; bundle id in `attach.allowed_bundle_ids` | `policy.guard_refused`, `driver.not_found` | native | `apps[]` entry with `attached:true` |
| `app.terminate {app, grace_ms}` | identity re-verified | `driver.stale_ref` (identity gone or reused; no signal sent) | native | `app.terminated`, steps taken |
| `app.state {app}` | — | `driver.stale_ref` | native | none |

- Launch uses LaunchServices (`NSWorkspace.openApplication`, `createsNewApplicationInstance`) so
  the app is its own responsible process. The agent records `{pid, ProcessIdentity, uid,
  bundle_id, executable}` and fsyncs the journal line **before** replying, so the engine can reap
  the app if the agent dies.
- stdio: when `capture_stdio`, stdout/stderr go to `artifacts/apps/<app_ref>/std{out,err}.log`
  through the LaunchServices stdio options used by `/usr/bin/open --stdout/--stderr`. If the host
  does not honour them, the result carries `stdio:{"status":"unavailable","reason":…}`; an empty
  log file is never presented as "no output" (lab-verified in slice 6).
- States: `launching, running, not_responding, exited, crashed, terminated`. Exit is observed with
  `kqueue EVFILT_PROC NOTE_EXIT`. Launch stays on LaunchServices, and the agent is not the parent
  of an LS-launched app, so exit code and signal are always
  `{"status":"unknown","reason":"not parent"}`. They are never `0`, never `null`, and never
  inferred from a clean quit. The state is `crashed` only when a crash report for that pid
  (target account `~/Library/Logs/DiagnosticReports`, matched by pid and start time, path +
  sha256 only) proves it. It is `terminated` when the agent's terminate sequence ended the
  process, and `exited` otherwise.
- `not_responding`: AX messaging to the app element fails with `kAXErrorCannotComplete` for
  `hang_window_ms`. Without AX trust, hang detection is reported `unavailable`, not "responsive".
- `terminate`: verify identity → `NSRunningApplication.terminate` → wait `grace_ms` → re-verify →
  SIGTERM pid → wait → re-verify → SIGKILL pid. Each re-verify mismatch stops escalation and
  reports `driver.stale_ref`. Only the pid is signalled (LS apps are not in the agent's group).
- A relaunch of the same bundle is a new `app:` ref and a new instance; every `ax:`/`win:` ref of
  the previous instance is stale.

### 4.3 Accessibility (`ax`)

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `ax.tree {root, max_depth, max_nodes}` | AX trusted (agent identity) | `capability.tcc_grant_missing`, `driver.stale_ref` | native | node count, `truncated` |
| `ax.query {root, match:{role,subrole,identifier,title,label,value}, limit}` | same | same + `driver.invalid_argument` | native | match count, `complete` |
| `ax.inspect {element, attributes[]?}` | same | `driver.stale_ref` | native | attribute names only |
| `ax.action {element, action}` | action ∈ element's `AXActionNames` | `driver.invalid_argument`, `driver.stale_ref`, `test.app_hung` | native | action name |
| `ax.set_value {element, attribute, value, sensitive}` | attribute settable | same | native | value length (+ sha256 unless `sensitive`) |
| `ax.focus {element}` | `AXFocused` settable | same | native | none |

- Traversal is pre-order DFS in `AXChildren` order; caps produce `truncated:true` with the count
  of skipped subtrees, never a silent cut.
- `ax.query` returns `{matches[], complete}`. `complete:false` when truncated or any subtree read
  failed; an empty `matches` with `complete:false` means "unknown", and predicates treat it so
  (§4.7).
- Unreadable attributes are `{"error":"<code>"}`, never `null`. Values, titles and labels are
  returned to the client but evidence stores names, lengths and (non-sensitive) hashes only
  (Area 05 R9).
- Staleness: `kAXErrorInvalidUIElement`, owning app instance gone or replaced, `run.close`.
  The ref table stores the owning app's `ProcessIdentity`; a ref whose app identity changed is
  stale even if the AX call would succeed against a recycled element.

### 4.4 Screenshots (`capture-screenshot`)

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `capture.screenshot {region_pt?\|window?, display, name?}` | `capture-screenshot` declared; source available (below); region inside display | `policy.capability_undeclared`, `capability.missing`, `capability.tcc_grant_missing` (ScreenCaptureKit source), `driver.invalid_argument`, `driver.stale_ref`, `viewer.capture_broken`, `capability.display_geometry_mismatch` | per source (below) | PNG artifact: path, sha256, pixel dims, scale, region, `source`, fidelity, mechanism |

Two sources, selected by the Stagefile through the existing fidelity requirement on
`capture-screenshot` (no new Stagefile key):

| Stagefile (`requires`, resolved per attempt) | Source | Fidelity / mechanism | Grant |
|---|---|---|---|
| `capture-screenshot` (default) | `viewer_framebuffer`: broker `host.capture` → `ViewerDriver::capture` | `emulated` / `viewer framebuffer` (session display over RFB; window = crop) | none (SPEC fact 7) |
| `{capability: capture-screenshot, fidelity: native}` | `screen_capture_kit`: ScreenCaptureKit in the agent (`SCScreenshotManager`, display or `SCContentFilter` window content) | `native` / `ScreenCaptureKit` | Screen Recording for `Stage Driver.app` in the target account |

- The source is fixed for the attempt by the engine when it writes the policy file
  (`declared.requirements`) and recorded in `DriverRecord.capture.source`. If a native
  requirement appears anywhere in the attempt's resolved set (profile or test/hook), the source is
  `screen_capture_kit` for every capture of that attempt.
- **No fallback, ever.** With `screen_capture_kit` selected and the grant not `granted`, preflight
  fails the attempt `not_run` with `capability.tcc_grant_missing`,
  `details:{service:"screen_recording", requester:<agent bundle id>, source:"screen_capture_kit"}`
  and the remediation "run `stage permissions` and grant Screen Recording to Stage Driver in the
  stage account". The viewer is not called (`host.capture` count 0). A grant revoked mid-attempt
  fails that op with the same error. With `viewer_framebuffer` selected and the viewer broken,
  the op fails `viewer.capture_broken` even if Screen Recording happens to be granted.
- Capability reporting (`stage_core::mode` expected delivery for `capture-screenshot` in Twin):
  `available`/`emulated`/`viewer framebuffer` by default. Native is `available` only when the
  agent's Screen Recording probe reads `granted`. It is `unavailable` with the remediation above
  when the probe reads `denied`/`not_determined`, and `unprobed` until probed, never assumed.
- `viewer_framebuffer`: the agent converts the region to pixels and calls `host.capture` on the
  broker; the broker re-checks the declared set (§4.0), captures, writes
  `artifacts/driver/shots/<n>.png` and returns `{path, sha256, w, h}`; the agent re-hashes the
  file and fails `harness.invariant_violation` on mismatch. `window` capture is a crop of the
  window's bounds; the result lists `overlapping_windows` and `off_screen`. An all-black frame on
  a connected viewer → `viewer.capture_broken` and session taint (R7).
- `screen_capture_kit`: the agent writes the PNG itself to `artifacts/driver/shots/<n>.png`
  (`write_atomic_private`), hashing what it wrote. Window capture is window content (occlusion
  does not apply). Pixel dims MUST equal region × `backing_scale`, else
  `capability.display_geometry_mismatch`.
- The Screen Recording grant is obtained once through the owner-initiated `stage permissions`
  flow in the stage account through the viewer (§4.6 grant procedure). Stage never clicks a
  prompt or toggle itself. If macOS requires admin credentials for the stage account, R6
  approval applies.

### 4.5 Clipboard (`clipboard`)

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `clipboard.read {}` | — | `driver.invalid_argument` (non-UTF-8 text type) | native | present, types, length |
| `clipboard.write {text, sensitive}` | ≤ `clipboard_max_bytes`; snapshot taken | `driver.conflict` (`clipboard_unrestorable`) | native | length (+ sha256 unless sensitive) |
| `clipboard.clear {}` | snapshot taken | same | native | none |

- `read` returns `{present:true, text, bytes, types}` or `{present:false, types}`; an unreadable
  pasteboard is an error, never `""`.
- Before the first write/clear of the run the agent snapshots every pasteboard item and type (up to
  `clipboard_max_bytes` total). If the snapshot cannot be complete (too large, unreadable type),
  the write is refused; nothing is modified. `run.close` restores the snapshot and verifies it
  byte-for-byte by re-reading; a failed restore is `cleanup.incomplete` with
  `clipboard_restored:false`, loudly.

### 4.6 Notifications (`notifications`) and windows (`gui`)

| Op | Preconditions | Failures | Twin fidelity | Evidence |
|---|---|---|---|---|
| `notifications.post {title, body, key}` | `notifications` declared; agent notification authorization `granted` | `capability.tcc_grant_missing` (`service:"notifications"`) | native (test-scoped) | key, title/body lengths |
| `notifications.list {}` | same | same | native | count |
| `notifications.clear {keys[]?}` | every key run-scoped | `policy.guard_refused` (nothing removed) | native | count |
| `windows.list {app?, on_screen_only}` | — | `driver.stale_ref` | native | count |
| `windows.get {window}` | — | `driver.stale_ref` (window closed) | native | none |

- Notification identifiers are `stage.<run_id>.<key>`, thread id = run id. `list` returns only
  delivered notifications of the agent's bundle with this run's prefix; `clear` removes only
  those (`removeDeliveredNotifications(withIdentifiers:)` with an explicit list), and a request
  naming any key outside this run's set is refused whole. The agent never calls
  `removeAllDeliveredNotifications`, never touches DND, and cannot list other apps'
  notifications (observing the app's own notifications needs the in-app adapter, #7:
  `notification.appears` on a non-run key → `capability.missing`). `run.close` clears all of
  this run's notifications.
- **Grant procedure (one-time, per target account):** `stage permissions` runs the signed
  `Stage Driver.app` in the stage account, which calls
  `UNUserNotificationCenter.requestAuthorization` once. The owner clicks Allow **in the viewer**;
  Stage never automates the click. `stage permissions` then reads the authorization state and
  records `granted` or the actual state. Runs never request authorization (no mid-run prompt);
  until the state is `granted`, `notifications` is `unavailable` with remediation
  "run `stage permissions`". The Screen Recording grant (§4.4) uses the same flow. Both grants
  bind to the bundle's signing identity: a re-signed agent with a different identity reads
  `not_determined` and is reported, never assumed granted.
- Windows come from `CGWindowListCopyWindowInfo` in the target session. `win:` refs map CGWindowIDs
  per run. Owner is an `app:` ref for owned apps, else `{"owner":"system"|"other"}` without name.
  Titles only for owned apps, read through AX. Bounds are display-local logical points; windows on
  another display carry `off_target_display:true`. Order: front-to-back, ties by ref.

### 4.7 Wait and assert (`gui` plus the subject's capability)

`wait.for {condition, args, timeout_ms, poll_ms, description}`; `assert.that` is one evaluation.
Conditions v1: `app.running`, `app.exited`, `app.frontmost`, `window.exists`, `window.gone`,
`ax.exists`, `ax.gone`, `ax.value {equals|contains}`, `ax.enabled`, `clipboard.equals {sha256}`,
`notification.appears {key}`, `file.exists {path}` (inside workspace, nofollow),
`screen.changed {region_pt, baseline_sha256, min_changed_fraction}`.

Declared capabilities required (§4.0), always plus `gui`: `app.*` → `app-launch`;
`window.*` → none extra; `ax.*` → `ax`; `clipboard.equals` → `clipboard`;
`notification.appears` → `notifications`; `file.exists` → none extra; `screen.changed` →
`capture-screenshot` (using the attempt's capture source, §4.4).

- Each poll yields `true`, `false` or `unknown{code, reason}`. Only `true` succeeds. Negative
  conditions (`*.gone`, `app.exited`) are `true` only on a complete observation of absence; an
  incomplete AX query, unreadable window list or denied permission is `unknown`.
- `wait.for`: deadline → `timeout.operation` with `details:{polls, elapsed_ms, last}` where `last`
  is the final tri-state observation. The target app crashing fails fast with `test.app_crashed`
  (except for `app.exited`); a hang with `test.app_hung`.
- `assert.that`: `true` → ok with an assertion record; `false` → `test.assertion_failed`;
  `unknown` → the unknown's own code (`driver.stale_ref`, `capability.tcc_grant_missing`, …),
  never pass and never a product failure in disguise.
- `poll_ms` is clamped into `[min, max]`; the clamp is reported in the result.
- Assertion records (`name = description`, passed, elapsed, polls, condition) go to
  `DriverRecord.assertions`.

### 4.8 Permission status (`gui`)

`permissions.status {services[]?}` → per service `{state:"granted"|"denied"|"not_determined"|
"unknown", requester, observation_source}` for `accessibility` (`AXIsProcessTrusted`),
`screen_recording` (`CGPreflightScreenCaptureAccess`), `input_monitoring` (`IOHIDCheckAccess`),
`automation` (`AEDeterminePermissionToAutomateTarget`, `askUserIfNeeded:false`) and
`notifications` (UN authorization) for the agent identity. Grants of other identities (the app
under test) are `unknown` with `reason:"not observable without TCC database access"`. No probe may
prompt. The engine preflight (§5.2) refuses before the test starts when a required service is not
`granted`; `unknown` never counts as granted.

## 5. Shell adapter and engine integration

### 5.1 Invocation

- A Stagefile test `run` + `args` (`TestSpec`) is an executable path inside the workspace plus an
  argv. The engine renders a fixed runner job line `exec <installed stage-driver> exec-spec
  <run_root>/meta/exec/<attempt>.json` containing only engine-generated, validated path bytes; the
  argv, cwd and env live in the JSON spec. `stage-driver exec-spec` (internal subcommand)
  validates the spec, `env_clear`s, sets the env exactly, `setpgid(0,0)`, writes its pid and
  identity to the ledger file, and calls `execve(path, argv)`. No shell parses user bytes; the
  kernel may honour a `#!` line. Spec v1 (`deny_unknown_fields`): `{schema_version, path, argv_hex[], cwd,
  workspace, env{}, pid_file}`; every argv entry is lowercase hex so arbitrary bytes survive JSON.
  `exec-spec` realpaths `path` and `cwd` and refuses (`policy.guard_refused`) anything outside the
  realpath of `workspace`, then calls `execve` directly (`execvp` would hand a shebang-less file to
  `/bin/sh`); `ENOEXEC` and every other exec failure is `test.adapter_failed`. Slice 1 writes only the
  pid to `pid_file`; the identity joins it with `ProcessIdentity` (slice 2). The engine's local
  supervisor still runs the argv directly until slice 3 renders the runner job line.
- `path` MUST realpath inside the synced workspace and be a regular executable file; else
  `config.manifest_path_escape` at plan time, `policy.guard_refused` at run time.
- Env = `workspace::build_test_env` output only. Manifest, profile, test or secret env keys that
  start with `STAGE_` or equal `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `TZ` are refused at plan time
  (`config.manifest_schema_invalid`), never silently overridden.
- `$STAGE_DRIVER` = absolute path of the installed CLI (not target-writable);
  `$STAGE_DRIVER_SOCK`, `$STAGE_DRIVER_TOKEN_FILE` = paths only; plus every Area 03 §4.6 key. No
  `STAGE_MODE`, no `STAGE_SHADOW*`, no token value.
- The agent is up and brokered before the script starts and closed after it ends; scripts never
  manage the agent, the stage or leases.

### 5.2 Attempt lifecycle

1. Engine preflight: resolve the attempt's declared set and capture source (§4.4), write the
   policy, create `broker/` with a fresh broker token, spawn the agent (§3.1), wait up to
   `agent_ready_timeout_ms` for its broker connection, verify identity, call `capabilities.get`
   and `permissions.status`, check every declared requirement (including Screen Recording when
   the source is `screen_capture_kit`). Unmet → test `not_run` with
   `capability.missing`/`capability.tcc_grant_missing`; the script is never executed.
2. Snapshot the target account's processes (pid + identity) as the attempt baseline.
3. Run the script under `ProcessSupervisor::run` semantics (timeout → `timeout.test`, cancel →
   `cancel.requested`, SIGTERM → `kill_grace_ms` → SIGKILL to its group).
4. `run.close` over the broker: the agent cancels in-flight ops, releases held state, terminates
   its apps, restores the clipboard, clears run notifications, writes `journal.end`, removes
   `ready.json`, `driver.sock`, `token`, `driver/`, and replies with its cleanup report; then exits.
5. Engine verifies agent exit (identity gone), reaps residue (§5.4), verifies `driver/` absence
   through the session job path, ingests `artifacts/driver/journal.ndjson` with
   `BundleWriter::add_artifact`, builds `DriverRecord`.

### 5.3 Exit-code semantics

Replaces the classification at `stage-engine/src/engine.rs` (attempt classification) for the shell
adapter. "Corroborated" = the driver journal for this attempt contains an error of that class.

| Script outcome | Test status | Primary code |
|---|---|---|
| supervisor timeout | `timeout` | `timeout.test` |
| supervisor cancel | `interrupted` | `cancel.requested` |
| killed by a signal it did not get from the supervisor | `error` | `test.adapter_failed` |
| exit 0 and every pass condition below holds | `pass` | — |
| exit 0, any pass condition fails | `error`/`incomplete` | the failing condition's code |
| exit 1, or any exit not listed | `fail` | last product-class driver error in the journal, else `test.assertion_failed` |
| exit 7, corroborated | `not_run` if no mutating op succeeded this attempt, else `error` | the journal's `capability.*` code |
| exit 97 / 98, corroborated | `error` / `timeout` | the journal's `policy.*` (incl. `policy.capability_undeclared`) / `timeout.operation` |
| exit 7 / 97 / 98 not corroborated by a matching driver error | `error` | `test.adapter_failed`: a script cannot turn a failure into "not run" or "refused" without evidence |
| exit 70 | `error` | `cleanup.teardown_failed` (the script's own cleanup) |
| a row that would be `pass`, then residue found with `cleanup.residual_processes: fail` | `fail` | `test.residual_processes` |
| any other row, then residue found with `fail` | unchanged | unchanged; `test.residual_processes` added as a secondary error |

Pass conditions: exit 0; not timed out or cancelled; the agent was alive and untainted at script
end; `run.close` succeeded with a verified cleanup report; the journal is complete (`journal.end`
present, line count and sha256 match); no `harness.invariant_violation` or
`permission.prompt_seen` event; residue reaped and verified gone (§5.4), and none found when the
suite sets `residual_processes: fail`. CLI exit codes are the class exits of §1.6, so `set -e` scripts
propagate the right class.

### 5.4 Residue

- **Definition.** After the script and `run.close`, residue is every target-account process that
  is absent from the attempt baseline, started after the attempt began, and is either (a) still in
  the script's process group or session, or (b) an orphan (parent = launchd/init) that is not a
  launchd-managed job of the target domain (`launchctl print gui/<uid>` job pids, read-only,
  through `ProcessTable`). A double-forked, `setsid` daemon is (b). An on-demand system agent that
  launchd started for the account is not residue and is never signalled.
- **Always reaped.** Stage ALWAYS kills residue, whatever the Stagefile says, so nothing leaks
  into the next attempt or run. SIGTERM → `kill_grace_ms` → SIGKILL, each preceded by a
  `ProcessIdentity` re-check (R3: stage account; never by name). Every residue process is
  recorded in `DriverRecord.cleanup.residual_processes[]` (pid, start, argv sha256, signal that
  ended it). A process that survives SIGKILL, or whose absence cannot be verified, is
  `cleanup.incomplete` (70) in every setting.
- **Verdict setting.** New Stagefile key, suite-wide, following the existing schema conventions
  (snake_case key, snake_case enum values, `as_str`/`FromStr` like `AppInstall`, default omitted
  from canonical form so existing plan hashes do not change):
  ```yaml
  cleanup:
    residual_processes: warn   # default; or: fail
  ```
  `stage_core::stagefile::schema` gains `CleanupSpec { residual_processes: ResidualProcesses }`
  on `NormalizedManifest` (`ResidualProcesses::{Warn, Fail}`); `validate.rs` rejects other values
  with `config.manifest_schema_invalid` at `/cleanup/residual_processes`; the published
  `stagefile-v1` JSON Schema adds it as an optional field (additive within v1, Area 03 §4.7).
  - `warn`: the test verdict is unchanged; the attempt carries an evidence warning
    `residual_processes_reaped {count}`, and the run summary lists it.
  - `fail`: residue makes the test `fail` with `test.residual_processes` (§5.3), after it has
    been reaped.
- **Scope.** This baseline method is valid only when `isolated-session` is `native` (a dedicated
  account). Other presentations reap only processes the agent launched (its fsynced launch
  records) and report other residue detection as `not_run` with a reason, never as "none found".

## 6. Failure-path guarantees

Every path below ends with: no held input, no in-flight op, no agent-launched app alive, clipboard
restored or loudly not, run notifications cleared, `driver.sock`/`token`/`ready.json`/`driver/` and `broker/`
removed, journal ended or marked incomplete, and a result that is never `pass` unless §5.3 holds.

| Fault | Detection | Released / cleaned | Reported |
|---|---|---|---|
| capability undeclared | agent dispatch or broker re-check | nothing done yet | `policy.capability_undeclared` naming capability and Stagefile pointer |
| capability missing | dispatch or preflight | nothing done yet | `capability.missing`; preflight → `not_run` |
| opt-in capture source without grant | preflight or dispatch | nothing captured; no fallback | `capability.tcc_grant_missing` (`screen_recording`, `stage permissions` remediation) |
| leftover processes | post-attempt residue scan | always killed and verified | warning (`warn`) or `test.residual_processes` (`fail`); survivor → `cleanup.incomplete` |
| permission missing | preflight or dispatch | nothing done yet | `capability.tcc_grant_missing` with service, requester, setup remediation |
| app crash | `NOTE_EXIT` + crash report | app refs stale; waits fail fast | `app.crashed` event, `test.app_crashed` on in-flight ops, crash report path/sha256 |
| app hang | AX liveness | in-flight op cancelled | `test.app_hung`; `app.not_responding` event |
| stale ref | ref table identity check | — | `driver.stale_ref` with reason |
| client disconnect (EOF, error, partial frame, write timeout) | read/write error | that connection's in-flight op cancelled, its held state released within `release_deadline_ms` (`input.released`), its queue dropped | journal `conn.closed`; other connections unaffected; refs stay valid (instance-scoped) |
| socket loss / agent crash | broker EOF on engine side; CLI connect error | engine: terminate script group, terminate apps from fsynced journal records (identity-verified), remove `driver/` via session job | running test `error` with `session.tainted`; CLI `session.not_up`; journal `complete:false` |
| broker loss | agent sees broker EOF | agent runs close semantics | `session.tainted` to every later op |
| op timeout | monotonic deadline | as cancel | `timeout.operation` with `last` |
| op cancel | `cancel` | held state released | `cancel.requested` |
| test timeout/cancel | supervisor | script group killed, then `run.close` | `timeout.test` / `cancel.requested`; cleanup failure outranks to 70 |
| agent past deadline | self-close timer | close semantics | `cancel.shutdown` to in-flight ops |
| cleanup step fails | step result | remaining steps still run | `cleanup.incomplete` naming the step; work result preserved |

Held state is owned by the connection that created it and never survives it. Release paths run in
a `Drop`-guarded scope so a panic in an op still releases. A failed release is
`harness.invariant_violation` and taints the session.

## 7. Evidence

- Agent journal: `artifacts/driver/journal.ndjson`, lines ≤ `MAX_JOURNAL_LINE_BYTES`, every line
  through `Redactor::scrub_value` built `with_known_secrets` (run secrets) before write, appended
  with `store::append_bytes_private`, fsync on lifecycle records (app launch, cleanup, end). Line
  kinds: `conn.open`, `auth.denied`, `op.start`, `op.end`, `event`, `cleanup.step`, `journal.end
  {lines, sha256}`. Args are summarised (op, refs, lengths), never raw text, clipboard, values,
  titles or token.
- `DriverRecord` (new, `stage_core::evidence_v2`, attached per test attempt): `protocol`,
  `agent {version, build_sha, bundle_id, signing_identity_sha256}`, `declared {requirements,
  entry}`, `undeclared_refusals[] {op, capability}`, `capabilities`, `display`, `permissions`,
  `capture {source:"viewer_framebuffer"|"screen_capture_kit", fidelity, mechanism, shots[]}`,
  `apps[] {app_ref, bundle_id, attached, launch_ms, state, exit, crash_report}`,
  `ops {by_op: {count, errors_by_code}}`, `assertions[]`, `auth {denials}`, `cleanup {held_released,
  apps_terminated, clipboard_restored, notifications_cleared, socket_removed, token_removed,
  driver_dir_removed, broker_dir_removed, residual_processes {setting:"warn"|"fail", reaped[],
  survivors[], detection:"baseline"|"not_run"}}`, `journal {path, sha256, lines, complete}`.
  Every field that was not observed is `{"status":"unknown"|"not_run","reason":…}`.

## 8. Reuse map

| Part | Builds on |
|---|---|
| Error codes, envelopes, exit classes | `stage_core::error::{ErrorCode, StageError, Phase, Remediation}`; add `DriverProtocolUnsupported`, `PolicyCapabilityUndeclared`, `TestResidualProcesses` to `define_error_codes!` |
| Declared set, capture source, residue setting | `stage_core::stagefile::plan` requirement resolution (profile ∪ test/hook `requires`, `RequirementSet`); `stagefile::schema` + `validate.rs` + `canonical.rs` for `CleanupSpec`; `mode.rs` expected delivery for `capture-screenshot` (emulated viewer default, native ScreenCaptureKit) |
| Residue scan | `stage_engine::platform::{ProcessTable, ProcessProbe}`, `supervisor::{drain_group, terminate_group}`; Linux tests run the harness as child subreaper so orphans stay observable |
| Redaction of errors, journal, evidence | `stage_core::redact::Redactor` (`scrub_value`, `redact_envelope_value`, `with_known_secrets`) |
| Capabilities, fidelity, requirements | `stage_core::mode::{CapabilityId, CapabilityFidelity, CapabilityResult, CapabilityRequirement, resolve_capability}` |
| Run id, run paths, env | `evidence_v2::new_run_id`, `stage_engine::workspace::{RunPaths, build_test_env}`, `roots::EngineRoots::run_root` |
| Private dir, token, ready file, cleanup | `stage_platform::secure_fs::{create_fresh_private_dir, open_dir_path_nofollow, remove_tree_no_follow, lstat_identity}`, `store::{verify_private_dir, write_atomic_private, append_bytes_private, remove_file_if_exists}`, `unix::read_private_secret_file` |
| Socket bind/identity/peer | `unix::{socket_identity, set_file_permissions, peer_uid}`, `paths::MAX_UNIX_SOCKET_PATH_BYTES`; bind pattern of `stage-helper::bind_helper_socket`; new `unix::peer_cred` (uid + pid: `SO_PEERCRED` / `LOCAL_PEERCRED`+`LOCAL_PEERPID`) |
| Constant-time compare | new `stage_platform::secret::ct_eq_32` |
| Process identity, ledger, supervision | new `stage_platform::process::ProcessIdentity` behind `stage_engine::platform::ProcessProbe::start_identity`; `supervisor::{ProcessLedger, ProcessLedgerRecord, ProcessSupervisor}` + `ProcessKind::DriverAgent` |
| Framing | `stage_engine::line_reader::read_capped_line` (+`Partial`); move to `stage-platform` so `stage-driver` need not depend on the engine |
| Hello/auth flow | `staged::daemon::serve_connection` hello-first pattern; `stage-platform::rpc::DaemonClient` line client shape |
| Broker socket + token (0660/0640, lab group) | `unix::group_gid`, `secure_fs::chmod_dir_no_follow`, `stage-helper::bind_helper_socket` bind-to-temp-then-rename; a group-readable variant of `unix::read_private_secret_file` (exact mode 0640, expected gid) |
| Journal, bundle, verdict | `stage_engine::journal` conventions; `evidence_v2::{BundleWriter, TestResult, AttemptRecord}` + `DriverRecord` |
| Broker capture | `stage_engine::platform::ViewerDriver::capture`, `stage_macos::viewer::MacViewerDriver`, `stage-viewerd` client |
| Session spawn | `ModeBackend` gains `spawn_session_process`; Twin uses the runner queue (`mac/runner.sh`) |
| Guard | `stage_core::guard` denylists for launch/attach paths |
| Fakes | `stage-testkit::{FakePlatform, FakeClock, FakeFaults}` + new `FakeDriverBackend`; `stage-test-support::{short_temp_root, watchdog}`. `FakeViewer::start` stops writing `driver/token` (the agent owns that dir). |
| Agent core | new `crates/stage-driver` (Rust, `#![forbid(unsafe_code)]`: wire types, limits, client, CLI, server core incl. §4.0 enforcement, ref table, predicate engine, `DriverBackend` trait) |
| macOS agent | new `crates/stage-driverd` (Rust binary + macOS `DriverBackend` through `objc2`; the only driver crate with `unsafe`, each block commented), packaged as signed `Stage Driver.app` by `stage-install` with the existing signing support in `stage_macos::signing` |

## 9. Adversarial corpus

Each entry is one test. `L` = Linux with fakes over real Unix sockets; `lab-only` = lab Mac.

Framing and protocol
1. `L` Request frame of `max_request_frame_bytes + 1` with no newline: one `request.invalid`
   `frame_too_large` frame, connection closed, agent RSS growth < 2× the cap, agent still serves a
   new connection.
2. `L` Valid frame split across 1-byte writes with 10 ms gaps within `frame_read_timeout_ms`:
   executed once.
3. `L` Frame prefix then EOF (no `\n`): not executed (fake backend call count 0), journal
   `frame.partial`.
4. `L` Frame prefix then stall past `frame_read_timeout_ms`: connection closed, not executed.
5. `L` Invalid UTF-8 (`0xC3 0x28`), overlong encoding, lone surrogate escape `"\ud800"` in a
   string: `request.invalid`, close; nothing executed.
6. `L` Duplicate key (`{"op":"session.info","op":"run.close",…}`, and duplicate `token` inside
   `hello`): `request.invalid` `duplicate_key`; never executes either value.
7. `L` Nesting depth 33: `request.invalid` `too_deep`.
8. `L` Unknown op: `request.unknown_op`, connection stays usable. Unknown `args` field:
   `driver.invalid_argument` with pointer.
9. `L` Op before `hello`; second `hello`: `policy.peer_denied`, close.
10. `L` `hello` protocol `{min:2,max:3}`: `driver.protocol_unsupported` with both ranges.
11. `L` No `hello` within `handshake_timeout_ms`: closed; slots freed (17 such sockets do not
    block a real client).
12. `L` Duplicate in-flight `id`: `driver.conflict` `duplicate_id`; first request unaffected.
13. `L` Pipelined 8 requests: responses in order; 9th not read until one completes; 17th
    connection refused with `driver.conflict`.
14. `L` Client stops reading responses: closed after `write_timeout_ms`, its held state released.
15. `L` `cancel` of in-flight `wait.for`: `cancel.requested` within one poll; of completed id:
    `{state:"not_found"}`.
16. `L` Event ring overflow (fake emits capacity + 10): poll returns `events.gap {from,to}` then
    events; `seq` strictly increasing.

Token and socket
17. `L` Wrong token (one bit flipped), wrong length, uppercase hex, wrong `run_id`: identical
    `policy.peer_denied` message; journal names the failed check; token absent from all output.
18. `L` Replay: token of run A presented to run B's agent → denied; token of attempt 1 presented
    to attempt 2's agent in the same run → denied. Token of the same instance on a second
    connection → accepted (documented). Token bytes never appear in journal, evidence,
    stderr or `ps` argv (canary scan of the bundle and `/proc/*/cmdline`).
19. `L` Token file mode 0640, 0604; nlink 2 (hardlink); symlink to a valid token; FIFO; 66 bytes;
    and owner ≠ euid through the pure metadata validator with a synthetic stat value: client
    refuses with `policy.peer_denied` before connecting.
20. `L` `driver/` replaced by a symlink to a private dir holding a valid token and socket:
    client refuses (`verify_private_dir`).
21. `L` `driver/` already exists when the agent starts (stale or planted): agent exits
    `driver.conflict`; it removes nothing.
22. `L` Socket path race: after `ready.json`, the socket is unlinked and an impostor listener
    (other pid) binds the path: client detects peer pid ≠ `ready.pid`, refuses, impostor reads 0
    bytes of token.
23. `L` Peer authorization function with synthetic `PeerCred` values: other uid, pid unreadable
    (`None`); on the broker channel: server with wrong pid/identity (agent side), caller with
    wrong uid/pid/identity or a second agent connection (engine side) → all denied. `lab-only`: a
    second macOS account connecting to `driver.sock` gets `EACCES` from the 0600 socket.
24. `L` Stale socket from a crashed run (dead listener, leftover file in run A): a CLI with run
    A's env gets `session.not_up`; engine recovery removes run A's `driver/` after confirming the
    recorded identity is dead; run B unaffected.
25. `L` Agent CSPRNG failure: the server core takes its entropy source as a constructor argument
    (production `stage-driverd` wires only the OS source; no flag or env selects another); a
    failing source makes start-up exit `harness.internal_error` with no token and no `driver/`.
26. `L` Agent opens no inet socket (`/proc/<pid>/net/{tcp,tcp6,udp,udp6}` inode check).
27. `L` Production `stage-driverd` on Linux exposes no fake-backend selection: unknown flags and
    `STAGE_DRIVER_FAKE`-style env do nothing; it refuses with `capability.missing`
    (`reason:"no backend for this OS"`).

Identity and processes
28. `L` PID reuse: an `app:` ref whose recorded identity mismatches a live process at that pid
    (test spawns an unrelated sleeper and forges the record's start): `app.terminate` sends no
    signal (sleeper alive), returns `driver.stale_ref`.
29. `L` `ProcessIdentity` unknown for the target pid: treated as mismatch, no signal.
30. `L` Agent identity check: `ready.json` names a pid of another uid or a start before the
    launch request: engine refuses, tears down, records `policy.peer_denied`.
31. `L` Agent removed `driver/` but the engine's session-job verification cannot run (fake
    fault): cleanup `cleanup.verification_failed`, `driver_dir_removed:{"status":"not_run"}`,
    never "clean".
32. `L` Argv with shell metacharacters (`$(touch /tmp/x)`, `;`, `|`, backticks, `*`, newline,
    `'`, `"`, empty string, non-UTF-8 bytes): the script receives them byte-exact in `$@`
    (it writes them NUL-separated to an artifact), the marker file is not created.
33. `L` Test path outside workspace (`../x`, absolute, symlink to `/bin/sh`): refused at plan and
    at run time. Script with `#!/bin/sh` runs; script without shebang and not ELF/Mach-O:
    `test.adapter_failed` (ENOEXEC), never run through a shell.
34. `L` Manifest env sets `STAGE_DRIVER_SOCK` or `HOME`: plan refused; never overridden silently.
35. `L` Script killed by SIGSEGV (self-signal): `error` `test.adapter_failed`, not
    `test.app_crashed`.
36. `L` Script exits 7 without any capability error in the journal: `test.adapter_failed`, not
    `not_run`. Script exits 0 while the agent was tainted: not `pass`.

Input, refs and capabilities
37. `L` Client vanishes mid-drag (fake backend holds button 1, client SIGKILLed): fake records
    button-up exactly once within `release_deadline_ms`; `input.released` event; next connection
    sees no held state.
38. `L` Stale AX ref after relaunch: `ax:` ref from instance 1 used after `app.terminate` +
    `app.launch`: `driver.stale_ref` even though the fake would resolve the same path in instance
    2. Ref from another instance (previous attempt of the same run, or another run):
    `driver.stale_ref` `foreign_instance`. Evicted ref:
    `driver.stale_ref` `evicted`.
39. `L` `ax.query` truncated at `ax_max_nodes` with no match: `complete:false`; `wait.for
    ax.gone` on it never succeeds and times out with `last.unknown`.
40. `L` `assert.that` with AX trust denied: `capability.tcc_grant_missing`, not
    `test.assertion_failed` and not pass.
41. `L` Fake backend delivery with a `fidelity: native` requirement in policy: `capability.missing`
    before any side effect (fake call count 0).
42. `L` Preflight: test requires `ax`, permission `not_determined`: test `not_run`
    `capability.tcc_grant_missing`; script never spawned (no ledger record).
43. `L` App exits with exit status unobservable (fake reports non-parent exit): state `exited`,
    exit `{"status":"unknown"}`, never `0`.
44. `L` `run.close` sent by a client: `policy.peer_denied`; session unaffected.

Coordinates and display
45. `L` Point 1.4 pt outside the frame: clamped with `clamped:true`; 1.6 pt outside:
    `driver.invalid_argument`. Conversion fixtures at scale 1/2/3 and negative origin round-trip.
46. `L` Display disconnected mid-run (fake reconfiguration): `display.changed`, session
    `session.drift`; `capture.screenshot` on the old `d:` ref → `driver.stale_ref`
    `display_disconnected`.
47. `L` Fake viewer framebuffer size ≠ frame × scale: `capability.display_geometry_mismatch`.
48. `L` Broker returns a PNG whose sha256 differs from its reply: `harness.invariant_violation`.
    All-black frame: `viewer.capture_broken`, session tainted.

Clipboard and notifications
49. `L` Clipboard holding owner-like data (fake pasteboard pre-seeded with text + an image
    type): write → snapshot; `run.close` restores both types byte-identical; evidence and journal
    contain neither the seeded bytes nor the written text (canary scan).
50. `L` Pasteboard with an unreadable type: `clipboard.write` refused `driver.conflict`
    `clipboard_unrestorable`, pasteboard unchanged.
51. `L` Restore fails (fake fault): `cleanup.incomplete`, `clipboard_restored:false`; test not
    `pass`.
52. `L` Notification scope escapes: `notifications.clear {keys:["../x"]}`, a key of another run,
    an identifier without the run prefix pre-seeded in the fake center, an empty key list meaning
    "all": refused whole or limited to this run's set; the foreign notification survives;
    `removeAll` never called (fake asserts).
53. `L` `clipboard.read` on a pasteboard with no text type: `{present:false}`; on an unreadable
    pasteboard: error, never `""`.

Broker channel
54. `L` Broker token wrong (one bit), absent, wrong format; driver token presented on the broker
    socket; broker token presented on the driver socket: `policy.peer_denied` with an identical
    message per socket; the journal names the failed check; no token material anywhere.
55. `L` A test process (target uid, can read the group-readable `broker/token`) dials
    `broker.sock` with the correct broker token: the engine rejects on peer pid/identity ≠ the
    recorded agent; the real agent's channel is unaffected. A second connection after the agent
    connected is rejected too.
56. `L` Impostor listener at the `broker.sock` path (other pid): the agent checks the server's
    peer credentials before sending the token, sends 0 token bytes, removes its own `driver/`
    and exits `policy.peer_denied`.
57. `L` `broker/token` mode 0644, 0600, wrong group, symlink, nlink 2, 66 bytes: the agent refuses
    start and removes what it created. Lab group with a third member (synthetic group data
    through the pure validator): the engine refuses before spawning (`policy.guard_refused`).

Declared capabilities (§4.0)
58. `L` Undeclared via the CLI: test declares `[gui]`, calls `$STAGE_DRIVER clipboard write`:
    `policy.capability_undeclared`, `details.capability:"clipboard"`,
    `details.entry.pointer:"/tests/0/requires"`, remediation names the Stagefile entry to edit;
    fake pasteboard untouched; CLI exit 97; the script's `exit $?` is corroborated → `error`.
59. `L` **Direct-socket bypass:** the script reads the token and writes raw NDJSON to the socket:
    `clipboard.write` alone; pipelined behind a declared op; on a second concurrent connection;
    as `wait.for clipboard.equals`; with a duplicate-key trick hiding the op. Every variant is
    refused with `policy.capability_undeclared` (or `request.invalid` for the duplicate key);
    fake backend call count 0; every refusal is in `DriverRecord.undeclared_refusals`.
60. `L` Agent started with a policy file writable by its euid (on Linux: a same-uid file),
    a symlinked policy, or a policy with an unknown field: start refused `policy.guard_refused`;
    no `driver/` created.
61. `L` Broker re-check: a fake agent process, spawned and recorded by the engine in the Linux
    harness, sends `host.capture` for an attempt that did not declare `capture-screenshot`: the
    engine refuses `policy.capability_undeclared`; fake viewer capture count 0.
62. `L` Scoping: profile declares `ax`, setup hook declares `[gui, clipboard]`, test declares
    `[gui]`: `ax` works in both; clipboard works in the hook and is refused in the test with the
    test's pointer.
63. `L` Undeclared-free ops: a test declaring `[]` can call `session.info`, `capabilities.get`,
    `coords.convert`, `events.poll`, `cancel`; `permissions.status` is refused naming `gui`.

Screenshot sources (§4.4)
64. `L` Default: test declares `capture-screenshot`, Screen Recording `denied` in the fake: the
    preflight passes; the shot goes through `host.capture`; `capture.source:"viewer_framebuffer"`,
    `fidelity:"emulated"`; fake ScreenCaptureKit call count 0.
65. `L` Opt-in granted: `{capability: capture-screenshot, fidelity: native}` with the fake grant
    `granted`: ScreenCaptureKit path, `fidelity:"native"`, `source:"screen_capture_kit"`;
    `host.capture` count 0.
66. `L` Opt-in without grant (`denied`, `not_determined`, `unknown` each): test `not_run`,
    `capability.tcc_grant_missing`, `details.service:"screen_recording"`,
    `details.source:"screen_capture_kit"`, remediation `stage permissions`; script never
    spawned; viewer capture count 0.
67. `L` Grant revoked mid-attempt (fake flips to `denied`): the next capture fails
    `capability.tcc_grant_missing`; no viewer capture; earlier shots keep their `source` label.
68. `L` Default source with the viewer returning black frames while Screen Recording is
    granted: `viewer.capture_broken`, session tainted; ScreenCaptureKit count 0.
69. `L` Native requirement only in the profile, default in the test: that test uses
    `screen_capture_kit` for every shot, and the evidence says so.

Residual processes (§5.4)
70. `L` Setting absent (`warn`): the script double-forks a `setsid` daemon and exits 0: test
    `pass` with evidence warning `residual_processes_reaped {count:1}`; the daemon is killed and
    verified gone; the next attempt's baseline contains no process from this one.
71. `L` `residual_processes: fail`, same script: test `fail`, `test.residual_processes` with the
    daemon's pid/start/argv hash; the daemon is still killed and verified gone.
72. `L` `fail`, script exits 1 and leaves a daemon: status `fail` with the script's primary code;
    `test.residual_processes` is secondary; daemon killed.
73. `L` A launchd-managed job started for the account during the test (fake `ProcessTable` marks
    it managed): not residue, never signalled, in both settings.
74. `L` Residue that survives SIGKILL or whose absence cannot be verified (fake fault): exit 70
    `cleanup.incomplete` in both settings; never `pass`.
75. `L` Schema: `cleanup: {residual_processes: kill}` → `config.manifest_schema_invalid` at
    `/cleanup/residual_processes`; a Stagefile without `cleanup` produces the same canonical plan
    hash as before the field existed (golden fixture).
76. `L` Presentation without a dedicated account (fake `isolated-session` not native): residue
    detection `not_run` with reason; only agent-launched apps are reaped; never reported as
    "none found".

Notifications grant
77. `L` Notification authorization `not_determined`: a test declaring `notifications` is
    `not_run` with `capability.tcc_grant_missing` (`service:"notifications"`); the agent never
    calls `requestAuthorization` during a run (fake asserts 0 calls).

Lab acceptance
78. `lab-only` Agent spawned through the runner in `glance-stage`: asid matches, `lsof` shows only
    Unix sockets, a second account cannot connect to `driver.sock`, broker channel authenticates,
    `run.close` leaves no `driver/` or `broker/`.
79. `lab-only` LaunchServices stdio capture of the sample app works or reports `unavailable`;
    normal quit reports exit `unknown`, never `0`.
80. `lab-only` Sample app crash flag: `app.crashed` with crash report path/sha256; terminate of a
    hung sample app escalates and leaves no process.
81. `lab-only` Default screenshot via the viewer matches the sample app's known pixel at a logical
    point at scale 2, labelled `emulated`/`viewer_framebuffer`; virtual-display facts `emulated`.
82. `lab-only` Before the Screen Recording grant, a native-capture test is `not_run` with the
    `stage permissions` remediation. After the one-time grant to `Stage Driver.app` (owner acts in
    the viewer; Stage never clicks), the same test passes with `screen_capture_kit`/`native`, and
    the window capture shows window content under an overlapping window.
83. `lab-only` One-time notification grant: `stage permissions` triggers the prompt in the stage
    session; the owner clicks Allow in the viewer; the state reads `granted`; a scoped
    post/list/clear run passes and leaves no notification of this run in Notification Center.
84. `lab-only` `stage test --mode twin` on the generic sample: pass, `DriverRecord` complete, zero
    residual processes/sockets/tokens, no `driver/`/`broker/` left, console snapshot diff empty,
    watchdog clean; a variant leaving a daemon passes with the warning under `warn` and fails under
    `fail`, both with the daemon gone.

## 10. Slice plan

Each slice is one fast-forward merge, ≤ 600 changed lines (tests included), gated by
`dev/gate.sh`, pushed for Linux + macOS CI. Opus security review = **S**. Corpus numbers refer to
§9.

| # | Slice | Crates | Corpus | Risk |
|---|---|---|---|---|
| 1 | **Protocol + transport skeleton + shell E2E on a fake agent.** `stage-driver` crate: envelope, limits, capped framing with `Partial`, `hello`/version, driver token mint/verify with `ct_eq_32`, private dir/ready file, server core with `session.info`, CLI `session info --json`, `exec-spec` trampoline; `FakeDriverBackend`; a Linux test runs a trivial `#!/bin/sh` test through the engine shell path calling `$STAGE_DRIVER session info` and passes. Adds `driver.protocol_unsupported`. | stage-driver, stage-platform, stage-core, stage-engine, stage-testkit | 1–3, 5–10, 17, 19–21, 32, 33 | high **S** |
| 2 | **Transport hardening (includes the five blockers in §12).** `peer_cred` (uid+pid), `ProcessIdentity`, client server-verification, timeouts, cancel, backpressure, connection caps, mutation lane, `events.poll`, held-state registry + disconnect release, journal + redaction. | stage-driver, stage-platform, stage-engine | 4, 11–16, 18, 22, 23, 25, 26, 28, 29, 37 | high **S** |
| 3 | **Engine integration.** Per-attempt policy file, `spawn_session_process`, agent verification + ledger kind, broker dir/socket/token + bidirectional channel, `run.close`, preflight, §5.3 classification (incl. uncorroborated 7/97/98 → `test.adapter_failed`), `DriverRecord` skeleton, reserved env-key plan check. Lab: agent up/close on Twin with `session.info` only (78). | stage-engine, staged, stage-core, stage-platform, stage-macos, stage-testkit | 27, 30, 31, 34–36, 42, 44, 54–57, 78 | high **S**, lab |
| 4 | **Declared-capability enforcement + residue.** §4.0 checks in the agent dispatch and the broker, `policy.capability_undeclared`; `cleanup.residual_processes` in the Stagefile schema/validate/canonical/JSON Schema; residue scan, always-reap, verdict rules, `test.residual_processes`; stale-run reaping (§2.7). | stage-driver, stage-engine, staged, stage-core, stage-testkit | 24, 58–63, 70–76 | high **S** |
| 5 | **macOS agent bootstrap.** `stage-driverd` crate (Rust + `objc2`): session/asid check, display descriptor, `coords.convert`, `capabilities.get`, `permissions.status`; signed `Stage Driver.app` packaging and install layout for `stage-driverd`/`stage-driver`; the generic sample app `examples/notes-app` (window, text field, button, crash/hang flags) used by later lab steps. Lab: descriptor, permission states, stable signing identity across reinstall. | stage-driverd, stage-driver, stage-install, examples | 45–47 | medium, lab |
| 6 | **App lifecycle.** launch/attach/terminate/state on LaunchServices, identity, stdio, crash report lookup, hang probe, events; exit codes always `unknown`; fake + macOS. Lab: 79, 80. | stage-driver, stage-driverd, stage-testkit | 28, 43, 79, 80 | high **S** (signals), lab |
| 7 | **AX + windows.** Ref table (instance-scoped), tree/query/inspect/action/set_value/focus, windows list/get; fake + macOS. | stage-driver, stage-driverd | 38, 39 | medium |
| 8 | **Wait/assert.** Tri-state predicate engine, all v1 conditions with their declared-capability mapping, assertion records into `DriverRecord`. | stage-driver, stage-core | 15, 39–41 | medium |
| 9 | **Screenshots, both sources.** Source selection from the declared fidelity, broker `host.capture` (viewer framebuffer, crop, hash, black frame), ScreenCaptureKit in the agent, no-fallback rules, `mode.rs` expected delivery, `DriverRecord.capture`. Lab: 81, and 82 including the one-time Screen Recording grant through the viewer. | stage-driver, stage-driverd, staged, stage-macos, stage-core | 46–48, 64–69, 81, 82 | high **S** (TCC, no fallback), lab |
| 10 | **Clipboard, notifications, Twin acceptance.** Clipboard snapshot/restore; scoped notifications; `stage permissions` notification-grant step; sample `Stagefile.yaml` + `tests/smoke.sh`/`tests/interaction.sh` (+ a leftover-daemon variant). Lab: 83 (one-time notification grant through the viewer), then the acceptance run below (84). | stage-driver, stage-driverd, stage (CLI `permissions`), examples, profiles | 49–53, 77, 83, 84 | high **S** (privacy), lab |

Lab acceptance run (slice 10), under `systemd-run --user --collect --unit=stage-driver-accept`:
`stage up` → `stage test --mode twin` on the sample ×10 consecutive → the leftover-daemon variant
once with `residual_processes: warn` and once with `fail` → `stage down`. Quote the gate summary
and each run's verdict path. Residual check after every run: no `glance-stage` process outside the
baseline, no `driver/` or `broker/` under any run root, console snapshot diff empty,
`machine_state_changes=[]`.

## 11. Decisions (owner, recorded)

| Topic | Decision | Where |
|---|---|---|
| Agent language | Rust; macOS frameworks through `objc2` in `stage-driverd` | §0.8, §8 |
| Leftover processes | Always killed and recorded; default verdict unchanged + evidence warning; `cleanup.residual_processes: fail` makes leftovers a test failure | §5.4, §5.3 |
| Screenshot source | Both: viewer framebuffer by default (`emulated`, no grant); ScreenCaptureKit opt-in via `fidelity: native` (Screen Recording grant); evidence labels the source; missing grant → `capability.tcc_grant_missing` with remediation; never a fallback | §4.4 |
| Undeclared capabilities | Refused with `policy.capability_undeclared` naming the capability and the Stagefile entry; enforced in the agent and the broker | §4.0 |
| App exit status | LaunchServices; exit code `unknown`, never `0` | §4.2 |
| Reserved exit codes without a matching driver error | `test.adapter_failed` | §5.3 |
| Notifications identity | Signed `Stage Driver.app`; one-time grant by the owner through the viewer in the stage account | §4.6, slice 10 |
| Broker channel | 0660 lab-group socket, broker-token authenticated, peer credentials checked on both ends | §2.5 |

## 12. Slice 1 implementation notes

Where the code differs from, or narrows, the text above:

- `FakeViewer::start` no longer writes `driver/token`; the fake platform takes an optional
  `FakeDriverLauncher` that starts a real `stage_driver::agent::Agent` per run. The engine no longer
  pre-creates `driver/` (§2.2 step 3 needs it absent); `RunPaths::new` takes the installed CLI path.
- `stage_engine::line_reader` moved to `stage_platform::line_reader` with `CappedLine::Partial`
  (journal and ledger readers treat it as before).
- `STAGE_DRIVER_SOCK` and `STAGE_DRIVER_TOKEN_FILE` are added to `STAGE_ENV_ALLOWLIST`: they are the
  client's documented inputs (§2.3), not behaviour selectors.
- Token minting takes an `Entropy` argument (`OsEntropy` in production); corpus 25 lands in slice 2.
- Corpus 33's plan-time half (`config.manifest_path_escape`) was already enforced; only the run-time
  half needed new code.
- **Deviation from §1.2:** before `hello`, an envelope-level fault (bad id, unknown key, missing
  `args`…) closes the connection after its error frame instead of keeping it. An unauthenticated peer
  gets no retries; after `hello` §1.2 applies unchanged.
- **Same-uid swap window (R2):** `exec-spec` canonicalizes the test path, then `execve`s it. A process
  of the target uid could swap a path component in between. That is inside R2's boundary (the test
  itself runs as that account); the realpath checks stop engine errors, symlink escapes and other
  uids, not a hostile same-uid process.
- `exec-spec` also refuses an environment carrying a value equal to or containing the driver token,
  and any `STAGE_DRIVER*` key outside `STAGE_DRIVER`, `STAGE_DRIVER_SOCK`, `STAGE_DRIVER_TOKEN_FILE`;
  it reads the spec `O_NOFOLLOW`, regular files only, at most `exec_spec::MAX_SPEC_BYTES` (1 MiB).
- The entropy device is `fstat`ed and must be a character device. The client checks the socket's
  `{dev,ino,uid}` against `ready.json` and the negotiated protocol against its own offered range.
- A failed journal write or an `accept` error taints the session: every later connection and request
  gets `session.tainted`. Token copies are wiped where the types allow (the `hello` value and frame,
  the token-file text, the redactor input). Uncontrolled copies: the redactor's own secret, serde_json
  and `BufReader` buffers, kernel socket buffers, and the agent's `DriverToken` until drop.
- The two `STAGE_DRIVER_*` env names are allowed only in `crates/stage-driver/src/main.rs`
  (`STAGE_ENV_PATH_SCOPED`).

### Slice 2/3 blockers from the slice 1 security review

These MUST land before the first slice that spawns a real agent or installs the CLI (slice 3
installs/spawns; slice 2 must land first):

1. Client-side server verification before the token is sent: peer uid, pid and `ProcessIdentity`
   against `ready.json` (§2.3 step 4); `ready.json` gains `start_identity`.
2. The agent validates the policy file (§3.2, §2.2 step 1) before creating anything.
3. Clients are not served until the broker channel is up (§2.2 step 8).
4. Replace the accept loop's 100 ms poll (`limits::ACCEPT_POLL_MS`, the slice 1 `close()` fix) with a
   direct wake-up (self-pipe/eventfd, or `shutdown` on the listener) polled together with the
   listener, so `close` is immediate and there are no idle wake-ups.
5. Handshake and frame-read timeouts plus the `max_connections`/`max_queued_per_conn` caps: today each
   connection is a thread with a buffer up to 2 MiB and nothing bounds the number or the wait.

### Slice 2 status (transport hardening)

Landed: blockers 1, 3, 4 and 5 above. `unix::peer_cred` and `process::ProcessIdentity`
(`linux:<boot id>:<start ticks>`, `macos:<ps lstart>`, one-second resolution on macOS until
`stage-sys` reads the kernel start time); the client verifies uid, pid and identity before the token is
sent; the agent authorizes the peer uid and requires a readable pid; `BrokerLink::dial` runs before
`ready.json` is written, so clients see `session.not_up` until the broker is up; the accept loop polls
the listener together with a wake pipe; `Timeouts` (§1.3 ranges), connection cap with a
`driver.conflict` refusal, per-connection reader/executor with a bounded queue, duplicate-id conflict,
`cancel`, per-op deadlines that start at execution.

Blocker 2 is half done: `policy::load_policy` validates the file (owner, mode, strict schema) and is
tested, but `Agent::start` does not call it yet; slice 3 passes the loaded policy in `AgentConfig`.

Also landed (slice 2, part 2): the backend declares its own ops (`DriverBackend::op_class` and
`call`; `None` is `request.unknown_op`), mutation ops pass one run-wide FIFO lane (`lane::Lane`; a
cancel or deadline while waiting leaves the line), `events.poll {after_seq, max?}` over a bounded
ring (`events::EventRing`; a poll below the floor gets one `events.gap` whose `seq` is the last
dropped one; at most `MAX_POLL_EVENTS` per poll), held state per connection (`held::HeldScope`,
released through `DriverBackend::release` when the connection ends; the journal and an
`input.released` event carry `elapsed_ms`; a failed or late release (`release_deadline_ms`, now in
`Timeouts`) taints the session with `release.late` and a `session.tainted` event), `redaction.applied`
journal entries (the fact, never the text), `Agent::wait_idle`, and `target::signal_if_current`
(`driver.stale_ref` and no signal when the recorded identity is unknown or differs). Corpus 14 (held
state), 16, 28, 37 are tests of these. There is no input op in v1 yet; the held registry is
exercised through the fake backend's `fake.hold`.

### Part B: one `ProcessIdentity`

`stage_platform::process::ProcessIdentity` is the only definition of a process start identity:
`linux:<boot id>:<starttime ticks>` (from `/proc/<pid>/stat`) or `macos:<sec>.<usec>` (from
`sysctl(KERN_PROC_PID)` through `libc`, no `ps`; `proc_pidinfo` is not used because the kernel limits it to the caller's own uid). `ProcessProbe::start_identity` is
implemented on it, so the engine ledger, the driver `ready.json` and `target::signal_if_current`
all compare the same strings. The `unsafe` the macOS call needs lives in one module
(`stage-sys`'s `proc_start`), a tiny crate that is the workspace's only FFI; the `unsafe-code` policy
allowlists exactly that module, and `stage-platform` forbids unsafe code unconditionally.

Old ledger records carry `ps -o lstart=` text. That is not comparable exactly, so the rule is: a
record whose identity is not in the new format is unverifiable and treated like an unknown identity
(never equal to anything): it is not adopted as live and no signal is sent to its pid. They are not
migrated; ledgers are per run, so the only affected case is an engine upgraded mid-run.
`stage-macos`'s `parse_ps_sessions` reads the loginwindow start time as a session login epoch, not a
process identity; it is unchanged (its replacement needs a Mac to verify).
