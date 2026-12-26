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

1. The agent mints the token itself; the daemon never holds it (Area 05 §4.1 had the daemon issue
   it). Reason: the daemon runs as the owner and cannot write a file only the target account can
   read without root; the daemon does not need the token (it authenticates as broker by peer
   identity, §2.5).
2. The daemon writes a **policy file** the agent validates by ownership, not by signature (§3.2).
3. `STAGE_DRIVER` points at the installed CLI, not a per-run copy: `RunPaths::driver_cli()`
   changes. A per-run copy sits in a target-writable dir and cannot be integrity-checked.
4. Pointer/keyboard/text input, `notifications.dismiss`, recording and the in-app adapter are #7.
   Their op names are reserved; `capabilities.get` reports them `unavailable` with reason
   `not implemented by this agent`, never `unprobed` or `available`.
5. Screenshots in Twin come from the viewer framebuffer through the broker (SPEC: all screenshots
   go through the viewer; fact 7: no Screen Recording grant). See open question Q2.
6. One new error code: `driver.protocol_unsupported` (§1.6). Every other failure maps onto the
   existing `stage_core::error::ErrorCode` catalog.
7. The broker channel is a second, engine-hosted socket the agent dials out to (§2.5). The owner
   uid cannot connect to the 0600 target-owned driver socket, and the driver socket stays 0600.

## 1. Protocol

### 1.1 Versioning and negotiation

- Protocol versions are positive integers. v1 is this document. Any removal, rename, semantic
  change of an op/field/code, or change of a §1.3 limit is a new major version. Additive optional
  result fields are allowed within v1; additive request fields are not (requests are
  `deny_unknown_fields`).
- The first frame on every connection MUST be `hello`:
  `{"v":1,"id":"h","op":"hello","args":{"protocol":{"min":1,"max":1},"run_id":"run-…",
  "role":"client","token":"<64 lowercase hex>","client":{"name":"…","version":"…"}}}`.
  On the broker channel (§2.5) the agent sends `hello` with `role:"agent"` and no token.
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

### 1.4 Shapes

Request: `{"v":1,"id":"c17","op":"ax.query","args":{…},"timeout_ms":5000}`. `timeout_ms` is
optional; absent means `default_op_timeout_ms`; every effective timeout is
`min(requested, remaining test deadline)`; `0` is valid only for `assert.that` and `app.state`
(single evaluation) and is `driver.invalid_argument` elsewhere. No value ever means infinite.

Success: `{"v":1,"id":"c17","ok":true,"result":{…},"elapsed_ms":14,
"delivery":{"capability":"ax","fidelity":"native","mechanism":"AXUIElement",
"observation_source":"agent AX query"}}`. `delivery` is required on every op that touches a
capability and absent on protocol ops (`hello`, `cancel`, `events.poll`).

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
| capability unavailable, or `fidelity: native` required and not delivered | `capability.missing` (7) |
| TCC permission not granted (preflight or dispatch) | `capability.tcc_grant_missing` (7) |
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

`driver.protocol_unsupported` is the only addition: `daemon.protocol_unsupported` names the
control daemon and would point remediation at the wrong process. It is added to
`define_error_codes!` with an Area 01 catalog row in the same slice.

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

- The full socket path MUST fit `stage_platform::paths::MAX_UNIX_SOCKET_PATH_BYTES`; otherwise the
  engine refuses before spawning the agent with `config.usage_invalid` naming path and limit.
- There is no TCP/UDP/vsock listener, no SSH tunnel and no other socket. A test asserts the agent
  opens no `AF_INET`/`AF_INET6` socket (Linux: `/proc/<pid>/net`, macOS lab: `lsof -a -p`).

### 2.2 Agent bring-up order

1. Validate the policy file (§3.2) and own identity (§3.1). Any failure: exit without creating
   anything, exit code from the error class, one JSON error line on stderr.
2. `setrlimit(RLIMIT_CORE, 0)`; `umask(0o077)`.
3. Create `driver/` with `secure_fs::create_fresh_private_dir(path, euid)`. If it exists for any
   reason → `driver.conflict`; the agent never unlinks or reuses anything it did not create in
   this process.
4. Open `driver/` with `secure_fs::open_dir_path_nofollow`, `fstat`: owner = euid, mode 0700.
5. Draw 32 bytes from the OS CSPRNG (`getentropy`/`getrandom`). Failure → `harness.internal_error`;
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
5. A token is valid for any number of connections for the life of this agent (one CLI invocation
   = one connection). It is never valid in another run: every run mints a new one and the old
   agent is gone or answers a different `run_id`.

### 2.5 Broker

- Socket: `<run_root>/broker/broker.sock`, created by the engine before spawning the agent, in a
  dir owned by the owner uid, mode 0750, group = the configured lab group shared by owner and
  target account (`glancelab` today); socket mode 0660. Group membership never authorizes by
  itself: both ends check peer identity.
- The agent dials it after `ready.json` (bring-up step 8) and verifies the server: peer uid =
  `policy.owner_uid`, peer pid = `policy.broker.pid`, `ProcessIdentity::of(pid)` =
  `policy.broker.start_identity`. The engine verifies the caller: peer uid = target uid, peer pid
  and identity = the agent it recorded in the ledger (§3.1). Exactly one agent connection per
  run; a second, or any mismatch → `policy.peer_denied`, close. No token crosses this channel.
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
read the token file by design, exactly like the test itself. The target account is the trust
boundary (SPEC R2); nothing in the agent may assume otherwise or widen what that account can do.

### 2.7 Stale state from a crashed run

- Paths are run-scoped, so a new run never reads another run's `driver/`. A CLI pointed at an old
  socket gets `session.not_up` (dead) or `policy.peer_denied` (live agent, other `run_id`).
- Reaping is engine recovery (Area 04 §4.11): for every non-terminal run in the journal, read the
  agent `ProcessLedgerRecord`; if `ProcessIdentity` still matches, SIGTERM the verified pid (the
  agent cleans itself up within `cleanup_grace_ms`), then SIGKILL if it remains; then remove
  `driver/` through the target-account session job path (`remove_tree_no_follow`); then verify
  absence. Unverifiable absence → `cleanup.verification_failed`, never "clean".
- Within one run an existing `driver/` is never reused (§2.2 step 3).

## 3. In-session agent

### 3.1 Identity

- Process: `stage-driverd`, installed binary (not in any run dir), one per run, running as the
  target account inside the target GUI session. In Twin it is spawned by the runner launchd agent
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
  `proc_pidinfo(PROC_PIDTBSDINFO)` (`pbi_start_tvsec/usec`) on macOS, `/proc/<pid>/stat` start
  ticks plus boot id on Linux. `ProcessProbe::start_identity` is reimplemented on it (the current
  `ps -o lstart=` has one-second resolution). `None` is never equal to anything.

### 3.2 Policy file

`<run_root>/meta/driver-policy.json`, written by the engine with `write_atomic_private`, owner =
owner uid, not writable by the target uid (mode 0644 or ACL read-only). The agent refuses to start
(`policy.guard_refused`) if the file is writable by its euid, is a symlink, or fails strict
(`deny_unknown_fields`) parsing. Fields: `schema_version, run_id, target_uid, owner_uid,
session:{asid}, broker:{pid, start_identity}, run_root, workspace, artifacts, deadline_unix_ms,
launch:{allowed_paths[], allowed_bundle_ids[]}, attach:{allowed_bundle_ids[]},
requirements[] (CapabilityRequirement), limits (§1.3 tunables), redaction:{known_secrets_sha256[]}`.

### 3.3 Lifetime

The agent exits after `run.close`, SIGTERM, SIGINT, broker EOF, or
`deadline_unix_ms + cleanup_grace_ms` (self-close), whichever is first, always through close
semantics (§6). It never outlives its run and has no restart: agent death taints the run.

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

Common rules:
- Every op names one capability ID from `stage_core::mode::CapabilityId`. At dispatch the agent
  resolves its `CapabilityResult`: `Unavailable` → `capability.missing`; `Unprobed` → probe now,
  never treat as available; delivered fidelity below a `fidelity: native` requirement in
  `policy.requirements` → `capability.missing` before side effects. Ops whose capability is not
  in `requires` are allowed and listed in evidence as `undeclared_capabilities_used` (Q3).
- The Linux fake backend reports every delivery as `fidelity:"emulated"`,
  `mechanism:"fake:<name>"`, `observation_source:"fake backend"`; it can never satisfy a native
  requirement. It lives in `stage-testkit` only; `stage-driverd` has no flag, env var or feature
  that selects it.
- Refs are run-scoped opaque strings `<kind>:<run8>:<n>` (`run8` = last 8 hex of the run id);
  kinds `app`, `ax`, `win`, `d`. Parsing a ref of another run → `driver.stale_ref`
  (`reason:"foreign_run"`). Table full → oldest refs evicted; an evicted ref → `driver.stale_ref`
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
  log file is never presented as "no output" (lab-verified in slice 5).
- States: `launching, running, not_responding, exited, crashed, terminated`. Exit is observed with
  `kqueue EVFILT_PROC NOTE_EXIT`. The agent is not the parent of an LS-launched app, so exit code
  and signal are `{"status":"unknown","reason":"not parent"}` unless a crash report for that pid
  (target account `~/Library/Logs/DiagnosticReports`, matched by pid and start time, path +
  sha256 only) proves `crashed` (Q4).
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
| `capture.screenshot {region_pt?\|window?, display, name?}` | broker connected; region inside display | `capability.missing` (no broker), `driver.invalid_argument`, `driver.stale_ref`, `viewer.capture_broken`, `capability.display_geometry_mismatch` | native (`viewer framebuffer`) | PNG artifact: path, sha256, pixel dims, scale, region |

- The agent converts the region to pixels and calls `host.capture` on the broker; the broker
  captures through `ViewerDriver::capture`, writes `artifacts/driver/shots/<n>.png` and returns
  `{path, sha256, w, h}`; the agent re-hashes the file and fails `harness.invariant_violation` on
  mismatch.
- `window` capture is a framebuffer crop of the window's bounds; the result lists
  `overlapping_windows` (refs above it intersecting the crop) and `off_screen` honestly.
- An all-black frame on a connected viewer → `viewer.capture_broken` and session taint (R7).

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
| `notifications.post {title, body, key}` | agent notification authorization granted | `capability.missing` (`reason:"authorization_…"`) | native (test-scoped) | key, title/body lengths |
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
  kernel may honour a `#!` line.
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

1. Engine preflight: write policy, create `broker/`, spawn agent (§3.1), wait up to
   `agent_ready_timeout_ms` for its broker connection, verify identity, call `capabilities.get`
   and `permissions.status`, check `TestSpec.requires`. Unmet → test `not_run` with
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
| exit 97 / 98, corroborated | `error` / `timeout` | the journal's `policy.*` / `timeout.operation` |
| exit 7 / 97 / 98 not corroborated | `error` | `test.adapter_failed` (Q5) |
| exit 70 | `error` | `cleanup.teardown_failed` (the script's own cleanup) |

Pass conditions: exit 0; not timed out or cancelled; the agent was alive and untainted at script
end; `run.close` succeeded with a verified cleanup report; the journal is complete (`journal.end`
present, line count and sha256 match); no `harness.invariant_violation` or
`permission.prompt_seen` event. CLI exit codes are the class exits of §1.6, so `set -e` scripts
propagate the right class.

### 5.4 Residue

After the script and `run.close`, any target-account process absent from the baseline and started
after the attempt began is residue (e.g. a daemon the script forked). The engine signals it with
identity verification (R3: stage account), records `residual_processes[]` (pid, start, argv hash)
and fails cleanup (`cleanup.incomplete`) only if one survives SIGKILL (Q1). This baseline method
is valid only when `isolated-session` is `native` (a dedicated account); other presentations use
the agent's launch records only.

## 6. Failure-path guarantees

Every path below ends with: no held input, no in-flight op, no agent-launched app alive, clipboard
restored or loudly not, run notifications cleared, `driver.sock`/`token`/`ready.json`/`driver/`
removed, journal ended or marked incomplete, and a result that is never `pass` unless §5.3 holds.

| Fault | Detection | Released / cleaned | Reported |
|---|---|---|---|
| capability missing | dispatch or preflight | nothing done yet | `capability.missing`; preflight → `not_run` |
| permission missing | preflight or dispatch | nothing done yet | `capability.tcc_grant_missing` with service, requester, setup remediation |
| app crash | `NOTE_EXIT` + crash report | app refs stale; waits fail fast | `app.crashed` event, `test.app_crashed` on in-flight ops, crash report path/sha256 |
| app hang | AX liveness | in-flight op cancelled | `test.app_hung`; `app.not_responding` event |
| stale ref | ref table identity check | — | `driver.stale_ref` with reason |
| client disconnect (EOF, error, partial frame, write timeout) | read/write error | that connection's in-flight op cancelled, its held state released within `release_deadline_ms` (`input.released`), its queue dropped | journal `conn.closed`; other connections unaffected; refs stay valid (run-scoped) |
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
  `agent {version, build_sha}`, `capabilities`, `undeclared_capabilities_used`, `display`,
  `permissions`, `apps[] {app_ref, bundle_id, attached, launch_ms, state, exit, crash_report}`,
  `ops {by_op: {count, errors_by_code}}`, `assertions[]`, `auth {denials}`, `cleanup {held_released,
  apps_terminated, clipboard_restored, notifications_cleared, socket_removed, token_removed,
  driver_dir_removed, residual_processes}`, `journal {path, sha256, lines, complete}`. Every field
  that was not observed is `{"status":"unknown"|"not_run","reason":…}`.

## 8. Reuse map

| Part | Builds on |
|---|---|
| Error codes, envelopes, exit classes | `stage_core::error::{ErrorCode, StageError, Phase, Remediation}`; add `DriverProtocolUnsupported` to `define_error_codes!` |
| Redaction of errors, journal, evidence | `stage_core::redact::Redactor` (`scrub_value`, `redact_envelope_value`, `with_known_secrets`) |
| Capabilities, fidelity, requirements | `stage_core::mode::{CapabilityId, CapabilityFidelity, CapabilityResult, CapabilityRequirement, resolve_capability}` |
| Run id, run paths, env | `evidence_v2::new_run_id`, `stage_engine::workspace::{RunPaths, build_test_env}`, `roots::EngineRoots::run_root` |
| Private dir, token, ready file, cleanup | `stage_platform::secure_fs::{create_fresh_private_dir, open_dir_path_nofollow, remove_tree_no_follow, lstat_identity}`, `store::{verify_private_dir, write_atomic_private, append_bytes_private, remove_file_if_exists}`, `unix::read_private_secret_file` |
| Socket bind/identity/peer | `unix::{socket_identity, set_file_permissions, peer_uid}`, `paths::MAX_UNIX_SOCKET_PATH_BYTES`; bind pattern of `stage-helper::bind_helper_socket`; new `unix::peer_cred` (uid + pid: `SO_PEERCRED` / `LOCAL_PEERCRED`+`LOCAL_PEERPID`) |
| Constant-time compare | new `stage_platform::secret::ct_eq_32` |
| Process identity, ledger, supervision | new `stage_platform::process::ProcessIdentity` behind `stage_engine::platform::ProcessProbe::start_identity`; `supervisor::{ProcessLedger, ProcessLedgerRecord, ProcessSupervisor}` + `ProcessKind::DriverAgent` |
| Framing | `stage_engine::line_reader::read_capped_line` (+`Partial`); move to `stage-platform` so `stage-driver` need not depend on the engine |
| Hello/auth flow | `staged::daemon::serve_connection` hello-first pattern; `stage-platform::rpc::DaemonClient` line client shape |
| Broker socket (0660, lab group) | `unix::group_gid`, `secure_fs::chmod_dir_no_follow`, `stage-helper::bind_helper_socket` bind-to-temp-then-rename |
| Journal, bundle, verdict | `stage_engine::journal` conventions; `evidence_v2::{BundleWriter, TestResult, AttemptRecord}` + `DriverRecord` |
| Broker capture | `stage_engine::platform::ViewerDriver::capture`, `stage_macos::viewer::MacViewerDriver`, `stage-viewerd` client |
| Session spawn | `ModeBackend` gains `spawn_session_process`; Twin uses the runner queue (`mac/runner.sh`) |
| Guard | `stage_core::guard` denylists for launch/attach paths |
| Fakes | `stage-testkit::{FakePlatform, FakeClock, FakeFaults}` + new `FakeDriverBackend`; `stage-test-support::{short_temp_root, watchdog}`. `FakeViewer::start` stops writing `driver/token` (the agent owns that dir). |
| Agent core | new `crates/stage-driver` (`#![forbid(unsafe_code)]`: wire types, limits, client, CLI, server core, ref table, predicate engine, `DriverBackend` trait); `stage-driverd` macOS backend in a separate crate (Q-lang) |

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
18. `L` Replay: token of run A presented to run B's agent → denied. Token of the same run on a
    second connection → accepted (documented). Token bytes never appear in journal, evidence,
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
31. `L` Script forks a double-forked, `setsid` daemon and exits 0: daemon listed in
    `residual_processes`, killed, verified gone; test status per Q1; no process of the target uid
    started after the baseline survives.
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
    2. Ref from another run's prefix: `driver.stale_ref` `foreign_run`. Evicted ref:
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

Lab acceptance
54. `lab-only` Agent spawned through the runner in `glance-stage`: asid matches, `lsof` shows only
    the Unix socket, a second account cannot connect, `run.close` leaves no `driver/`.
55. `lab-only` LaunchServices stdio capture of the sample app works or reports `unavailable`.
56. `lab-only` Sample app crash flag: `app.crashed` with crash report path/sha256; terminate of a
    hung sample app escalates and leaves no process.
57. `lab-only` Screenshot via broker matches the sample app's known pixel at a logical point at
    scale 2; virtual-display facts labelled `emulated`.
58. `lab-only` `stage test --mode twin` on the generic sample: pass, `DriverRecord` complete,
    zero residual processes/sockets/tokens, console snapshot diff empty, watchdog clean.

## 10. Slice plan

Each slice is one fast-forward merge, ≤ 600 changed lines (tests included), gated by
`dev/gate.sh`, pushed for Linux + macOS CI. Opus security review = **S**.

| # | Slice | Crates | Corpus | Risk |
|---|---|---|---|---|
| 1 | **Protocol + transport skeleton + shell E2E on a fake agent.** `stage-driver` crate: envelope, limits, capped framing with `Partial`, `hello`/version, token mint/verify with `ct_eq_32`, private dir/ready file, server core with `session.info`, CLI `session info --json`, `exec-spec` trampoline; `FakeDriverBackend`; Linux test runs a trivial `#!/bin/sh` test through the engine shell path calling `$STAGE_DRIVER session info` and passes. New error code. | stage-driver, stage-platform, stage-core, stage-engine, stage-testkit | 1–3, 5–10, 17, 19–21, 32, 33 | high **S** |
| 2 | **Transport hardening.** `peer_cred` (uid+pid), `ProcessIdentity`, client server-verification, timeouts, cancel, backpressure, connection caps, mutation lane, `events.poll`, held-state registry + disconnect release, journal + redaction. | stage-driver, stage-platform, stage-engine | 4, 11–16, 18, 22, 23, 26, 28, 29, 37 | high **S** |
| 3 | **Engine integration.** Policy file, `spawn_session_process`, agent verification + ledger kind, broker socket + channel, `run.close`, preflight, residue baseline/reap, stale-run reaping, §5.3 classification, `DriverRecord` skeleton, env reserved-key plan check. Lab: agent up/close on Twin with `session.info` only. | stage-engine, staged, stage-core, stage-macos, stage-testkit | 24, 27, 30, 31, 34–36, 42, 44, 54 | high **S**, lab |
| 4 | **macOS agent bootstrap + coordinates.** macOS backend crate skeleton: session/asid check, display descriptor, `coords.convert`, `capabilities.get`, `permissions.status`; install layout for `stage-driverd`/`stage-driver`. Lab: descriptor and permission states on Twin. | stage-driverd (macOS backend), stage-driver, stage-install | 45–47 | medium, lab |
| 5 | **App lifecycle.** launch/attach/terminate/state, identity, stdio, crash report lookup, hang probe, events; fake + macOS. Lab: 55, 56. | stage-driver, macOS backend, stage-testkit | 28, 43, 55, 56 | high **S** (signals), lab |
| 6 | **AX + windows.** Ref table, tree/query/inspect/action/set_value/focus, windows list/get; fake + macOS. | stage-driver, macOS backend | 38, 39 | medium |
| 7 | **Wait/assert.** Tri-state predicate engine, all v1 conditions, assertion records into `DriverRecord`. | stage-driver, stage-core | 15, 39, 40, 41 | medium |
| 8 | **Screenshots, clipboard, notifications.** Broker `host.capture`, crop/hash, black frame; clipboard snapshot/restore; scoped notifications; fake + macOS. Lab: 57. | stage-driver, staged, stage-macos, macOS backend | 46–53, 57 | high **S** (privacy), lab |
| 9 | **Generic sample + Twin acceptance.** `examples/notes-app` (window, text field, button, crash/hang flags) + `Stagefile.yaml` + `tests/smoke.sh`/`tests/interaction.sh`; lab run under `systemd-run --user --collect --unit=stage-driver-accept`: `stage test --mode twin` ×10 consecutive, each pass with zero residue. | examples, profiles, docs | 58 | medium, lab |

Lab acceptance run (slice 9): `stage up` → `stage test --mode twin` on the sample ×10 →
`stage down`, all inside one systemd unit; quote the gate summary and each run's verdict path;
residual check = no `glance-stage` process outside baseline, no `driver/` under any run root,
console snapshot diff empty, `machine_state_changes=[]`.

## 11. Open questions (owner decision)

- **Q-lang Agent language.** Rust agent (protocol, auth, ref table, predicates shared with the
  Linux fake; macOS frameworks through `objc2` in a separate crate where `unsafe` is confined) or
  Area 05's Swift agent speaking the same protocol. *Recommend Rust*: one implementation of the
  security-critical transport, Linux-testable, no Swift/Rust drift.
- **Q1 Leaked processes.** A script that leaves a daemon behind: kill + record + warning with the
  test verdict unchanged, or fail the test. *Recommend kill + record + warning*; fail only if the
  kill does not take (`cleanup.incomplete`).
- **Q2 Twin screenshot mechanism.** Viewer framebuffer through the broker (native, no TCC, needs
  the owner-side broker connection) or ScreenCaptureKit in the agent (needs a Screen Recording
  grant seeded for the agent in the stage account). *Recommend broker.*
- **Q3 Undeclared capabilities.** Allow ops whose capability the test did not list in `requires`
  (fail at op time if unavailable, record as undeclared) or refuse them. *Recommend allow and
  record*; a strict flag can come later.
- **Q4 App exit status.** Keep LaunchServices launches (app is its own TCC-responsible process,
  exit code `unknown`, crash from crash reports) or `posix_spawn` (real exit codes, TCC requests
  attributed to the agent). *Recommend LaunchServices.*
- **Q5 Self-declared exit codes.** Scripts exiting 7/97/98 without a matching driver error:
  `test.adapter_failed` (harness error) or plain `fail`. *Recommend `test.adapter_failed`*: a
  script must not turn a failure into "not run" without evidence.
- **Q6 Notification identity.** Test-scoped notifications require the agent to ship as a signed
  `.app` with notification authorization granted once in the stage account during
  `stage permissions` setup. Accept this setup step? *Recommend yes*; until granted,
  `notifications` is `unavailable` with that remediation.
- **Q7 Broker channel permissions.** The owner↔target broker socket needs a group both accounts
  share (0660, dir 0750, the existing lab group) with peer-identity checks as the real auth.
  The alternative is routing broker traffic through runner job files (no cross-uid socket, but
  file-polling latency for every capture). *Recommend the group socket.*
