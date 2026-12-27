# Evidence contract (#11: remaining scope after the first #11 merge)

Normative target for the REMAINING part of ticket #11. It builds on Area 09 (§3–§4), the redaction
contract (`redaction-contract.md`), Area 01 (error catalog), Area 07 (events/RPC) and Area 10
(faults). Where this document is more specific than Area 09 it wins for #11; deliberate deviations
are in §0. The executable form of §9 is `crates/stage-platform/tests/evidence_corpus.rs` (new,
Linux) plus the lab cases marked `lab-only`.

**Starting point.** A first #11 branch is already merged (`ebb7749`; the evidence/redaction/doctor
commits are in `git log a140d83`). Most of Area 09 exists. §1 is the gap analysis that bounds what
this contract adds; everything not in §1's "gap" column is **shipped behaviour that this contract
freezes**, and the §9 corpus lists it as regression cases so it cannot erode.

Terms: **bundle** = a sealed `runs/<mode>/<run_id>/` directory. **root** = the evidence root.
**light summary** = list-time metadata read with no hashing. **verify** = full schema + integrity +
path-safety check. **boundary** = a point where text leaves a trust domain (§5). MUST/MUST NOT are
binding; anything not listed as allowed is refused.

## 0. Decisions and deviations

1. **No new top-level subsystem and no new error codes.** The remaining work is hardening and
   wiring of what exists. Every failure maps onto the existing `ErrorCode` catalog
   (`crates/stage-core/src/error.rs:387-412`); distinct causes are told apart by
   `details.reason` (a closed set per §8). Reason: the catalog is a public contract (Area 01) and
   every new code costs docs, exit-class review and MCP schema churn; the reasons are cheap.
2. **One evidence mutation lock** (`<root>/.evidence.lock`, flock; a new timed try-lock
   `stage_platform::store::lock_exclusive_timeout(path, budget)` beside `try_lock_exclusive`,
   `store.rs:1400`, because the existing pair is only "block forever" or "try once") serializes every
   *root-level mutation*: pin, unpin, tombstone append, the intent+rename step of prune, trash
   adoption, import publish, staging recovery, bundle publish (rename into `runs/`), and
   `doctor --fix`. Reads take no lock. **Hold time is minimal** (§4.4): recursive deletion of
   `.trash` and long streaming/hashing happen outside it. Area 09 §9 named "lock file + rename-to-trash" as the
   mitigation but only the rename exists (`evidence_ops.rs:1973`); `pin_evidence`/`prune_evidence`
   do an unlocked read-modify-write of `pins.json` (`evidence_ops.rs:1464-1480`, `2031-2045`), so a
   pin written between prune's `load_pins` and `prune_one` can lose the race and the pinned run is
   deleted. Lock contention returns `daemon.busy` (retryable), never waits unboundedly (≤ 2 s).
3. **`verified` is tri-state at the wire, not a bool default.** Light summaries carry
   `integrity:"not_checked"` and `verified:false` (`evidence_v2.rs:1172-1192`,
   `evidence_ops.rs:337-361`). This contract fixes that: list/show/RPC output MUST NOT contain
   `verified:true` unless a full `verify` ran in the same call. `unknown` (unreadable), `invalid`
   (checked and wrong) and `not_checked` (not yet checked) are three distinct values that none of
   the consumers may collapse into "ok", "clean" or "empty" (§2.4, the `defaulting-results` rule in
   `WORKFLOW.md`).
4. **Export/import/doctor outputs get a second, independent leak gate, run on the UNCOMPRESSED
   payload.** Exports and diagnostics are gzip (`evidence_archive.rs:3,312`), so a scan of the
   compressed output can never match. The verifier therefore scans (a) every tar **member name**
   and (b) every entry's **uncompressed bytes** as they pass into the encoder (in
   `write_export_plan`, `evidence_archive.rs:2001`, and the diagnostic writer, `:2867`), for the
   full needle set of §5.3 (known secrets, home paths, **account names, hostnames, `host_key`**).
   Any hit fails closed with `harness.evidence_redaction_failed`; the temp file is removed
   (`write_atomic_user_stream` unlinks on error). Reason: the redactor is pattern based and the
   issue demands "canary tests leak zero"; defence in depth must not depend on the code under
   test being correct. The verifier is literal/word-only, so it cannot share a rule bug.
4a. **`literal_needles()` is not the needle set.** It returns only known secrets and home paths
   (`redact.rs:962-968`); it omits account names (`users`), configured hostnames (`hosts`) and any
   installation id. A new `Redactor::find_leak` (word-bounded, ASCII-case-insensitive for users
   and hosts exactly as the redactor itself matches them, `redact.rs:385-420,1135,1158`) plus a
   caller-supplied extra-literal list (the bundle's `host_key`) is the verifier's input.
4b. **`host_key` leaks in shipped exports today** (`fingerprint.json` is exported through
   `export_json_transformed`, `evidence_archive.rs:1457`, with no `host_key` handling). This is a
   live defect, not a plan item: fixed in S1 (§3.2, §5.1).
5. **Metrics stay in-memory with only `restart_count` persisted** (as shipped,
   `daemon.rs:303-320`, `metrics-state.json`). Area 09 §4.10 says "reset on restart"; persisting
   counters is a privacy and consistency liability. Added: an `error_class` counter and invalid-
   evidence gauge (§7.3). **`logs --follow` is deferred** (the daemon already refuses it with
   `request.invalid`, `staged/src/ops/logs.rs:13-23`); `stage events --follow` is the supported
   live stream. Reason: a second follow transport doubles the redaction-boundary surface for no
   Linux-testable benefit.
6. **Doctor probes that need the Mac use a `HostProbes` seam, never inline code.** The six checks
   hard-wired to `not_checked` (`stage-platform/src/doctor.rs:565-600`, called from
   `staged/src/ops/doctor.rs:667` and `stage/src/commands/doctor.rs:871`) get a trait with a Linux
   fake; the real impl is `lab-only`. `not_checked` stays the honest answer wherever the seam has
   no implementation, and a doctor run whose probes are all `not_checked` MUST say so in the
   summary (§6.3) rather than print "healthy".
7. **Provenance and fingerprint gaps are closed by additive fields** (schema stays `2`, Area 09
   §4.2: additive within major). No schema bump, no reader change for old v2 bundles; missing new
   fields read as `null`/`unprobed`, never as "unchanged".
8. **No `.zst`, no new dependencies.** `sha2`, `tar`, `flate2` are already used
   (`evidence_archive.rs`).
9. **Imported evidence remains non-certifying with no override flag in #11.**
   `allow_imported=false` is enforced in `composite.rs:314-323`; Area 09 allowed a policy switch.
   Deviation: there is no switch. Reason: an override is a trust escalation that belongs to the
   composite/certification ticket, not to evidence plumbing.
10. **Retention defaults are unchanged** (30 completed / 10 failed / 30 d / 2 GiB /
    10 doctor bundles / 24 h staging; `evidence_ops.rs:24-29`). The prune event floor semantics are
    kept as shipped (`prune_evidence_shared`, `evidence_ops.rs:2265-2332`).

## 1. Gap analysis

"Shipped" cites the code that already satisfies the clause. "Gap" is what this contract adds.

| Issue clause | Shipped (file:line) | Gap → section |
|---|---|---|
| `evidence list/show/verify/artifacts/measurements`, deterministic newest-first | list `evidence_ops.rs:669`; show `:946`; verify `:1147`; artifacts `:1232`; measurements `:1300`; v2 light listing sorted by `run_id` desc `evidence_v2.rs:2591-2636`; RPC `staged/src/ops/mod.rs:1069-1073`; CLI `stage/src/commands/evidence.rs` | Order key for imported/legacy mix is `run_id` string vs `created_at` stamp (two code paths); `verified`/`integrity` wire semantics (§0.3); light list cannot see a flipped byte (risk R2) → §2.4 |
| Corrupt/truncated → invalid, never valid; legacy never rewritten | `invalid_summary` on any light-read error `evidence_v2.rs:2631-2633`; legacy read-only `evidence_ops.rs:363-450`; `recover_one_staging` never deletes | Corpus for symlink, partial, zero-byte, huge-JSON cases → §9 |
| Retention keep/age/byte, pins, composite refs, dry-run == apply | `RetentionPolicy` `evidence_ops.rs:1528`; `prune_evidence` `:1997`; composite refs `:1604`; pending-cleanup `:1663`; tombstones `:1897-1931`; test `pins_prune_retention…` `tests/evidence_ops_contract.rs:696` | **No lock** → pin/prune/seal/import races (§0.2, §4.4); dry-run-equals-apply holds only absent concurrent change (§4.3); `safe_user_scope_fixes` deletes `.trash` unconditionally `evidence_ops.rs:2377-2411,1921` (§4.5) |
| Crash-safe trash recovery, monotonic event floor | **`clean_trash` follows a symlinked `.trash`** (`read_dir(root/.trash)` without lstat, then `remove_dir_all` of the target's entries, `evidence_ops.rs:1921-1955`, `store.rs:1298-1302`): `doctor --fix` (`:2384`) and prune can delete outside the root → §4.5, corpus #61; `clean_trash` `:1921`; `EventLog::prune_expired` `events_v2.rs:1133`; floor in `prune_evidence_shared` `:2279-2290` | Trash recovery is delete-only; a crash after `rename_file` into `.trash` but before the tombstone loses the audit record (§4.5) |
| Pending-cleanup markers protect runs | `pending_cleanup_ids` `evidence_ops.rs:1663`, skipped in prune `:2045` | Unreadable marker dir/entry must protect *everything* (fail closed), today `?` aborts prune only (verify) → §4.2 |
| Export deterministic/redacted, opt-ins | `ExportOptions` `evidence_archive.rs:93-129` (all opt-ins default false); plan `:1644`; streaming `:1537`; `EXPORT_MAX_*` `:22-30`; roundtrip test `evidence_ops_contract.rs:1035` | Second leak gate (§0.4, §5.3); hostname/identity completeness at export (§5.1) |
| Import validate path/size/schema/hash, re-redact, trust imported, never certify | `import_evidence_archive` `:2543`; `import.json` `evidence_v2.rs:1118`; trust label `evidence_ops.rs:983,1049,1188`; `composite.rs:314-323`; rollback test `:1747` | Concurrent import of the same archive / publish race (§4.4); import under disk-full (§9 #28) |
| Doctor checks list | ids shipped: see §6.1 (`config.stagefile`, `daemon.*`, `lease.state`, `stages`, `evidence.{inventory,integrity,permissions,free_space,staging,cleanup}`, `events.{parse,retention}`, `locks.state`, `recovery.state`, `runs.recent_failed`, `sip.posture`, `bare.*`, `mode.capabilities`) | **Always `not_checked`** on every host incl. macOS: `guard.restore`, `display.probe`, `identity.signing`, `tcc.grants`, `helper.install`, `protected.label_catalog` (`stage-platform/src/doctor.rs:565-600`); `bare.login_quorum` (`stage/src/commands/doctor.rs:872-878`); `sip.posture` in the daemon (`staged/src/ops/doctor.rs:662-666`) → §6.2 |
| Doctor read-only, safe `--fix`, redacted bundle, exit = highest precedence | `DoctorReport::exit_code` `core/doctor.rs:227-240`; `safe_user_scope_fixes` `evidence_ops.rs:2377`; bundle `:2431`, `write_diagnostic_archive` `evidence_archive.rs:2987`, log tail `:2571` | `--fix` unlocked (§0.2); `not_checked`-only runs read as healthy (§6.3) |
| Health snapshot, structured rotated logs, metrics, local-only | `health.rs:1-120`; `daemon_log.rs:21-210` (10 MiB × 5); `metrics.rs:1-235`; `logs.rs`; no network listener | Health lacks viewer sub-object fields in Area 09 §4.10 (`reconnects`, `capture_ok`) → §7.2; `error_class` label (§7.3); logs `--follow` deferred (§0.5) |
| Shared redactor at capture/write/export/import/doctor | `Redactor` `redact.rs:81-1330`; rules v8 `:23`; engine scrubs errors/events `engine.rs:467-520,654-710`; daemon log scrubs at write `daemon_log.rs:108` | Boundary inventory + enforcement test that no writer bypasses it (§5.1–5.2); run log tails written to `logs/` pass the redactor before sealing (verify `engine.rs` capture path in slice S5) |
| Visual excluded by default | `include_visual:false` default `evidence_archive.rs:122`; doctor excludes in `doctor_bundle_entries` | Binary/unknown-type artifact classification (§5.4) |
| Per-run fingerprints (Area 09 §4.4/§4.5) | `Provenance` `evidence_v2.rs:586-640` (stage, lockfile, plan, test hashes); `EvidenceFingerprint` `:672-702`; built in `engine.rs:5960-6000` | **Missing**: app block (`executable_sha256`, `bundle_id`, version, `source_commit/dirty`), SIP start/end + `changed_mid_run` + `raw_status_sha256`, `bare_opt_in_acknowledged`, `profile_canonical_sha256`, `login_safe_profile_hash`, `protected_label_set_version`, shadow `consent_sha256`; and **`harness.evidence_input_changed`, `harness.app_changed_mid_run`, `host.sip_posture_changed` are catalog-only** (defined `error.rs:392,409,410`, never emitted: no non-test reference outside `error.rs`) → §3 |
| Atomic seal / crash recovery | `write_atomic` `evidence_v2.rs:1238`; seal; `recover_staging` `:2980` called at `engine.rs:5122`; durable seam `durable.rs` | `recover_staging` swallows `read_dir` entry errors (`filter_map(Result::ok)`, `evidence_v2.rs:2992-2995`) and follows symlinks via `path.is_dir()` → §4.6; no disk-full emergency record (§2.6) |
| Tests | `tests/evidence_v2_contract.rs`, `evidence_ops_contract.rs`, `evidence_scale_contract.rs`, `events_v2_contract.rs`, `redaction_corpus.rs`, `engine_contract.rs` matrix | §9 adversarial corpus; slices §10 |

Not gaps (shipped, frozen): v2 bundle layout and schema; `integrity.json`; deterministic tar.gz;
rules-version policy; events v2 (monotonic seq, torn-line recovery, rotation, subscriptions);
`pins.json`/tombstones; pending-cleanup; doctor envelope and exit mapping.

## 2. Evidence bundle schema and versioning

### 2.1 Layout and files
The layout is Area 09 §4.1–4.2 unchanged (`runs/<mode>/<run_id>/`, `run.json`, `verdict.json`,
`provenance.json`, `fingerprint.json`, `cleanup.json`, `capture.json`, `artifacts/manifest.json`,
`measurements.json`, `events.ndjson`, `logs/`, `import.json`, `integrity.json`). Constants:
`EVIDENCE_SCHEMA_VERSION = 2`, kinds `EVIDENCE_KIND_*` (`evidence_v2.rs:23-33`).

### 2.2 Versioning rules
- Within major 2: fields are additive; readers MUST ignore unknown fields; writers MUST NOT remove
  or retype a field. A bundle with `schema_version > 2` or a different `kind` than its file's role
  → `harness.evidence_schema_invalid` (`details.reason:"unsupported_major"|"kind_mismatch"`).
- A missing optional new field (§3) reads as absent; consumers MUST NOT treat absent as "same",
  "unchanged" or "ok".
- A new major is a new directory generation only if v2 readers cannot skip it; v2 readers MUST
  skip unknown *directories* under `runs/` and unknown *files* at the root, never fail the list.
- Legacy v1 (`runs/<stamp>-<name>/`, `shadow/…`, `composite-*.json`) stays read-only: no code path
  may open a legacy path for writing outside an explicit `prune --kind legacy`
  (`evidence_ops.rs:2005-2013`).
- `integrity.json` covers every file except itself (`IntegrityManifest`, `evidence_v2.rs:1138`).
  **Gap (not shipped):** `verify_bundle` rejects symlinks and non-regular files
  (`evidence_v2.rs:2255-2262`) but has **no `nlink` check**; hard-link rejection is added in S3.
  `verify` MUST reject: missing, extra, size/hash mismatch, symlink, hard link count > 1 on a
  regular file, non-regular file, path escaping the bundle, duplicate manifest path, duplicate
  artifact/measurement id, schema major mismatch, unreadable file (never "skipped").
- **Verify cache (frozen).** `verify_bundle` memoizes a success under
  `(bundle path, integrity.json hash, bundle_metadata_fingerprint)` (`evidence_v2.rs:2218-2228`;
  the fingerprint covers size/mtime/ctime of the bundle's files). Contract: the cache may only make
  a repeated verify *cheaper*, never *more permissive*: a changed size, mtime or ctime of any file
  or of the directory is a miss; it is process-local, bounded, never persisted, and never consulted
  by `list --verify`, `doctor --deep` or `verify --rehash`, which always rehash.

### 2.3 Size bounds
- Any JSON the readers parse is bounded: `EXPORT_MAX_JSON_BYTES = 8 MiB` (`evidence_archive.rs:27`)
  applies to **query** reads too (today only export/import bound it; add the same bound to
  `show`/`verify`/list light reads). Over the bound → `harness.evidence_schema_invalid`
  (`reason:"json_too_large"`), never a partial parse and never an OOM.
- NDJSON line bound `NDJSON_MAX_LINE_BYTES = 4 MiB` (`:68`); tail reads bounded by
  `NDJSON_TAIL_MAX_BYTES` (`evidence_ops.rs:2566`).

### 2.4 Query surface semantics (list/show/verify/artifacts/measurements)
- **Order.** Newest first by `(created_at_unix desc, id desc)`; the key is derived once in one
  function and used by v2, legacy and composites alike (today v2 sorts by `run_id`, legacy by
  stamp: `evidence_v2.rs:2636` vs `evidence_ops.rs:231-275`). Cursor = existing opaque
  `(stamp,id)` token (`encode_cursor`, `evidence_ops.rs:215`); an undecodable or foreign cursor
  → `request.invalid` (`reason:"bad_cursor"`), never "start from the top".
- **List never certifies.** Per entry: `integrity:"not_checked"` and `verified:false` unless
  `--verify` was requested, in which case each entry is fully verified and gets
  `integrity:"verified"|"invalid"` with `error` filled. A bundle that fails even the light read
  is listed as `{state:"invalid", result:null, error}`; it is **counted** in the page's
  `invalid_count` and never dropped, never a crash, never `result:"pass"`.
- `result` is `null` (not `"unknown"`, not `"pass"`) whenever the verdict could not be read.
- **show** fully verifies before returning any section except `summary`; a failed verify returns
  the structured error with `evidence.bundle_id`, and `show --section summary` of an invalid
  bundle returns the invalid light summary, exit non-zero.
- **verify** is the only operation allowed to return `ok:true, integrity:"verified"`.
- **artifacts `--verify`** and **measurements** follow the same rules; a measurement with
  `quality:"not_measured"` MUST have `value:null` + `not_measured_reason`
  (`MeasurementsDocument::validate`, `evidence_v2.rs:1062`) and is never summed, averaged or
  counted as passing.
- Reads never mutate: no `.trash`, no staging, no marker writes from list/show/verify
  (`lightweight_read_count` seam, `evidence_v2.rs:38-55`, is the test hook).

### 2.5 Atomic seal (frozen, restated as invariants)
1. Nothing is visible under `runs/` until `integrity.json` is written and the directory fsynced
   (`evidence_v2.rs:1238-1316`).
2. Publish is one `rename(staging/<id>, runs/<mode>/<id>)`; the destination MUST NOT exist
   (`renameat`-style no-replace or pre-check **inside the evidence lock**, §0.2); a collision is
   `host.evidence_write_failed` (`reason:"destination_exists"`), never an overwrite.
3. A published bundle's files are read-only (0400) and dirs 0500 where the OS allows
   (`mark_read_only_tree`); doctor flags writable files (`evidence.permissions`).

### 2.6 Disk-full and I/O failure during a bundle
- Preflight `host.disk_pressure` before mutation (`stage-platform/src/disk.rs`, doctor
  `evidence.free_space` `doctor.rs:301-331`).
- A write failing with ENOSPC/`StorageFull` (mapped in `durable.rs:53-80`) or any I/O error while
  assembling/sealing: the **staging** directory is kept (never deleted by the failing writer),
  `host.evidence_write_failed` is returned with `details.reason:"disk_full"|"io_error"`, and the
  run result is `error` (or the already-known work result with a `host.evidence_write_failed`
  error appended). It is never `pass`, and `list` never shows the staging entry.
- **Emergency record.** If sealing fails, the engine writes ONE small fallback file
  `<state_root>/evidence-failures/<run_id>.json` (≤ 4 KiB: run_id, mode, work result, error code,
  reason, UTC time, no paths beyond `<ROOT>`-relative names, redacted) using the same atomic
  primitive with a reserved quota (`min(1 MiB, 1% of root)` held as a pre-created file removed
  to make room). If *that* fails too, the failure is only surfaced on stderr/exit code
  `host.evidence_write_failed`; there is no third fallback. Doctor reports any file in
  `evidence-failures/` as `evidence.integrity` **fail** until acknowledged by `--fix` moving it to
  `evidence-failures/acked/` (the `--fix` is safe: it moves, never deletes).

## 3. Provenance and per-run fingerprints

Additive fields (§0.7). All hashes SHA-256 lowercase hex; none contain paths, hostnames, account
names or raw tool output.

### 3.1 `provenance.json` additions
```json
"app": {"bundle_id": "…", "short_version": "…", "build_version": "…",
        "executable_sha256": "<hex>", "bundle_tree_sha256": null,
        "source_commit": "<sha>|null", "source_dirty": true|false|null,
        "observed": "measured|unprobed"},
"inputs_end": {"lockfile_sha256": "<hex>|null", "manifest_sha256": "<hex>",
               "app_executable_sha256": "<hex>|null"}
```
- `app` is present for every run that launches an app; for shell-only runs it is
  `{"observed":"unprobed"}` (never an empty object, never invented zeros).
- `inputs_end` is hashed again at finalize. **Mismatch rules (emitted today nowhere):**
  `manifest_sha256`/`lockfile_sha256` differ from `provenance` start values →
  `harness.evidence_input_changed` (run result `error`, `details.reason:"lockfile"|"manifest"`);
  `executable_sha256` differs → `harness.app_changed_mid_run`. A re-hash that **cannot be
  performed** (file unreadable/removed) is the same error with `reason:"unverifiable"`, never a
  silent "unchanged".
- `source_dirty:null` = not determined (not `false`).
- `arg_hash` is SHA-256 over the length-prefixed argv; `env_names` already names only
  (`engine.rs:5960-5981`). Env *values* never enter any evidence file (corpus #1–#4).

### 3.2 `fingerprint.json` additions (inside `extensions`)
```json
"sip_observed": {"start": {"posture": "…", "raw_status_sha256": "<hex>"},
                 "end":   {"posture": "…", "raw_status_sha256": "<hex>"},
                 "changed_mid_run": true|false|null},
"bare": {"opt_in_acknowledged": true|false|null, "login_safe_profile_hash": "<hex>|null",
         "protected_label_set_version": 1|null},
"profile_canonical_sha256": "<hex>|null"
```
- `Observation<SipPosture>` (existing `extensions.sip`, `evidence_v2.rs:681-684`) stays and is the
  *start* observation; `sip_observed.end` is a second probe at finalize. An unprobed end is
  `changed_mid_run:null` and, **for Bare mode only**, is the error `host.sip_posture_changed`
  (`reason:"end_unprobed"`) because Bare's safety claim depends on it. For Shadow/Twin an unprobed
  end is recorded as `null` + a `degraded[]` entry.
- `changed_mid_run:true` → error `host.sip_posture_changed` (exit 6), result `error`, cleanup
  proceeds. `raw_status_sha256` hashes the normalized probe output (Area 09 §4.5: raw SIP status
  probe output is never stored).
- `host_key` stays an opaque locally generated id (`stage-macos/src/probe.rs:305`); it is a
  **local-only** field. Exports replace `extensions.host_key` in `fingerprint.json` with
  `{"state":"unprobed"}` (an exported bundle has no installation id, and an importer never reads a
  placeholder back as an observation), **and** register the real value as an extra redaction
  literal (so it is scrubbed wherever else it appears) and as a verifier needle of class
  `host_key` (§5.3). The replacement happens in the single export transform both passes of the
  two-pass export run, so the measured hash and the written bytes agree. An `observed` host key
  without a string value, or an unknown observation state, fails the export
  (`harness.evidence_schema_invalid`, including an empty or whitespace-only observed value): an
  unknown shape is never exported as "no host key". Doctor bundles (§6.4) never carry
  `fingerprint.json` or raw bundle files; they hold only `doctor.json`, `manifest.json`,
  `redaction.json`, a bounded redacted log tail, and `evidence-state.json` counts. If a caller
  supplies a `host_key` needle when producing a doctor bundle, the §5.3 leak gate checks for it as
  well.
- Shadow consent: `consent_present`, `consent_chars_bucket`, `consent_sha256` salted with
  `run_id`; never the prose (Area 09 §4.5, Decision 2). The Twin v2 bundle has none of these.
- Fingerprint equality across modes is *not* required; structure and file names are.

### 3.3 Determinism
Two runs of the same plan on the same host differ only in: `run_id`, timestamps, measurements,
`host_key`-class fields. `mode_metadata` MUST equal `meta/environment.json` (Area 09 §7).

## 4. Retention, pruning, pins and recovery

### 4.1 Policy (frozen)
`keep_completed=30`, `keep_failed=10` (failed = `fail|error|incomplete|timeout|cancelled|not_run`
with errors), `max_age=30 d`, `max_bytes=2 GiB`, doctor bundles 10, staging grace 24 h
(`evidence_ops.rs:24-29`). Config keys under `[evidence.retention]` are validated at load
(`config.invalid_toml` outside range, zero values refused: a limit of 0 would prune everything).
CLI overrides (`--keep`, `--older-than`, `--max-bytes`) apply to that invocation only.

### 4.2 Protection set (never pruned, evaluated inside the lock)
1. Pinned and unexpired (`pins.json`).
2. Referenced by a **retained** composite (`composite_references_excluding`, `:1604`).
3. Has a `pending-cleanup/<run_id>.json` marker.
4. Is under `staging/` with a live heartbeat/owner, or younger than the grace period.
5. **Fail closed:** if `pins.json`, `pending-cleanup/` or any composite cannot be read or parsed,
   prune refuses with `host.io_error` (`reason:"protection_set_unreadable"`) and removes nothing.
   A corrupt `pins.json` is never treated as "no pins". (`load_pins` already errors on parse
   failure, `evidence_ops.rs:1386`; the contract adds a corpus case and the marker-dir case.)
6. `--force` (explicit, CLI only, not RPC/MCP) may override only (3), and only for a run whose
   marker the doctor already reports; it is recorded in the tombstone (`forced:true`).

### 4.3 Selection and dry-run equality
Selection is a pure function of `(candidate set, policy, protection set, now)`. `--dry-run` and
apply MUST run the same function; apply additionally re-evaluates (2)–(4) per candidate
*immediately before* the trash rename, inside the lock, and a candidate that became protected is
skipped with `reason:"protected_since_selection"` (appears in `skipped`). Therefore dry-run ==
apply is guaranteed for a quiescent root and degrades only by *skipping more*, never by deleting
more. The result JSON carries `selection_hash` (SHA-256 of the sorted `(id,kind,bytes,reason)`
list) so a caller can assert equality.

### 4.4 Locking and concurrency
- **Lock order (global, acyclic):** stage lock / lease → journal → **evidence** → events. Code
  holding the evidence lock MUST NOT acquire a lock earlier in the order and MUST NOT wait on the
  daemon's inner mutex, a stage/workspace lock, the journal, or an RPC reply. Emitting events
  (`prune_evidence_shared` emits *after* the deletes, `evidence_ops.rs:2275-2332`) happens
  **after the evidence lock is released**; the event is derived from the returned result, so the
  tombstone (written under the lock) is the durable record and the event is the notification.
  A failure to emit leaves bundles deleted: the result carries `event_emitted:false` +
  `host.evidence_write_failed` (corpus #62), never silently "success".
- Every mutation in §0.2 holds `<root>/.evidence.lock` (exclusive). Pin RMW
  (`load_pins`→`write_pins`) and `append_tombstone` (a whole-file read+rewrite with no lock today,
  `evidence_ops.rs:1901-1918`: the same race as pins) are inside it. `tombstones.jsonl` becomes
  append-only (`O_APPEND`, one `write` per line, no rewrite).
- **Hold only for the intent+rename step.** Prune per entry: take lock → re-check protection →
  append intent → `rename` into `.trash` → release. Recursive deletion of `.trash/*` and the
  completion line happen **outside** the lock (the completion line takes it briefly).
  `import` publish and normal bundle publish hold the lock only for the **rename** (and its
  collision check), not for streaming/hashing.
- **Bounded wait via `store::lock_exclusive_timeout(path, budget)`** (new): loops
  `try_lock_exclusive` with 10 ms back-off up to `budget`, returns `Ok(None)` on expiry. No
  blocking `lock_exclusive` on the evidence lock anywhere. Budgets: operator mutations (pin,
  prune, `--fix`) 2 s → `daemon.busy` (retryable); a run's seal/publish 5 s → `host.evidence_write_
  failed` (`reason:"lock_timeout"`), keeping staging.
- Lock file is `0600`, created through the private-dir helpers; a lock path that is a symlink or
  non-regular → `host.io_error` (`reason:"unsafe_lock"`) (`open_lock_file` MUST `lstat` first;
  corpus #63). The same refusal applies to `pins.json`, `tombstones.jsonl`, `.trash` and
  `pending-cleanup/` being symlinks (§4.5, corpus #61, #63).
- A stale lock (holder dead) is not a state: flock releases on process death. No lock-file
  deletion by any code path.

### 4.5 Trash and crash safety
**No-follow rule (all control paths).** Before reading, listing, deleting or writing any of
`.trash`, `.trash-orphans`, `doctor-bundles/`, `staging/` (root directory itself), `pins.json`,
`tombstones.jsonl`, `pending-cleanup/`, `evidence-failures/`, `.evidence.lock`, the code `lstat`s
it: a symlink (including a dangling symlink), or an entry of the wrong type, is `host.io_error`
(`reason:"unsafe_control_path"`) and **nothing under it is read or deleted**. `clean_trash`
(`evidence_ops.rs:1921-1955`) today does `read_dir(root/.trash)` and `remove_dir_all` on each entry
with no lstat, so a `.trash -> /some/dir` symlink makes `doctor --fix` and prune delete the
contents of an arbitrary directory; the entries are also removed via
`store::remove_dir_all_if_exists` (`store.rs:1298-1302`), which calls `make_tree_writable` (chmod)
on the target first. Likewise `prune_doctor_bundles` (`evidence_ops.rs:2335,2407`) calls `read_dir`
on `doctor-bundles/` without an `lstat` check on the root directory, and `recover_staging`
(`evidence_v2.rs:2986`) calls `read_dir` on `staging/` without an `lstat` check on the root
directory. Fix (S1): `lstat` `.trash`, `doctor-bundles/`, `staging/`, `tombstones.jsonl`, and
`pending-cleanup/` before `NotFound` or `ensure_private_dir`; for `.trash`, validate **every**
entry before deleting any; one symlink entry refuses the whole cleanup (`unsafe_control_path`, the
entry stays in place, nothing is deleted, nothing is chmodded). A race between the `lstat` pass and
the delete needs a same-uid attacker inside the 0700 root; the `openat`-relative delete that would
close it is a recorded follow-up (R11), not a #11 blocker.
Prune sequence per entry, inside the lock (intent+rename only; deletion outside, §4.4): (1) append the tombstone **intent** line
`{type:"evidence.pruning", id, kind, bytes, reason, ts}` to `tombstones.jsonl` (fsync);
(2) `rename` to `.trash/<kind>-<id>`; (3) recursive delete; (4) append the completion line
`evidence.pruned`. On startup/`--fix`: any `.trash` entry is deleted **only if** a matching intent
line exists; an entry with no intent line is moved to `.trash-orphans/` and reported by doctor
(`evidence.cleanup` warn) rather than deleted — it was not created by prune. An intent line with
no `.trash` entry and no live bundle = completed (no action); an intent line whose bundle still
exists in `runs/` = the rename never happened (no action, entry stays listed). `safe_user_scope_
fixes` (`evidence_ops.rs:2377`) MUST follow this rule instead of deleting `.trash` blindly.
Event floor: after a non-dry-run prune the page's `retained_from_seq` is returned and never
decreases across calls (`events_v2.rs` already enforces monotonic floor; the corpus pins it).

### 4.6 Staging recovery
- **Root check.** `recover_staging` MUST `lstat` the `staging/` root directory itself before
  `read_dir` (`evidence_v2.rs:2986`). If `staging/` is a symlink (including a dangling symlink) or
  not a directory, return `host.io_error` (`reason:"unsafe_control_path"`) without reading or
  modifying anything under it.
- Entries are enumerated with `symlink_metadata`; a symlink, non-directory, or entry whose
  `read_dir` item errors is **reported** (`RecoveredStaging.skipped` with reason) and never
  followed or silently dropped (today `filter_map(Result::ok)` + `is_dir()` do both,
  `evidence_v2.rs:2992-2995`).
- **Sibling `.owner` files.** `staging/<run_id>.owner` files sit beside the staging dirs, so
  `recover_staging` MUST recognize `*.owner` entries: `lstat` them (refuse symlinks or non-regular
  files as `skipped:{reason:"symlink"|"not_file"}`), never report valid regular `.owner` files as
  `not_dir`, and unlink the matching `<run_id>.owner` file on successful seal or recovery.
- **Owner check (specified; today there is none).** The only staleness test shipped is age
  (`recover_one_staging_inner`, `evidence_v2.rs:2731-2737`), and an unreadable mtime defaults to
  `0` (`file_mtime_unix`, `:2681-2687`), so a staging dir of *unknown* age is sealed `incomplete`.
  New: `BundleWriter::create` writes an owner record **beside** the staging dir, at
  `staging/<run_id>.owner` (atomic, 0600, never inside the bundle so it cannot enter
  `integrity.json`): `{pid, start_identity, boot_id, created_at}` where `start_identity` is
  `ProcessProbe::start_identity(pid)` (`stage-engine/src/platform.rs:226,356`). Because
  `stage-core` has no OS process probe, callers inject a tri-state liveness probe
  `Fn(pid, start_identity, boot_id) -> OwnerLiveness` where
  `enum OwnerLiveness { Alive(start_identity), Dead, Unknown }`: a `boot_id` mismatch yields
  `Dead`, a confirmed absent process yields `Dead`, a live process with matching identity yields
  `Alive`, and an unreadable/inconclusive probe yields `Unknown` (never conflating dead PIDs with
  unknown liveness). Recovery decision, in order: (1) owner record readable and probe returns
  `Alive(start_identity)` matching the record → **live, untouched**, whatever the age; (2) owner
  record unreadable/absent, or probe returns `Unknown` → **unknown owner: never recovered**,
  reported as `skipped:{reason:"owner_unknown"}` and doctor `evidence.staging` **warn**; (3) probe
  returns `Dead` (including PID reuse where live identity differs from the record, or `boot_id`
  mismatch) and `now ≥ created_at + grace` where `created_at` came from `run.json` or the owner
  record → recover and unlink `<run_id>.owner`; (4) any age that cannot be established from those
  two sources (mtime fallback is removed) → `owner_unknown`, not recovered. Unknown never becomes
  "stale".
- **Symlinked staging dir is never written through.** `run.json` today is written into the
  symlink's *target* (`evidence_v2.rs:2850-2856`) before `mark_read_only_tree` refuses it. New
  order: `symlink_metadata` first; a symlink, non-directory or foreign-owner entry returns
  `skipped:{reason:"symlink"|"not_dir"|"foreign_owner"}` **before any open/write/rename**.
- Live owner untouched; stale → sealed as `incomplete` with the `recovery` block (existing
  behaviour, `recover_one_staging`, `:2695`). Recovery runs inside the evidence lock and is
  idempotent (second run recovers nothing, creates nothing).
- Unrecoverable staging (unreadable `run.json`) is kept in place and surfaced by doctor
  `evidence.staging` **fail**; never deleted, never listed.

## 5. Redaction and privacy guarantees

### 5.1 Guarantee
No personal identifier, secret, hostname or user path leaves the machine, or is persisted in
shareable form, unredacted. Concretely, for **every boundary** below, the output MUST contain none
of: the console/stage account names; any home path; the machine hostname, `.local` names, private
and tailnet IPs; email addresses; `host_key` and other local installation ids; any configured known
secret (literal, per line for multi-line); values in env/args (names only); Stage account password;
consent prose; `secret_file` contents. The rules, classes and residuals are those of
`redaction-contract.md` (rules v8) and are **not** restated or weakened here.

| Boundary | Where | Mechanism today | Added by this contract |
|---|---|---|---|
| capture/write: engine errors, events, run record text | `engine.rs:467-520,654-710` | `Redactor` before append | enforcement test (§5.2) |
| capture/write: run logs, stdout/stderr tails into `logs/` | engine capture path (verify exact site in slice S5) | `read_file_limited` + redact | logs MUST be redacted **before** hashing into `integrity.json`; a log that fails redaction is dropped with a `capture.json` `failed` entry (`reason:"redaction_failed"`), never stored raw |
| daemon log, health, metrics, API responses | `daemon_log.rs:108`; `health.rs` `redact_response_value`; `logs.rs` | write-time redact | metrics snapshot goes through `redact_response_value` too (today labels are closed sets; belt and braces) |
| events | `events_v2.rs:615` `scrub_event`, scrub before lock | write-time | unchanged |
| export | `evidence_archive.rs:1537-2068` | streaming redact, rules report | second leak gate (§5.3); `host_key`→`{"state":"unprobed"}` (and scrubbed from non-fingerprint text entries) |
| import | `:2543-2776` | re-run current rules whatever the bundle's rules version | second leak gate; rejects bundle whose `import.json`/`trust` claims are present in the archive (an archive may not pre-declare trust) |
| doctor bundle | `evidence_ops.rs:2431`, `evidence_archive.rs:2987` | redacted tails, no visuals | second leak gate; no raw logs beyond the bounded tail |

### 5.2 One redactor, no bypass
`Redactor` construction without HOME/account coverage is refused (`8f9c5ff`). A **source-grep
test** (`evidence_corpus.rs`, name `*_no_unredacted_writer`) asserts that every `fs::write`/
`write_atomic`/`File::create` call site under `stage-platform/src/{evidence_*,daemon_log,
events_v2}.rs` and `stage-engine/src/engine.rs` that writes text/JSON derived from non-literal
input is reached through a function taking a `&Redactor` (allowlist file maintained next to the
test). Reason: the "shared redactor at every boundary" requirement is otherwise only a review
convention.

### 5.3 Second leak gate (verifier)
**What is scanned.** Exports and diagnostics are gzip, so the gate runs *before* compression, at
the single place every byte and name passes: for exports `write_export_plan`
(`evidence_archive.rs:2001-2068`: tar header names, `Generated` bytes, and each `Stream` through a
scanning `Write` wrapper that sits between the redacting writers and the encoder); for diagnostics
`write_diagnostic_entries` (`:2867`); for import, each member's uncompressed bytes after the
re-redaction pass and each member name. The scanned unit is therefore (a) **every tar member name**
and (b) **each entry's uncompressed payload**, never the compressed file. Chunked scanning keeps an overlap carry of at least
`max(max_encoded_literal_len - 1, max_word_len + 1)` bytes between chunks (carry state is
O(encoded needle), reset per entry), where `max_encoded_literal_len` measures the longest *encoded*
representation of any literal needle (UTF-8, UTF-16LE/BE = 2× UTF-16 code units, percent-encoding
up to 3× UTF-8 bytes, `\uXXXX` up to 6× UTF-16 code units), never just raw UTF-8 byte length.

**Needle set** (`Redactor::find_leak(bytes) -> Option<LeakClass>` + `extra_literals`):
| Class | Needles | Match |
|---|---|---|
| `known_secret` | `known_secrets` (per line) | literal, case-sensitive |
| `home_path` | `home_paths` | literal, case-sensitive |
| `account` | `users` (console, stage, names derived from home paths) | word-bounded, ASCII-case-insensitive — the redactor's own `replace_word` rule (`redact.rs:385-420`, applied `:1158`), implemented independently **on bytes** so binary entries need no UTF-8 decode; bytes ≥ 0x80 count as non-word (the gate errs towards reporting); matches touching the end of a non-final chunk are deferred until the next chunk (or EOF) so the right-hand boundary byte is known (`" local-user" \| " "` matches, `" local-user" \| "s"` does not), and matches wholly before the carry end were already judged on the previous chunk so the result never depends on chunk geometry |
| `hostname` | `hosts` (`with_hostnames`) | word-bounded, ASCII-case-insensitive (`:1135`) |
| `host_key` | the bundle's `fingerprint.extensions.host_key.value` (extra literal, §3.2; never fed into `with_known_secrets`) | literal |
`literal_needles()` (`redact.rs:962-968`) covers only the first two classes and is **not** the
verifier's input; the leak gate measures encoded lengths across the whole set. Each of the four
encodings below is applied to the literal classes: UTF-8, UTF-16LE/BE, percent-encoded (both
RFC-3986 unreserved-preserving and full percent-encoding, case-insensitive hex), and
backslash-`u`-escaped (`\uXXXX`, case-insensitive hex). A hit → `harness.evidence_redaction_failed`
(`details.reason:"canary_detected"`,
`details.class` = the class above, `details.entry` = the archive member's *sanitized* name,
**never the needle and never the matching text**; a leak found in a member *name* reports
`entry:"<member-name>"`). The output is removed (never published) and nothing is imported.
Transformed secrets beyond these encodings remain residual 2 of the redaction contract. The
verifier adds no rewrite: it only fails.

### 5.4 Artifact and visual classes
Every artifact has `privacy_class` ∈ `text-redacted | local-restricted | sensitive-visual |
binary-unscanned`. Unknown/absent class = `binary-unscanned`. Exports and doctor bundles include
only `text-redacted` unless a flag opts in; `sensitive-visual` needs `--include-visual`;
`binary-unscanned` needs `--include-artifacts` **and** is listed in the export report with
`scanned:false` (residual 6). `local-restricted` is never exported. File type is decided by magic
number + extension; a `.txt` that is not valid UTF-8 is `binary-unscanned`.

### 5.5 Permissions
Root, bundles, state dirs `0700`; files `0600` (bundles `0400` after seal). `audit_evidence_tree`
(`evidence_ops.rs:2854`) reports laxer modes (fail), group/world-readable bundles included.

## 6. Doctor and diagnostics bundle

### 6.1 Check inventory (ids, frozen unless noted)
Config/stagefile `config.stagefile`; daemon `daemon.socket`, `daemon.health`, `daemon.logs`,
`daemon.events`; `lease.state`; `stages`; `locks.state`; `recovery.state`; `journal.state`;
evidence `evidence.{inventory,integrity,permissions,free_space,staging,cleanup}`;
events `events.{parse,retention}`; `runs.recent_failed`; mode `modes.probe`, `mode.capabilities`,
`modes.contract`, `sip.posture`, `bare.sip_posture`, `bare.login_quorum`; installer trust;
contract catalogs `contract.error_catalog`, `contract.capability_catalog`. **New:**
`evidence.failures` (§2.6), `evidence.lock` (lock file safe/regular, not stuck: try_lock succeeds
within 100 ms, else warn `daemon.busy` details).

### 6.2 Probe seam (decision §0.6)
```rust
pub trait HostProbes: Send + Sync {
    fn restore_guard(&self) -> ProbeOutcome<GuardState>;
    fn display(&self) -> ProbeOutcome<DisplayFacts>;
    fn signing_identity(&self) -> ProbeOutcome<SigningFacts>;
    fn tcc_grants(&self) -> ProbeOutcome<TccFacts>;
    fn helper_install(&self) -> ProbeOutcome<HelperFacts>;
    fn protected_catalog(&self) -> ProbeOutcome<CatalogFacts>;
    fn login_quorum(&self) -> ProbeOutcome<QuorumFacts>;
    fn sip(&self) -> ProbeOutcome<SipPosture>;
}
enum ProbeOutcome<T> { Observed(T), NotAvailable(reason), Failed(StageError) }
```
Mapping to status is total and tested: `Observed` + valid → `pass`; `Observed` + invalid → `fail`
with the Area 01 code (`capability.*`, `policy.*`, `host.helper_unavailable`); `NotAvailable`
(no backend, `--offline`, not that mode) → `not_checked`; `Failed` → `fail` (a probe that errored
is **never** `not_checked` and never `pass`). The Linux fake implements all three outcomes. The
`stage-macos` implementation is `lab-only`. The CLI and the daemon use the same builder
(`stage-platform/src/doctor.rs`), so the two doctor paths cannot drift (today they duplicate
`sip.posture` logic: `commands/doctor.rs:822-850` vs `ops/doctor.rs:662-666`).

### 6.3 Status semantics and exit
- Statuses `pass|warn|fail|not_checked|not_run|not_applicable` (`core/doctor.rs:11-33`; the last
  is new). `not_run` = selected but did not execute (cancelled, timeout): it counts as incomplete.
  `not_checked` = applicable but nothing could observe it (no backend, `--offline`).
  `not_applicable` = the check does not apply to this selection and **does not count against
  coverage** (e.g. `bare.sip_posture` and `bare.login_quorum` when Bare is not the selected mode,
  which today are `not_checked` forever, `commands/doctor.rs:866-878`, so a Twin doctor could
  never exceed `partial`).
- Exit = exit code of the highest-precedence **failing** check (`core/doctor.rs:227`); warnings,
  `not_checked`, `not_run` never change exit alone. To avoid the false "all clear", the result
  carries `summary:{pass,warn,fail,not_checked,not_run,not_applicable}` and
  `coverage:"full"|"partial"|"none"`, computed over *applicable* checks only (evaluating `none`
  before `full` so `applicable == 0` yields `"none"`, never `"full"`): `none` = `applicable == 0`
  or **no** applicable check produced `pass|warn|fail`; `full` = every applicable check is
  `pass|warn|fail`; otherwise `partial`. CLI text prints `partial`/`none` on the first line;
  `--json` exposes it.
  **`coverage:"none"` is not a pass: it exits non-zero.** The exit is 6
  (`daemon.recovery_required`, `EnvironmentFailure`, `error.rs:373`) and the envelope carries a
  failure entry with `details.reason:"no_probes_ran"`.
  `partial` exits 0 with a `warnings[]` entry per `not_checked`/`not_run` check. A doctor that
  checked nothing must never look the same as a doctor that checked everything.
- Read-only by default. `--fix` (never over RPC/MCP default subset) may only: ensure the evidence
  root, apply §4.5 trash rules, remove *expired* pins, trim doctor bundles beyond 10, move
  acknowledged `evidence-failures` files, create `.evidence.lock`. Every path it touches obeys the
  §4.5 no-follow rule (a symlinked `.trash` makes `--fix` **fail**, never recurse). It MUST NOT touch SIP,
  sessions, accounts, helper, labels, bundles, or event logs. Each fix is lock-held and reported.

### 6.4 Diagnostics bundle (`doctor.stage-diag.tar.gz`)
Contents (frozen): `doctor.json`, `manifest.json` (sha256+size per entry), `redaction.json`
(`{rules_version, applied_at, counts_by_rule}`), bounded redacted log tail (≤ 50 lines ×
`NDJSON_TAIL_MAX_BYTES`). Added: `coverage` and `summary`; `evidence-state.json` (counts only:
runs by result and `invalid_count`, staging count, pending-cleanup count, bytes; no ids beyond
`run-…` which are not personal). Deterministic (sorted, mtime 0, `evidence_archive.rs:292-324`),
staged then atomic rename, `0600`, never overwrites a symlink target, passes §5.3. Excludes visual,
raw logs, env, configs with secret refs. `applied_at` is the deterministic timestamp
(`deterministic_evidence_timestamp`, `evidence_ops.rs:2412`), which **fails** (never returns 0) on
unreadable bundle metadata (shipped), and fails on an *empty* root only by returning a fixed epoch
constant, documented.

## 7. Events, health, metrics

### 7.1 Event stream (frozen, restated)
Global NDJSON at `<root>/events.jsonl` v2 (`events_v2.rs`): monotonic `seq` across rotation,
`retained_from_seq`, `events.cursor_expired` below the floor, torn trailing line preserved as
`events.corrupt-<ts>` plus `events.recovered`, redaction before the lock, at-least-once, consumers
dedupe on `seq`. Run-local `events.ndjson` has `run_seq` from 1. A failed mirror never fails a run
(`run.event_mirror_failed`). `daemon.event_log_unavailable` fails control mutations closed.

### 7.2 Health
`daemon.health` / `health.json` (written every cadence; stale after 2× cadence, `health.rs`).
Required fields beyond today's: `viewer:{wanted, connected, connected_since, reconnects,
capture_ok, last_error}` (Area 09 §4.10) — each `null` when unknown, **never** `false`/`0` for
unknown; `evidence:{runs, invalid, staging, pending_cleanup, bytes, scan_state:
"fresh"|"stale"|"failed"}`. A failed refresh persists an `unhealthy` record (shipped,
`health.rs:63-92`); a missing or stale health file is `not_checked`/`stale` in doctor, never `ok`
(shipped, `commands/doctor.rs:760-796`).

### 7.3 Metrics
Local only, no listener. Labels are closed enumerations: `kind`, `mode`, `result`, `error_class`,
`reason`∈ a fixed set; `normalize_label` already truncates to 32 `[a-z0-9_]` chars
(`metrics.rs:234`). Added counters: `stage.errors.by_class{error_class}` (from the Area 01
`ErrorClass` enum), `stage.evidence.invalid` (gauge), `stage.redaction.failures_total`,
`stage.evidence.write_failures_total{reason}`. `stage.events.append_errors_total` is a counter
(today a field named `*_total` in `MetricsGauges`, `metrics.rs:204-215`: rename the field to
`event_append_errors`; the metric name stays). An **unknown** gauge is omitted (as
`disk_free_bytes`, `metrics.rs:223`), never emitted as `0`. Run/test ids, stage names and paths
are never labels (test asserts the label key set).

### 7.4 Logs
`daemon.ndjson` 10 MiB × 5, redacted at write, `logs.tail` returns `redacted:true` (shipped).
`--follow` deferred (§0.5). `stage logs --run` reads run logs from the bundle (verified first).

## 8. Error codes and `details.reason`

No new codes. Mapping (exit from catalog `error.rs:387-412`):

| Situation | Code (class, exit) | `details.reason` |
|---|---|---|
| Unsupported/unknown schema, bad kind, JSON over bound, malformed JSON | `harness.evidence_schema_invalid` (harness, 5) | `unsupported_major`, `kind_mismatch`, `json_too_large`, `malformed` |
| Hash/size/missing/extra/symlink/hardlink/non-regular/traversal | `harness.evidence_integrity_failed` (5) | `hash_mismatch`, `size_mismatch`, `missing_file`, `extra_file`, `symlink`, `hardlink`, `non_regular`, `path_escape`, `duplicate_id`, `unreadable` |
| Lock/manifest/app changed mid-run | `harness.evidence_input_changed` (5) / `harness.app_changed_mid_run` (5) | `lockfile`, `manifest`, `unverifiable`, `executable` |
| SIP changed or unprobed in Bare | `host.sip_posture_changed` (6) | `changed`, `end_unprobed` |
| Redaction rule/engine failure, canary hit, pending cap exceeded | `harness.evidence_redaction_failed` (5) | `rule_failed`, `canary_detected`, `pending_cap_exceeded`, `carry_cap_exceeded` |
| Disk full / write / rename / lock timeout / destination exists | `host.evidence_write_failed` (6); preflight `host.disk_pressure` (6) | `disk_full`, `io_error`, `lock_timeout`, `destination_exists`, `rename_failed` |
| Unreadable protection set, unsafe lock, read I/O | `host.io_error` (6) | `protection_set_unreadable`, `unsafe_lock`, `read_failed` |
| Evidence mutation lock busy | `daemon.busy` (6, retryable) | `evidence_lock` |
| Bad query args/cursor/filter, unknown id | `request.invalid` (2) | `bad_cursor`, `bad_filter`, `not_found` |
| Event cursor below floor | `events.cursor_expired` (6) | `below_retained_floor` |
| Artifact budget | `evidence.artifact_budget_exceeded` (warning, 0) | `file_cap`, `bundle_cap`, `count_cap` |
| Import archive rejected | `harness.evidence_integrity_failed` / `…schema_invalid` | `path_traversal`, `symlink_entry`, `too_large`, `too_many_files`, `hash_mismatch`, `bad_manifest`, `pre_declared_trust`, `duplicate_entry`, `zip_bomb` |
| Doctor probe failed / unavailable | probe's own code / `not_checked` (no code) | n/a |
| Doctor checked nothing | `daemon.recovery_required` (6) | `no_probes_ran` |
| Unsafe control path (symlink/wrong type for `.trash`, `.trash-orphans`, `doctor-bundles/`, `staging/`, `pins.json`, `tombstones.jsonl`, lock, `pending-cleanup/`, `evidence-failures/`) | `host.io_error` (6) | `unsafe_control_path` (alias of `unsafe_lock` for the lock file) |
| Ambiguous id (matches legacy + v2, or two modes) | `request.invalid` (2) | `ambiguous` |
| Redaction failed on one captured file (dropped, entry in `capture.json`) | `harness.evidence_redaction_failed` (5) | `redaction_failed` |
| Prune skipped a candidate | (result entry, not an error) | `protected_since_selection`, `pending_cleanup`, `pinned`, `referenced`, `live_staging` |
| Staging recovery skipped an entry | (result entry, not an error) | `symlink`, `not_dir`, `foreign_owner`, `owner_unknown`, `read_failed` |
| Event emit failed after prune deleted bundles | `host.evidence_write_failed` (6) | `event_emit_failed` |

Rule: a code's class and exit never depend on `details.reason`; `reason` strings are a closed set
asserted by a test that greps every `"reason"` literal in the evidence crates against this table.

## 9. Adversarial corpus

`L` = Linux (temp dirs, in-process fakes, no cargo load beyond targeted tests); `lab-only` = lab
Mac. Every case asserts: expected code, **no partial publish**, **no raw secret in any file under
the temp root** (recursive canary scan), and — for the fault class — that the result is never
`pass`/`ok`/`clean`/`verified`/empty. "Fault" = unknown, unreadable or never-run.

Secrets and redaction (inputs)
1. `L` Env `API_TOKEN=cnry-AAA`, `X_PASSWORD=cnry-BBB` for a run: bundle files contain env **names**
   only (`provenance.invocation.env_names`); canary absent from the whole root and all exports.
2. `L` Secret in argv (`--password cnry-CCC`, `-pcnry-CCC`, `--header "Authorization: Bearer
   cnry-DDD"`): `arg_hash` present, no argv text; `capture/run.log` redacted; canary absent.
3. `L` App output prints `token=cnry-EEE`, a PEM block, an `eyJ…` JWT, `AKIA…` id, an
   `https://u:cnry-FFF@host/` URL: logs, events, tails, exports redacted; canary absent.
4. `L` Known secret from config (single and multi-line) appears in app output: literal match
   redacts every line; verifier §5.3 passes.
5. `L` Secret split across two stdout chunks at every byte offset (`cnry-` | `GGG`): streamed ==
   whole (`redaction_corpus.rs` sweep); no leak at any cut.
6. `L` Secret split across the 16 KB carry window with a `login-<16 KB token>` start (residual 7):
   documented residual, test asserts the *documented* behaviour (fail closed on pending cap
   exceeded, never pass-through) for tokens within `stream_max_pending_bytes`.
7. `L` Unicode bypass: NBSP/zero-width/fullwidth `ｔｏｋｅｎ＝cnry`, RTL override, combining marks in
   the key word, `token`: either redacted or the verifier §5.3 catches the **value** literal
   when it is a known secret; unknown-secret bypasses are residual 4 and recorded as corpus
   entries, not blockers.
8. `L` Encodings: known secret as UTF-16LE file, percent-encoded, `\uXXXX`-escaped, base64: first
   three caught by §5.3; base64 = residual 2 (asserted not caught, documented).
9. `L` Hostname/`.local`/private IP/email/`/Users/<name>` in an app log, in `run.json.name`, in
   an artifact file **name**, in a path inside a JSON string: replaced in export; path names
   sanitized (`sanitize_relative_path`, `evidence_archive.rs:727`).
10. `L` Account name appears *before* any home path in a streamed file: documented residual 1;
    export of a **seekable** bundle uses the two-pass discovered-name list (follow-up, case marked
    expected-fail until the follow-up lands; blocker bar says non-blocking).
11. `L` `host_key` and other installation ids in `fingerprint.json`: exported as `{"state":"unprobed"}`.
12. `L` Redactor construction with empty HOME/accounts: refused (`harness.evidence_redaction_
    failed`/`config`), never an identity-less redactor.
13. `L` Redaction rule engine error mid-stream (inject failing rule via the compiled-rules seam):
    export fails closed, output file absent, no partial `.tar.gz`.
14. `L` Pending text exceeds `stream_max_pending_bytes` (single 2 MiB line with an open quote):
    `reason:"pending_cap_exceeded"`, no output.
15. `L` Binary artifact (PNG magic, `.txt` that is invalid UTF-8): class `binary-unscanned`/
    `sensitive-visual`; excluded by default; included only with flags and reported `scanned:false`.
16. `L` Doctor bundle created with canary in config summary, log tail, check message, recent
    failed run: zero canary hits.

Bundles, partial writes, disk, symlinks, size
17. `L` Crash (fault seam, `durable.rs`) after every write boundary of seal (`write_atomic_inner`,
    `seal_inner`, `mark_read_only_tree_inner`, publish rename): no entry under `runs/`; staging
    recoverable as `incomplete`; `list` never shows it as valid; second recovery is a no-op.
    Plus the owner cases of #66 (unknown age/owner is never recovered) and #67 (symlinked staging).
18. `L` Truncated `verdict.json` (cut mid-JSON), zero-byte `integrity.json`, `run.json` of 9 MiB:
    list → `state:"invalid"`, `invalid_count` ≥ 1, `result:null`; show/verify →
    `harness.evidence_schema_invalid`; exit non-zero; nothing deleted.
19. `L` Flip one byte in `logs/…`, in `artifacts/x`, in `verdict.json`, in `integrity.json`:
    `verify` → `…integrity_failed` `hash_mismatch` for each; **`list` still reports
    `integrity:"not_checked"`** (never `verified`) — pins risk R2; `list --verify` → invalid.
20. `L` Extra file added to a sealed bundle; file removed; file replaced by symlink to `/etc/passwd`;
    hard link to an outside file; FIFO in `artifacts/`; directory named like a file:
    `verify` fails with the matching `reason`; export refuses; none followed or opened beyond
    `lstat`.
21. `L` `runs/<mode>/<id>` itself a symlink to a private dir with a valid bundle; `staging/<id>` a
    symlink: list skips it (shipped: `evidence_v2.rs:2620-2622`) **and** reports it in
    `invalid_count`/doctor; `recover_staging` reports it as skipped and does not follow it
    (§4.6, #67: no `run.json` written into the target; red until fixed).
22. `L` `runs/` contains a mode dir with a non-UTF-8 name, a dir named `..x`, a 255-char name, a
    `.hidden`: list neither panics nor includes them as runs; doctor `evidence.inventory` warns.
23. `L` Oversize: artifact over `DEFAULT_SINGLE_ARTIFACT_BYTES`, bundle over
    `DEFAULT_BUNDLE_ARTIFACT_BYTES`, > `DEFAULT_MAX_ARTIFACTS` files: warning
    `evidence.artifact_budget_exceeded` with truncation marker; required artifact over cap fails
    the attempt; bundle seals with `truncated:true` entries, never silently short.
24. `L` Log of 2 GiB sparse file: head+tail truncation with marker; memory bounded (RSS growth
    < 4× `STREAM_BLOCK_BYTES`-scale buffers asserted via the read-count seam).
25. `L` ENOSPC injected on: verdict write, integrity write, artifact copy, final rename: each →
    `host.evidence_write_failed` `disk_full`; staging kept; emergency record written (and, with
    that also failing, only the error surfaces); run result never `pass`; `evidence-failures/`
    makes doctor `evidence.integrity` fail.
26. `L` Disk-full while writing an **export**: partial `.tar.gz.tmp` removed, no target file,
    error `disk_full`.
27. `L` Disk-full during **import** publish: staging cleaned (`StagingCleanupGuard`,
    `evidence_archive.rs:2793`), no half bundle under `runs/`, source archive untouched.
28. `L` Clock goes backward / run ids collide (same second, same 8-hex): publish refuses
    overwrite (`destination_exists`), second run gets a fresh id or fails; existing bundle byte-
    identical afterwards.

Import and export
29. `L` Archive with `../../x`, absolute path, `a//b`, `.`, symlink entry, hardlink entry, device
    node, duplicate entry, uppercase/case-colliding names, NUL in name: rejected before any write
    (`path_traversal`/`symlink_entry`/`duplicate_entry`), root listing unchanged.
30. `L` Zip bomb: 1 KiB gzip → > `EXPORT_MAX_DECOMPRESSED_BYTES`; tar header declaring huge size
    with short body; `EXPORT_MAX_FILES+1` entries: rejected streaming, memory bounded.
31. `L` Manifest hash mismatch, manifest missing a file, file missing from manifest, rules-version
    lower/higher than current: hash mismatch rejected; any rules version re-redacted by **current**
    rules; imported bytes never equal the archive bytes for secret-bearing text.
32. `L` Archive pre-declares `trust:"local"` / contains `import.json` with fake provenance: rejected
    `pre_declared_trust`; import writes its own `import.json` with `trust:"imported"`.
33. `L` Imported run fed to composite certification: refused (`composite.rs:314-323`), **also
    when the path is a `verdict.json` file** (today `import.json` is checked only when the path
    is a directory, `composite.rs:313-318`: a file path skips it) and **when the shadow input is
    `--shadow` parsed raw** (`stage/src/main.rs:2228-2234`) — both red until S3; no flag
    changes that.
34. `L` Import the same archive twice, concurrently: exactly one new run id per call, no overwrite,
    no shared staging dir (`parse_import_run_id` attempt loop, `evidence_archive.rs:2199`).
35. `L` Export while a run is sealing: exports only sealed bundles; a bundle that appears
    mid-export is not half-included (reads `runs/` once under a consistent snapshot of the
    directory listing).
36. `L` Export determinism: two exports of the same bundle are byte-identical (sorted, mtime 0,
    no absolute paths); export with each opt-in toggled changes exactly the documented entries.

Concurrency and retention
37. `L` Prune and pin race: pin issued after prune's candidate selection and before its trash
    rename: with the lock the pinned run **survives** (red today, `evidence_ops.rs:1997-2045`).
38. `L` Two prunes concurrently: second gets `daemon.busy` or waits ≤ 2 s; no double deletion, no
    tombstone corruption, `tombstones.jsonl` lines all valid JSON.
39. `L` Prune concurrent with a run sealing a new bundle: new bundle is never a candidate (not in
    the candidate snapshot, or protected as younger than grace); no half-deleted bundle visible.
40. `L` Prune concurrent with import publish: imported bundle survives or is cleanly absent; never
    partial.
41. `L` Prune crash after tombstone intent but before rename; after rename before delete; after
    delete before completion: next prune/`--fix` reaches the §4.5 end state in each; `list` is
    never missing a bundle that still exists and never shows a trashed one.
42. `L` `.trash` entry with no intent line: moved to `.trash-orphans/`, doctor warn, not deleted.
43. `L` Corrupt `pins.json` / unreadable `pending-cleanup/` / composite with bad JSON: prune
    refuses (`protection_set_unreadable`), removes nothing. Same for dry-run (reports the error,
    not an empty plan).
44. `L` Pending-cleanup marker for run R and R matches age/byte limits: R skipped, listed in
    `skipped` with `reason:"pending_cleanup"`; `--force` is CLI-only and recorded.
45. `L` Dry-run vs apply on 100 and 1,000 synthetic runs: identical `selection_hash`; < 1 s / 5 s
    (Area 10 budget, `evidence_scale_contract.rs`); byte total never exceeds cap by more than one
    bundle.
46. `L` keep=0, age=0, bytes=0 in config: refused at load (`config.invalid_toml`); CLI `--keep 0`
    requires `--yes`-less explicit reason and still honours protections.
47. `L` Event archives pruned: `retained_from_seq` never decreases across prunes; a subscriber
    cursor below the floor gets `events.cursor_expired` with a fresh cursor.
48. `L` Torn trailing line in `events.jsonl`, 2 appenders racing, rotation mid-append: seq strictly
    monotonic and gap-free; torn bytes preserved in `events.corrupt-<ts>`.

Fault class (unknown must not become ok)
49. `L` `list` with the root unreadable (`EACCES`), missing, or a file: error / `evidence.inventory`
    fail; **never** `{runs:[],ok:true}`. A genuinely empty root returns an empty list with
    `invalid_count:0` and says `root:"present"`; a missing root says `root:"absent"`.
50. `L` `verify` of an id that matches nothing → `request.invalid not_found`; of an id that matches
    **two** bundles (legacy vs v2) → error `ambiguous`, never first-match.
51. `L` Metrics with an unknown `disk_free` (statvfs fails): gauge **omitted**, not `0`.
52. `L` Health file absent / stale / unparsable: doctor `daemon.health` is `not_checked`/`fail`/
    `fail`, never `pass`.
53. `L` Doctor with every probe `Failed` → statuses `fail` (not `not_checked`); with every probe
    `NotAvailable` (or zero applicable checks) → `coverage:"none"`, exit 6
    (`daemon.recovery_required`, `details.reason:"no_probes_ran"`); with one `not_run` (cancelled)
    → `coverage:"partial"`.
54. `L` Re-hash of app/lockfile at finalize fails (file deleted mid-run) → `harness.evidence_input_
    changed` `unverifiable`, run `error`, never `pass`.
55. `L` Bare run whose end SIP probe fails → `host.sip_posture_changed` `end_unprobed`; Twin run
    with the same failure → `degraded[]` entry, result unchanged.
56. `L` Zero tests selected → error, never `pass` (`RunSummary::from_tests`,
    `evidence_v2.rs:238`); `not_measured` measurement never counted as 0/passed.
57. `L` Tombstone append fails (disk full) after intent line: prune stops, reports
    `host.evidence_write_failed`, removes nothing further; summary lists exactly what was removed.
58. `lab-only` Real macOS: `doctor` probes produce `pass`/`fail` (not `not_checked`) for
    `guard.restore`, `display.probe`, `identity.signing`, `tcc.grants`, `helper.install`,
    `protected.label_catalog`, `bare.login_quorum`, `sip.posture`; unplug path (helper absent) →
    `fail host.helper_unavailable`.
59. `lab-only` Real Twin/Bare run on the lab Mac: bundle fingerprint has `sip_observed.start/end`,
    app hash block, `profile_canonical_sha256`; export/import roundtrip of that real bundle
    passes §5.3 with the real account name and `/Users/<stage-account>` as canaries.
60. `lab-only` Daemon killed mid-run: next `doctor`/status shows recovered `incomplete` bundle,
    `pending-cleanup` marker if applicable, `evidence.staging` clean, exit reflects cleanup
    failure (70) with the work result preserved.
61. `L` `.trash` is a symlink to a directory of canary files (and, separately, a symlink *entry*
    inside `.trash` to such a directory): `doctor --fix` and prune return `host.io_error`
    `unsafe_control_path`; every canary file still exists with unchanged mode and contents; the
    target's permissions were not changed (`make_tree_writable` not called on it).
62. `L` Prune deletes bundles, then the event emit fails (event log unavailable): bundles stay
    deleted, tombstone present, result carries `event_emitted:false` and
    `host.evidence_write_failed` `event_emit_failed`; never reported as clean success; evidence
    lock is not held while emitting (a second prune from another thread is not blocked).
63. `L` `pins.json`, `tombstones.jsonl`, `pending-cleanup/`, `evidence-failures/` and
    `.evidence.lock` each as a symlink (to a file/dir holding canaries): every mutation refuses with
    `unsafe_control_path`/`unsafe_lock`; nothing is written through the link; prune/pin refuse
    rather than treat the path as absent.
64. `L` Export where the account name appears only in a **tar member name** (an artifact file named
    `report-<account>.txt`, or a path component): rejected or sanitized; the gate (member-name
    scan) catches a name the sanitizer missed (inject via the path-map seam off) →
    `canary_detected` `entry:"<member-name>"`.
65. `L` Export of a bundle whose `fingerprint.json` holds `host_key` `HK-cnry-1234`: uncompressed
    `bundle/fingerprint.json` has `host_key.state == "unprobed"`; the literal `HK-cnry-1234` is absent from
    every uncompressed entry and name (scan by gunzip+untar in the test, **not** by grepping the
    gzip bytes); with the replacement disabled (fault seam off) the gate fails the export; account
    name, configured hostname, home path and known secret canaries each trip the gate the same way.
66. `L` Staging dir of unknown age (unreadable mtime) or with no/unreadable owner record: not
    recovered, `skipped owner_unknown`, doctor warn. Staging whose owner pid is alive with the same
    `start_identity` but older than grace: untouched. Owner dead + older than grace: recovered
    `incomplete`. Owner pid reused by another process (different `start_identity`): treated as dead.
67. `L` `staging/<id>` is a symlink to a directory containing `run.json`: `recover_staging` returns
    `skipped symlink`; the target's `run.json` is byte-identical afterwards and its mode
    unchanged; nothing renamed into `runs/`.
68. `L` A pin `reason` containing a canary secret/home path/consent-like prose, and Shadow consent
    prose (`shadow.rs:238`): never appears in `export`, `doctor --bundle`, `evidence list/show`
    output, events, or `tombstones.jsonl`; pin `reason` is redacted at write and capped (256 B).
69. `L` Doctor/export output when a configured hostname or the console account appears only inside
    a check `details` value or a log-tail line: replaced; verifier passes; with the redaction
    hook faked off the verifier fails the bundle.


## 10. Slice plan

Each slice is one reviewed commit series; tests listed are red first. Linux unless marked.

| # | Slice | Contents | Tests |
|---|---|---|---|
| S1 | Lock, no-follow, host_key + needles | `store::lock_exclusive_timeout`; `.evidence.lock` helper (lstat-checked, lock-order doc); wrap pin/unpin/tombstone append/prune intent+rename/`--fix`; **`.trash` no-follow refusal**; **`host_key` replacement + `find_leak` identity needles + scanning of uncompressed entries and member names in the export writer** | corpus 9, 11, 28, 37–38, 61, 63, 64, 65; `daemon.busy` mapping |
| S2 | Prune/trash/protection hardening | tombstone intent+completion (append-only), deletion outside the lock, `.trash-orphans`, fail-closed protection set, `selection_hash`, per-candidate re-check, `--force` marker rule, event emit after unlock | 39–47, 57, 62 |
| S3 | Staging recovery, verify, query | owner record + `recover_staging` no-follow/owner rules (sibling `.owner`, no mtime fallback), `nlink` check in `verify_bundle`, JSON size bound on query reads, `ambiguous` id, `invalid_count`, tri-state wire fields, unified sort key, import-gate fixes | 17–22, 33, 49–50, 66–67 |
| S4 | Provenance/fingerprint fields | `app`, `inputs_end`, `sip_observed`, `bare`, `profile_canonical_sha256`; emit `input_changed`/`app_changed_mid_run`/`sip_posture_changed`; Shadow consent digest | 54–55, schema compat tests; field population lab-only (#59) |
| S5 | Redaction enforcement, remaining boundaries | gate on import and the doctor bundle, source-grep no-bypass test, log redaction-before-hash, artifact classes/magic detection, pin `reason` and Shadow consent prose never reaching export/doctor | 1–8, 12–16, 31–32, 68–69 |
| S6 | Disk-full and emergency record | reserve file, `evidence-failures/`, doctor `evidence.failures`, `--fix` ack | 25–27 |
| S7 | Doctor probe seam + coverage | `HostProbes`, shared builder for CLI and daemon, `not_applicable`, `summary`/`coverage`, `none` exits non-zero | 53; real impl is lab-only (#58) |
| S8 | Observability polish | health `viewer`/`evidence` fields with null-for-unknown, `error_class` counters, gauge rename, label-set test, health/metrics through `redact_response_value` | 51–52 |
| S9 | Corpus consolidation | `evidence_corpus.rs` index test that every §9 `L` number exists; `reason` literal closure test (§8); docs link from Area 09 | all |
| Lab | Probes, real fingerprints, kill-mid-run | `stage-macos` `HostProbes` impl; lab acceptance #58–60 | lab-only |

Order: S1 → S2 → S3 are the correctness core (S1 now also carries the two live defects found in
review: the symlinked-`.trash` deletion and the shipped `host_key` export leak) and block
everything that mutates the root; S4–S8
are independent of each other after S1; S9 last. CI is the verification for macOS; no slice
requires the Mac except the lab row.

## 11. Open risks

R1. **Pattern-based redaction is not a proof.** The §5.3 verifier only catches *known* literals;
    unknown high-entropy secrets and transformed secrets stay residuals 2–5 of the redaction
    contract. Mitigation: visuals/binaries excluded by default, fail closed on caps.
R2. **`list` cannot detect a flipped byte** (light read, no hashing, `evidence_v2.rs:2500`). It is
    honest (`not_checked`), but a user who only runs `list` believes the bundle exists, not that
    it is intact. Mitigation: `list --verify`, doctor `--deep`, and daemon periodic deep scan
    (health `scan_state`); the cost is O(bytes).
R3. **The lock is advisory.** A foreign process (user shell `rm -rf`) can still violate every
    invariant; doctor detects (inventory/integrity) but cannot prevent.
R4. **Disk-full emergency record needs reserved space** that itself consumes disk; on tiny
    volumes the reserve may be the thing that runs out. Reserve is capped at 1 MiB / 1%.
R5. **macOS probes are lab-only until the seam implementation lands**; until then CLI and daemon
    doctor report `not_checked` truthfully but give no assurance (§6.3 `coverage` makes this
    visible, it does not fix it).
R6. **Two sort paths today** (v2 by `run_id`, legacy by stamp). A run id generated with a skewed
    clock sorts "newest" incorrectly; the single key (§2.4) fixes ordering consistency, not clock
    truth.
R7. **`logs --follow` deferred** diverges from Area 09 §4.10 and the issue text ("structured rotated
    NDJSON logs … exposed via CLI/RPC"): `logs.tail` satisfies "exposed", `--follow` is the stated
    deviation (§0.5); revisit if the viewer/GUI needs it.
R8. **Residual 1 (account name before first home path)** remains for streaming exports; the
    seekable two-pass is a follow-up and corpus #10 is recorded as expected-fail until then.
R9. **Source-grep no-bypass test (§5.2) is heuristic**; it will have false positives that need an
    allowlist, and it can be bypassed by a new module outside the listed paths. It guards the
    existing writers, not future ones; new writers need review.
R10. **Concurrency on network/odd filesystems** (flock semantics, rename atomicity) is assumed to
    be local APFS/ext4/tmpfs. The doctor `evidence.permissions` check does not verify the
    filesystem type.
R11. **The `.trash` delete is path-based after an `lstat` pass** (S1). A same-uid attacker who can swap an entry inside the 0700 evidence root between the pass and the delete still wins; an `openat`-relative recursive delete closes it (follow-up in S2).
