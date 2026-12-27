use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use stage_core::durable::{self, DurableWriteClass};
use stage_core::error::{ErrorCode, Phase, StageError};

use crate::platform::{ProcessProbe, SystemProcessProbe};
use crate::spawn_gate::SpawnGate;

pub const PROCESS_LEDGER_SCHEMA_VERSION: u32 = 1;
pub const MAX_LOG_HEAD_BYTES: usize = 1024 * 1024;
pub const MAX_LOG_TAIL_BYTES: usize = 1024 * 1024;
pub const MAX_LEDGER_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessKind {
    Job,
    Watchdog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessLedgerConfig {
    pub path: PathBuf,
    pub owner_op: String,
    pub stage: String,
    pub run_id: String,
    pub kind: ProcessKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessLedgerRecord {
    pub schema_version: u32,
    pub ts_unix: u64,
    pub event: String,
    pub kind: ProcessKind,
    pub pid: u32,
    pub pgid: u32,
    #[serde(default)]
    pub start_identity: Option<String>,
    pub argv_hash: String,
    pub owner_op: String,
    pub stage: String,
    pub run_id: String,
    #[serde(default)]
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProcess {
    pub pid: u32,
    pub pgid: u32,
    pub kind: ProcessKind,
    pub start_identity: Option<String>,
    pub record: ProcessLedgerRecord,
}

enum Verdict {
    Ours,
    Replaced,
    Unverifiable,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StopReport {
    pub stopped: Vec<u32>,
    pub remaining: Vec<u32>,
    /// Live pids whose ledger identity could not be checked (an old-format or missing record, or
    /// an identity the kernel would not give). They were not signalled, and they may still be
    /// running: any cleanup that sees one must not report clean.
    pub unverified: Vec<u32>,
}

impl StopReport {
    /// The error code and message for a report that is not clean. `unverified` pids are a
    /// verification failure, not a successful stop.
    pub fn failure(&self, what: &str) -> (ErrorCode, String) {
        if self.remaining.is_empty() {
            (
                ErrorCode::CleanupVerificationFailed,
                format!(
                    "{what} processes could not be verified and were not stopped: {:?}",
                    self.unverified
                ),
            )
        } else {
            (
                ErrorCode::CleanupJobStopFailed,
                format!(
                    "tracked {what} processes still alive: {:?} (unverified: {:?})",
                    self.remaining, self.unverified
                ),
            )
        }
    }
}

/// Live processes found in a ledger, and live pids it could not vouch for.
pub struct LiveSnapshot {
    pub live: Vec<LiveProcess>,
    pub unverified: Vec<ProcessLedgerRecord>,
}

#[derive(Debug, Clone)]
pub struct ProcessLedger {
    path: PathBuf,
}

fn ledger_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostIoError, Phase::Execute, message)
}

fn repair_ledger_tail(path: &Path) -> Result<(), StageError> {
    durable::tag(
        "process_ledger.tail_repair",
        DurableWriteClass::Authoritative,
        repair_ledger_tail_inner(path),
    )
}

fn repair_ledger_tail_inner(path: &Path) -> Result<(), StageError> {
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ledger_error(format!(
                "open process ledger for repair: {error}"
            )))
        }
    };
    let len = file
        .metadata()
        .map_err(|error| ledger_error(format!("stat process ledger for repair: {error}")))?
        .len();
    if len == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::End(-1))
        .map_err(|error| ledger_error(format!("seek process ledger tail: {error}")))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)
        .map_err(|error| ledger_error(format!("read process ledger tail: {error}")))?;
    if last[0] == b'\n' {
        return Ok(());
    }
    let scan_len = len.min(MAX_LEDGER_LINE_BYTES as u64 + 1);
    let start = len - scan_len;
    file.seek(SeekFrom::Start(start))
        .map_err(|error| ledger_error(format!("seek process ledger repair window: {error}")))?;
    let mut window = Vec::new();
    window
        .try_reserve_exact(scan_len as usize)
        .map_err(|error| ledger_error(format!("reserve process ledger repair buffer: {error}")))?;
    window.resize(scan_len as usize, 0);
    file.read_exact(&mut window)
        .map_err(|error| ledger_error(format!("read process ledger repair window: {error}")))?;
    let boundary = match window.iter().rposition(|byte| *byte == b'\n') {
        Some(index) => start + index as u64 + 1,
        None if len <= MAX_LEDGER_LINE_BYTES as u64 => 0,
        None => {
            return Err(ledger_error(format!(
                "process ledger trailing line exceeds {MAX_LEDGER_LINE_BYTES} bytes"
            )))
        }
    };
    let tail_start = usize::try_from(boundary - start).unwrap_or(window.len());
    let tail = &window[tail_start..];
    if serde_json::from_slice::<ProcessLedgerRecord>(tail).is_ok() {
        file.seek(SeekFrom::End(0))
            .map_err(|error| ledger_error(format!("seek process ledger for repair: {error}")))?;
        file.write_all(b"\n")
            .map_err(|error| ledger_error(format!("terminate process ledger line: {error}")))?;
    } else {
        file.set_len(boundary)
            .map_err(|error| ledger_error(format!("truncate torn process ledger tail: {error}")))?;
    }
    file.sync_all()
        .map_err(|error| ledger_error(format!("sync repaired process ledger: {error}")))?;
    durable::observe(
        "process_ledger.tail_repair",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| ledger_error(format!("repair process ledger tail: {error}")))?;
    Ok(())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

impl ProcessLedger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, record: &ProcessLedgerRecord) -> Result<(), StageError> {
        durable::tag(
            "process_ledger.append",
            DurableWriteClass::Authoritative,
            self.append_inner(record),
        )
    }

    fn append_inner(&self, record: &ProcessLedgerRecord) -> Result<(), StageError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                stage_platform::store::ensure_private_dir(parent)?;
            }
        }
        repair_ledger_tail(&self.path)?;
        let mut line = serde_json::to_string(record)
            .map_err(|error| ledger_error(format!("serialize ledger record: {error}")))?;
        line.push('\n');
        if line.len() > MAX_LEDGER_LINE_BYTES {
            return Err(ledger_error(format!(
                "process ledger entry exceeds {MAX_LEDGER_LINE_BYTES} bytes"
            )));
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.path)
            .map_err(|error| ledger_error(format!("open process ledger: {error}")))?;
        file.write_all(line.as_bytes())
            .map_err(|error| ledger_error(format!("write process ledger: {error}")))?;
        file.sync_all()
            .map_err(|error| ledger_error(format!("sync process ledger: {error}")))?;
        durable::observe("process_ledger.append", DurableWriteClass::Authoritative)
            .map_err(|error| ledger_error(format!("append process ledger: {error}")))?;
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<ProcessLedgerRecord>, StageError> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(ledger_error(format!("read process ledger: {error}"))),
        };
        let mut reader = BufReader::new(file);
        let mut records = Vec::new();
        let mut line_number = 0usize;
        let mut pending_error: Option<StageError> = None;
        loop {
            let mut line = Vec::new();
            let capped = stage_platform::line_reader::read_capped_line(
                &mut reader,
                MAX_LEDGER_LINE_BYTES,
                &mut line,
            )
            .map_err(|error| ledger_error(format!("read process ledger: {error}")))?;
            match capped {
                stage_platform::line_reader::CappedLine::Eof => break,
                stage_platform::line_reader::CappedLine::TooLong => {
                    return Err(ledger_error(format!(
                        "process ledger line {} exceeds {MAX_LEDGER_LINE_BYTES} bytes",
                        line_number + 1
                    )))
                }
                stage_platform::line_reader::CappedLine::Line
                | stage_platform::line_reader::CappedLine::Partial => {}
            }
            line_number += 1;
            let text = match String::from_utf8(line) {
                Ok(text) => text,
                Err(_) => {
                    if pending_error.is_none() {
                        pending_error = Some(ledger_error(format!(
                            "process ledger line {line_number}: invalid UTF-8"
                        )));
                    }
                    continue;
                }
            };
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<ProcessLedgerRecord>(trimmed) {
                Ok(record) => {
                    if let Some(error) = pending_error.take() {
                        return Err(error);
                    }
                    records.push(record);
                }
                Err(error) => {
                    if pending_error.is_none() {
                        pending_error = Some(ledger_error(format!(
                            "process ledger line {line_number}: {error}"
                        )));
                    }
                }
            }
        }
        Ok(records)
    }

    pub fn live_processes(&self, probe: &dyn ProcessProbe) -> Result<Vec<LiveProcess>, StageError> {
        let records = self.read_all()?;
        self.live_processes_from_records(&records, probe)
    }

    pub fn live_processes_from_records(
        &self,
        records: &[ProcessLedgerRecord],
        probe: &dyn ProcessProbe,
    ) -> Result<Vec<LiveProcess>, StageError> {
        Ok(self.classify_records(records, probe)?.live)
    }

    /// Split the ledger's started-and-not-finished records into processes verified live (alive
    /// with the recorded start identity), processes that are gone or were replaced by another
    /// process on a reused pid (dropped), and live pids that cannot be verified (reported).
    pub fn classify_records(
        &self,
        records: &[ProcessLedgerRecord],
        probe: &dyn ProcessProbe,
    ) -> Result<LiveSnapshot, StageError> {
        let mut active: Vec<ProcessLedgerRecord> = Vec::new();
        for record in records {
            match record.event.as_str() {
                "started" => {
                    active.retain(|entry| {
                        !(entry.pid == record.pid
                            && entry.start_identity == record.start_identity
                            && entry.owner_op == record.owner_op
                            && entry.run_id == record.run_id)
                    });
                    active.push(record.clone());
                }
                "finished" | "killed" => {
                    active.retain(|entry| {
                        !(entry.pid == record.pid
                            && entry.start_identity == record.start_identity
                            && entry.owner_op == record.owner_op
                            && entry.run_id == record.run_id)
                    });
                }
                _ => {}
            }
        }
        let mut live = Vec::new();
        let mut unverified = Vec::new();
        for record in active {
            match probe.alive(record.pid) {
                Ok(false) => continue,
                Err(_) => {
                    unverified.push(record);
                    continue;
                }
                Ok(true) => {}
            }
            let recorded = record
                .start_identity
                .as_deref()
                .filter(|value| !value.is_empty());
            let verdict = match recorded {
                Some(identity) if stage_platform::process::is_current_format(identity) => {
                    match probe.start_identity(record.pid) {
                        Some(current) if current == identity => Verdict::Ours,
                        // A different process now has this pid.
                        Some(_) => Verdict::Replaced,
                        None => Verdict::Unverifiable,
                    }
                }
                // Missing or old-format (`lstart`) identity: cannot be compared exactly.
                _ => Verdict::Unverifiable,
            };
            match verdict {
                Verdict::Ours => live.push(LiveProcess {
                    pid: record.pid,
                    pgid: record.pgid,
                    kind: record.kind,
                    start_identity: record.start_identity.clone(),
                    record,
                }),
                Verdict::Replaced => {}
                Verdict::Unverifiable => unverified.push(record),
            }
        }
        live.sort_by_key(|entry| entry.pid);
        unverified.sort_by_key(|record| record.pid);
        Ok(LiveSnapshot { live, unverified })
    }

    pub fn stop_live(
        &self,
        kind: Option<ProcessKind>,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        self.stop_live_filtered(kind, None, probe, grace_ms)
    }

    pub fn stop_live_owned(
        &self,
        kind: Option<ProcessKind>,
        owner_op: &str,
        stage: &str,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        self.stop_live_filtered(kind, Some((owner_op, stage)), probe, grace_ms)
    }

    pub fn stop_live_records(
        &self,
        records: &[ProcessLedgerRecord],
        kind: Option<ProcessKind>,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        self.stop_live_with_records(records, kind, None, probe, grace_ms)
    }

    pub fn stop_live_owned_records(
        &self,
        records: &[ProcessLedgerRecord],
        kind: Option<ProcessKind>,
        owner_op: &str,
        stage: &str,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        self.stop_live_with_records(records, kind, Some((owner_op, stage)), probe, grace_ms)
    }

    fn stop_live_filtered(
        &self,
        kind: Option<ProcessKind>,
        scope: Option<(&str, &str)>,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        let records = self.read_all()?;
        self.stop_live_with_records(&records, kind, scope, probe, grace_ms)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "process grace-period polling and ETXTBSY retry backoff"
    )]
    fn stop_live_with_records(
        &self,
        records: &[ProcessLedgerRecord],
        kind: Option<ProcessKind>,
        scope: Option<(&str, &str)>,
        probe: &dyn ProcessProbe,
        grace_ms: u64,
    ) -> Result<StopReport, StageError> {
        let snapshot = self.classify_records(records, probe)?;
        let live = snapshot.live;
        let mut report = StopReport::default();
        for record in snapshot.unverified {
            if kind.is_some_and(|filter| record.kind != filter) {
                continue;
            }
            if scope.is_some_and(|(owner_op, stage)| {
                record.owner_op != owner_op || record.stage != stage
            }) {
                continue;
            }
            report.unverified.push(record.pid);
        }
        for entry in live {
            if let Some(filter) = kind {
                if entry.kind != filter {
                    continue;
                }
            }
            if let Some((owner_op, stage)) = scope {
                if entry.record.owner_op != owner_op || entry.record.stage != stage {
                    continue;
                }
            }
            match probe.alive(entry.pid) {
                Ok(false) => continue,
                Err(_) => {
                    report.unverified.push(entry.pid);
                    continue;
                }
                Ok(true) => {}
            }
            let target = if entry.pgid > 1 && entry.pgid != std::process::id() {
                entry.pgid
            } else {
                entry.pid
            };
            send_group_signal(target, "TERM");
            let deadline = Instant::now() + Duration::from_millis(grace_ms);
            while target_still_present(probe, entry.pid, target) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if target_still_present(probe, entry.pid, target) {
                send_group_signal(target, "KILL");
                let kill_deadline = Instant::now() + Duration::from_secs(2);
                while target_still_present(probe, entry.pid, target)
                    && Instant::now() < kill_deadline
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            if target_still_present(probe, entry.pid, target) {
                report.remaining.push(entry.pid);
            } else {
                report.stopped.push(entry.pid);
                let killed = ProcessLedgerRecord {
                    schema_version: PROCESS_LEDGER_SCHEMA_VERSION,
                    ts_unix: now_unix(),
                    event: String::from("killed"),
                    kind: entry.kind,
                    pid: entry.pid,
                    pgid: entry.pgid,
                    start_identity: entry.start_identity.clone(),
                    argv_hash: entry.record.argv_hash.clone(),
                    owner_op: entry.record.owner_op.clone(),
                    stage: entry.record.stage.clone(),
                    run_id: entry.record.run_id.clone(),
                    outcome: Some(String::from("killed")),
                };
                self.append(&killed)?;
            }
        }
        durable::observe("process_ledger.stop_live", DurableWriteClass::Authoritative).map_err(
            |error| {
                durable::tag_error(
                    ledger_error(format!("stop live process ledger entries: {error}")),
                    "process_ledger.stop_live",
                    DurableWriteClass::Authoritative,
                )
            },
        )?;
        Ok(report)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: std::collections::BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub kill_grace_ms: u64,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    pub ledger: Option<ProcessLedgerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub duration_ms: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total_bytes: u64,
    pub stderr_total_bytes: u64,
    pub residual_group_killed: bool,
}

pub trait ProcessSupervisor: Send + Sync {
    fn run(
        &self,
        spec: &ProcessSpec,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ProcessResult, StageError>;
}

#[derive(Clone)]
pub struct LocalSupervisor {
    probe: Arc<dyn ProcessProbe>,
    /// Ledgered spawns cannot start without a gate; a misconfigured one fails every ledgered run
    /// with its typed config error and never falls back to an ungated spawn.
    gate: Result<SpawnGate, StageError>,
}

impl LocalSupervisor {
    pub fn new(gate: SpawnGate) -> Self {
        Self::with_probe(Arc::new(SystemProcessProbe), gate)
    }

    pub fn with_probe(probe: Arc<dyn ProcessProbe>, gate: SpawnGate) -> Self {
        Self {
            probe,
            gate: Ok(gate),
        }
    }

    /// For platforms that could not resolve a gate: every ledgered spawn reports `error`.
    pub fn misconfigured(probe: Arc<dyn ProcessProbe>, error: StageError) -> Self {
        Self {
            probe,
            gate: Err(error),
        }
    }
}

fn command_error(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::HostCommandFailed, Phase::Execute, message)
}

fn create_output(path: &Path) -> Result<File, StageError> {
    durable::tag(
        "process_ledger.create_output",
        DurableWriteClass::Authoritative,
        create_output_inner(path),
    )
}

fn create_output_inner(path: &Path) -> Result<File, StageError> {
    if let Some(parent) = path.parent() {
        stage_platform::store::ensure_private_dir(parent)?;
    }
    let file = File::create(path)
        .map_err(|error| command_error(format!("create process log file: {error}")))?;
    durable::observe(
        "process_ledger.create_output",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| command_error(format!("create process log file: {error}")))?;
    Ok(file)
}

fn write_output(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    durable::tag(
        "process_ledger.write_output",
        DurableWriteClass::Authoritative,
        write_output_inner(path, bytes),
    )
}

fn write_output_inner(path: &Path, bytes: &[u8]) -> Result<(), StageError> {
    let mut file = create_output(path)?;
    file.write_all(bytes)
        .map_err(|error| command_error(format!("write process log: {error}")))?;
    file.flush()
        .map_err(|error| command_error(format!("flush process log: {error}")))?;
    durable::observe(
        "process_ledger.write_output",
        DurableWriteClass::Authoritative,
    )
    .map_err(|error| command_error(format!("write process log: {error}")))?;
    Ok(())
}

fn send_group_signal(pid: u32, signal: &str) {
    drop(
        Command::new("kill")
            .arg(format!("-{signal}"))
            .arg("--")
            .arg(format!("-{pid}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    );
}

fn alive_or_unknown(probe: &dyn ProcessProbe, pid: u32) -> bool {
    match probe.alive(pid) {
        Ok(false) => false,
        Ok(true) | Err(_) => true,
    }
}

fn group_alive_or_unknown(pgid: u32) -> bool {
    match group_alive(pgid) {
        Ok(false) => false,
        Ok(true) | Err(_) => true,
    }
}

fn target_still_present(probe: &dyn ProcessProbe, pid: u32, target: u32) -> bool {
    alive_or_unknown(probe, pid) || group_alive_or_unknown(target)
}

fn group_alive(pgid: u32) -> Result<bool, StageError> {
    if pgid <= 1 {
        return Err(StageError::new(
            ErrorCode::HostIoError,
            Phase::Execute,
            format!("refusing to probe invalid process group {pgid}"),
        ));
    }
    let raw = i32::try_from(pgid).map_err(|_| {
        StageError::new(
            ErrorCode::HostIoError,
            Phase::Execute,
            format!("process group {pgid} exceeds the platform range"),
        )
    })?;
    match nix::sys::signal::kill(nix::unistd::Pid::from_raw(-raw), None) {
        Ok(()) => match crate::platform::group_has_live(&crate::platform::SystemProcessTable, pgid)
        {
            Some(false) => Ok(false),
            _ => Ok(true),
        },
        Err(error) => crate::platform::map_kill_errno(error, -raw),
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "process grace-period polling and ETXTBSY retry backoff"
)]
fn drain_group(pgid: u32, grace_ms: u64) -> bool {
    match group_alive(pgid) {
        Ok(false) | Err(_) => return false,
        Ok(true) => {}
    }
    send_group_signal(pgid, "TERM");
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    while group_alive_or_unknown(pgid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if group_alive_or_unknown(pgid) {
        send_group_signal(pgid, "KILL");
        let kill_deadline = Instant::now() + Duration::from_secs(3);
        while group_alive_or_unknown(pgid) && Instant::now() < kill_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    matches!(group_alive(pgid), Ok(false))
}

#[expect(
    clippy::disallowed_methods,
    reason = "process grace-period polling and ETXTBSY retry backoff"
)]
fn terminate_group(child: &mut Child, grace_ms: u64) -> Result<ExitStatus, StageError> {
    let pid = child.id();
    send_group_signal(pid, "TERM");
    let grace = Duration::from_millis(grace_ms);
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(command_error(format!("wait for process: {error}"))),
        }
        if start.elapsed() >= grace {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    send_group_signal(pid, "KILL");
    let kill_start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {}
            Err(error) => return Err(command_error(format!("wait for killed process: {error}"))),
        }
        if kill_start.elapsed() >= Duration::from_secs(3) {
            child
                .kill()
                .map_err(|error| command_error(format!("process termination: {error}")))?;
            return child
                .wait()
                .map_err(|error| command_error(format!("reap killed process: {error}")));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(unix)]
fn status_parts(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    (status.code(), status.signal())
}

#[cfg(not(unix))]
fn status_parts(status: &ExitStatus) -> (Option<i32>, Option<i32>) {
    (status.code(), None)
}

fn capture_stream<R: Read>(
    mut reader: R,
    head_cap: usize,
    tail_cap: usize,
) -> std::io::Result<(Vec<u8>, bool, u64)> {
    let mut head: Vec<u8> = Vec::new();
    let mut tail: VecDeque<u8> = VecDeque::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 8192];
    loop {
        let read = stage_core::io_retry::read(&mut reader, &mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        let mut chunk = &buffer[..read];
        if head.len() < head_cap {
            let take = (head_cap - head.len()).min(chunk.len());
            head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
        }
        for byte in chunk {
            if tail.len() == tail_cap {
                let evicted = tail.pop_front();
                debug_assert!(evicted.is_some() || tail_cap == 0);
            }
            tail.push_back(*byte);
        }
    }
    let truncated = total > (head_cap as u64).saturating_add(tail_cap as u64);
    let mut output = Vec::new();
    if truncated {
        output.extend_from_slice(&head);
        let omitted = total
            .saturating_sub(head_cap as u64)
            .saturating_sub(tail_cap as u64);
        output.extend_from_slice(format!("...[truncated {omitted} bytes]...\n").as_bytes());
        output.extend(tail.iter());
    } else {
        output.extend_from_slice(&head);
        output.extend(tail.iter());
    }
    Ok((output, truncated, total))
}

const ETXTBSY: i32 = 26;

const EXEC_RETRY_ATTEMPTS: u32 = 20;
/// How long the parent waits for a gate host to acknowledge before declaring it misconfigured.
const GATE_READY_TIMEOUT: Duration = Duration::from_secs(10);

fn check_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(std::io::Error::from_raw_os_error(13));
    }
    Ok(())
}

/// Resolve and validate the program the way `execvp` would (relative paths against the child's
/// cwd; bare names through the child's PATH, else the parent's). Errors carry the same OS error
/// a direct spawn reports: ENOENT for missing, EACCES for a directory or non-executable file.
fn resolve_program(
    program: &str,
    cwd: Option<&Path>,
    env: &std::collections::BTreeMap<String, String>,
) -> std::io::Result<PathBuf> {
    let anchored = |path: &Path| match cwd {
        Some(dir) if path.is_relative() => dir.join(path),
        _ => path.to_path_buf(),
    };
    if program.contains('/') {
        let candidate = PathBuf::from(program);
        check_executable(&anchored(&candidate))?;
        return Ok(candidate);
    }
    let Some(search) = env
        .get("PATH")
        .cloned()
        .or_else(|| std::env::var("PATH").ok())
    else {
        return Err(std::io::Error::from_raw_os_error(2));
    };
    let mut denied = false;
    for dir in search.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let candidate = Path::new(dir).join(program);
        match check_executable(&anchored(&candidate)) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.raw_os_error() == Some(13) => denied = true,
            Err(_) => {}
        }
    }
    Err(std::io::Error::from_raw_os_error(if denied {
        13
    } else {
        2
    }))
}

enum Attempt {
    Done(ProcessResult),
    /// The gate reported that the exec itself failed with this errno.
    ExecFailed(i32),
}

fn argv_hash(argv: &[String]) -> String {
    let mut hasher = Sha256::new();
    for arg in argv {
        hasher.update(arg.as_bytes());
        hasher.update(b"\0");
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl ProcessSupervisor for LocalSupervisor {
    fn run(
        &self,
        spec: &ProcessSpec,
        cancel: &dyn Fn() -> bool,
    ) -> Result<ProcessResult, StageError> {
        let Some((program, _)) = spec.argv.split_first() else {
            return Err(command_error("process argv must not be empty"));
        };
        let hashed_argv = argv_hash(&spec.argv);
        if let Some(config) = &spec.ledger {
            let intent = ProcessLedgerRecord {
                schema_version: PROCESS_LEDGER_SCHEMA_VERSION,
                ts_unix: now_unix(),
                event: String::from("intent"),
                kind: config.kind,
                pid: 0,
                pgid: 0,
                start_identity: None,
                argv_hash: hashed_argv,
                owner_op: config.owner_op.clone(),
                stage: config.stage.clone(),
                run_id: config.run_id.clone(),
                outcome: Some(String::from("pending")),
            };
            ProcessLedger::new(&config.path).append(&intent)?;
        }
        let spawn_error =
            |error: std::io::Error| command_error(format!("spawn process '{program}': {error}"));
        let mut attempt = 0;
        loop {
            if spec.ledger.is_some() {
                resolve_program(program, spec.cwd.as_deref(), &spec.env).map_err(spawn_error)?;
            }
            match self.run_attempt(spec, cancel, attempt)? {
                Attempt::Done(result) => return Ok(result),
                Attempt::ExecFailed(errno) => {
                    // The exec failed after validation passed: report exactly what a direct
                    // spawn would. Only ETXTBSY is retried, with the direct spawn's bounds.
                    attempt += 1;
                    if errno != ETXTBSY {
                        return Err(spawn_error(std::io::Error::from_raw_os_error(errno)));
                    }
                    if attempt >= EXEC_RETRY_ATTEMPTS {
                        return Err(command_error(format!(
                            "spawn process '{program}': executable remained busy"
                        )));
                    }
                }
            }
        }
    }
}

impl LocalSupervisor {
    #[expect(
        clippy::disallowed_methods,
        reason = "process grace-period polling and ETXTBSY retry backoff"
    )]
    fn run_attempt(
        &self,
        spec: &ProcessSpec,
        cancel: &dyn Fn() -> bool,
        attempt: u32,
    ) -> Result<Attempt, StageError> {
        let Some((program, args)) = spec.argv.split_first() else {
            return Err(command_error("process argv must not be empty"));
        };
        if attempt > 0 {
            // Backoff between bounded exec retries (same 5 ms as the direct-spawn ETXTBSY loop).
            std::thread::sleep(Duration::from_millis(5));
        }
        // A ledgered process starts behind the spawn gate (see `crate::spawn_gate`): a Stage-owned
        // executable mode that waits for the parent's go byte, which is sent only once the
        // `started` record is durable, and then `exec`s the exact program. If the parent dies
        // first the gate sees EOF and exits, so no ledgered program can ever run without a ledger
        // record (area 04: written before execution).
        let gated = spec.ledger.is_some();
        let mut channel: Option<UnixStream> = None;
        let mut gate_stdin: Option<UnixStream> = None;
        let mut command = if gated {
            let gate = self.gate.as_ref().map_err(Clone::clone)?;
            let (parent_end, child_end) = UnixStream::pair()
                .map_err(|error| command_error(format!("create spawn gate channel: {error}")))?;
            channel = Some(parent_end);
            gate_stdin = Some(child_end);
            // With PATH in the child env the gate searches exactly as a direct spawn would;
            // without it the parent's PATH was used, so hand over the resolved path.
            let exec_program = if spec.env.contains_key("PATH") || program.contains('/') {
                PathBuf::from(program)
            } else {
                resolve_program(program, spec.cwd.as_deref(), &spec.env)
                    .map_err(|error| command_error(format!("spawn process '{program}': {error}")))?
            };
            let mut command = Command::new(gate.path());
            command
                .arg(crate::spawn_gate::SPAWN_GATE_ARG)
                .arg(exec_program)
                .arg(program)
                .args(args);
            command
        } else {
            let mut direct = Command::new(program);
            direct.args(args);
            direct
        };
        command
            .stdin(match gate_stdin.take() {
                Some(end) => Stdio::from(std::os::fd::OwnedFd::from(end)),
                None => Stdio::null(),
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let started = Instant::now();
        let started_at = now_unix();
        let hashed_argv = argv_hash(&spec.argv);
        let mut spawned: Option<Child> = None;
        for attempt in 0..20 {
            match command.spawn() {
                Ok(child) => {
                    spawned = Some(child);
                    break;
                }
                Err(error)
                    if attempt < 19
                        && (error.kind() == std::io::ErrorKind::ExecutableFileBusy
                            || error.raw_os_error() == Some(26)) =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    return Err(command_error(format!("spawn process '{program}': {error}")));
                }
            }
        }
        let Some(mut child) = spawned else {
            return Err(command_error(format!(
                "spawn process '{program}': executable remained busy"
            )));
        };
        // The command owns the gate's end of the channel; release it so that the parent sees EOF
        // once the program has exec'd.
        drop(command);
        let pid = child.id();
        let pgid = pid;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| command_error("process stdout pipe unavailable"))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| command_error("process stderr pipe unavailable"))?;
        let stdout_thread = std::thread::spawn(move || {
            capture_stream(stdout_pipe, MAX_LOG_HEAD_BYTES, MAX_LOG_TAIL_BYTES)
        });
        let stderr_thread = std::thread::spawn(move || {
            capture_stream(stderr_pipe, MAX_LOG_HEAD_BYTES, MAX_LOG_TAIL_BYTES)
        });
        // The gate must acknowledge before it is trusted with the start: a binary that does not
        // host the gate never answers, and nothing has been started in that case.
        if let Some(parent_end) = channel.as_mut() {
            let ready = parent_end
                .set_read_timeout(Some(GATE_READY_TIMEOUT))
                .and_then(|()| {
                    let mut byte = [0_u8; 1];
                    std::io::Read::read_exact(parent_end, &mut byte).map(|()| byte[0])
                });
            if !matches!(ready, Ok(byte) if byte == crate::spawn_gate::READY) {
                drop(terminate_group(&mut child, spec.kill_grace_ms));
                let _drained = drain_group(pgid, spec.kill_grace_ms);
                drop(stdout_thread.join());
                drop(stderr_thread.join());
                return Err(StageError::new(
                    ErrorCode::ConfigUsageInvalid,
                    Phase::Execute,
                    "spawn gate did not acknowledge; stage.spawn_gate must name a Stage binary that hosts the gate",
                ));
            }
        }
        let identity = self.probe.start_identity(pid);
        if let (Some(config), false) = (
            &spec.ledger,
            identity.as_deref().is_some_and(|value| !value.is_empty()),
        ) {
            drop(terminate_group(&mut child, spec.kill_grace_ms));
            let _drained = drain_group(pgid, spec.kill_grace_ms);
            drop(stdout_thread.join());
            drop(stderr_thread.join());
            return Err(command_error(format!(
                "process start identity unavailable for pid {pid} (ledger '{}')",
                config.path.display()
            )));
        }
        if let Some(config) = &spec.ledger {
            let ledger = ProcessLedger::new(&config.path);
            let record = ProcessLedgerRecord {
                schema_version: PROCESS_LEDGER_SCHEMA_VERSION,
                ts_unix: started_at,
                event: String::from("started"),
                kind: config.kind,
                pid,
                pgid,
                start_identity: identity.clone(),
                argv_hash: hashed_argv.clone(),
                owner_op: config.owner_op.clone(),
                stage: config.stage.clone(),
                run_id: config.run_id.clone(),
                outcome: None,
            };
            if let Err(error) = ledger.append(&record) {
                drop(terminate_group(&mut child, spec.kill_grace_ms));
                let _drained = drain_group(pgid, spec.kill_grace_ms);
                drop(stdout_thread.join());
                drop(stderr_thread.join());
                return Err(error);
            }
        }
        let mut exec_failure: Option<i32> = None;
        if let Some(mut parent_end) = channel.take() {
            // Go byte, then wait for the status fd to close: EOF means the program was exec'd
            // (the status fd is close-on-exec); four bytes are the errno of a failed exec.
            let mut status = Vec::new();
            // macOS adds `__CF_USER_TEXT_ENCODING` to the gate process; the program must see
            // only the environment it was given.
            let go = if spec.env.contains_key("__CF_USER_TEXT_ENCODING") {
                crate::spawn_gate::GO
            } else {
                crate::spawn_gate::GO_WITHOUT_CF_ENCODING
            };
            let outcome = std::io::Write::write_all(&mut parent_end, &[go])
                .and_then(|()| parent_end.set_read_timeout(Some(GATE_READY_TIMEOUT)))
                .and_then(|()| std::io::Read::read_to_end(&mut parent_end, &mut status));
            if let Err(error) = outcome {
                drop(terminate_group(&mut child, spec.kill_grace_ms));
                let _drained = drain_group(pgid, spec.kill_grace_ms);
                drop(stdout_thread.join());
                drop(stderr_thread.join());
                return Err(command_error(format!(
                    "release process start gate: {error}"
                )));
            }
            match status.as_slice() {
                [] => {}
                &[a, b, c, d] => exec_failure = Some(i32::from_le_bytes([a, b, c, d])),
                other => {
                    drop(terminate_group(&mut child, spec.kill_grace_ms));
                    let _drained = drain_group(pgid, spec.kill_grace_ms);
                    drop(stdout_thread.join());
                    drop(stderr_thread.join());
                    return Err(command_error(format!(
                        "spawn gate sent a malformed status ({} bytes)",
                        other.len()
                    )));
                }
            }
        }
        let timeout = Duration::from_millis(spec.timeout_ms);
        let mut timed_out = false;
        let mut cancelled = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => return Err(command_error(format!("wait for process: {error}"))),
            }
            if cancel() {
                cancelled = true;
                break terminate_group(&mut child, spec.kill_grace_ms)?;
            }
            if started.elapsed() >= timeout {
                timed_out = true;
                break terminate_group(&mut child, spec.kill_grace_ms)?;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let residual_group_killed = drain_group(pgid, spec.kill_grace_ms);
        let joined_stdout = stdout_thread
            .join()
            .map_err(|_| command_error("stdout capture thread panicked"))?
            .map_err(|error| command_error(format!("capture stdout: {error}")))?;
        let joined_stderr = stderr_thread
            .join()
            .map_err(|_| command_error("stderr capture thread panicked"))?
            .map_err(|error| command_error(format!("capture stderr: {error}")))?;
        if exec_failure.is_none() {
            write_output(&spec.stdout_path, &joined_stdout.0)?;
            write_output(&spec.stderr_path, &joined_stderr.0)?;
        }
        let (exit_code, signal) = status_parts(&status);
        let outcome = if exec_failure.is_some() {
            String::from("exec_failed")
        } else if timed_out {
            String::from("timeout")
        } else if cancelled {
            String::from("cancelled")
        } else if exit_code == Some(0) {
            String::from("exited_ok")
        } else {
            String::from("failed")
        };
        if let Some(config) = &spec.ledger {
            let ledger = ProcessLedger::new(&config.path);
            let record = ProcessLedgerRecord {
                schema_version: PROCESS_LEDGER_SCHEMA_VERSION,
                ts_unix: now_unix(),
                event: String::from("finished"),
                kind: config.kind,
                pid,
                pgid,
                start_identity: identity,
                argv_hash: hashed_argv,
                owner_op: config.owner_op.clone(),
                stage: config.stage.clone(),
                run_id: config.run_id.clone(),
                outcome: Some(outcome),
            };
            ledger.append(&record)?;
        }
        if let Some(status) = exec_failure {
            return Ok(Attempt::ExecFailed(status));
        }
        Ok(Attempt::Done(ProcessResult {
            exit_code,
            signal,
            timed_out,
            cancelled,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            stdout_truncated: joined_stdout.1,
            stderr_truncated: joined_stderr.1,
            stdout_total_bytes: joined_stdout.2,
            stderr_total_bytes: joined_stderr.2,
            residual_group_killed,
        }))
    }
}

/// Functions in this module that own durable writes and emit exactly one observation per write.
#[doc(hidden)]
pub const DURABLE_PRIMITIVES: &[&str] = &[
    "repair_ledger_tail_inner",
    "append_inner",
    "stop_live_with_records",
    "create_output_inner",
    "write_output_inner",
];
