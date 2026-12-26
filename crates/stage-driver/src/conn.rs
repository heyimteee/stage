//! One client connection: handshake, a reader that queues requests, and an executor that runs
//! them in arrival order (contract §1.2, §1.5, §1.7, §2.4).

use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use stage_core::error::{ErrorCode, Phase, StageError};
use stage_core::redact::redact_envelope_value;
use stage_platform::line_reader::{read_capped_line, CappedLine};
use stage_platform::unix;

use crate::agent::{invariant, io_failure, lock, Shared};
use crate::backend::{Held, OpClass};
use crate::events::EventKind;
use crate::held::HeldScope;
use crate::limits;
use crate::op::OpCtx;
use crate::peer;
use crate::token::DriverToken;
use crate::wire::{self, EnvelopeError, Request};

const DENIED_MESSAGE: &str = "driver connection denied";
const CANCEL_OP: &str = "cancel";
const EVENTS_POLL_OP: &str = "events.poll";

pub(crate) fn denied() -> StageError {
    StageError::new(
        ErrorCode::PolicyPeerDenied,
        Phase::Preflight,
        DENIED_MESSAGE,
    )
}

pub(crate) fn tainted_error() -> StageError {
    StageError::new(
        ErrorCode::SessionTainted,
        Phase::Execute,
        "the driver session is tainted (journal or listener failure)",
    )
}

/// Writes whole frames; a failed or timed-out write is journaled and ends the connection.
pub(crate) struct Wire<'a> {
    shared: &'a Shared,
    writer: Mutex<UnixStream>,
    conn_id: u64,
}

impl<'a> Wire<'a> {
    pub(crate) fn new(shared: &'a Shared, writer: UnixStream, conn_id: u64) -> Self {
        Self {
            shared,
            writer: Mutex::new(writer),
            conn_id,
        }
    }

    pub(crate) fn send(&self, frame: Value) -> Result<(), StageError> {
        let redacted = redact_envelope_value(&self.shared.redactor, frame.clone());
        if redacted != frame {
            // Say that something was masked, never what.
            self.shared
                .journal
                .record("redaction.applied", json!({"conn_id": self.conn_id}))?;
        }
        let frame = redacted;
        let mut bytes = serde_json::to_vec(&frame)
            .map_err(|error| invariant(format!("encode response frame: {error}")))?;
        bytes.push(b'\n');
        if bytes.len() > limits::MAX_RESPONSE_FRAME_BYTES {
            return Err(invariant("response frame exceeds the size limit"));
        }
        let mut writer = lock(&self.writer)?;
        writer.write_all(&bytes).map_err(|error| {
            let event = if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                "write.timeout"
            } else {
                "write.error"
            };
            drop(
                self.shared
                    .journal
                    .record(event, json!({"conn_id": self.conn_id})),
            );
            io_failure("write response frame", error)
        })
    }

    pub(crate) fn send_error(
        &self,
        id: Option<&str>,
        version: u64,
        error: &StageError,
    ) -> Result<(), StageError> {
        let error = error
            .clone()
            .with_context("run_id", json!(self.shared.run_id))
            .with_context("operation", json!("driver"));
        self.send(wire::error_frame(id, version, &error)?)
    }
}

enum Entry {
    Run {
        request: Request,
        ctx: Arc<OpCtx>,
        /// Raw frame bytes this request holds while it waits in the queue.
        bytes: usize,
    },
    Reject {
        id: Option<String>,
        version: u64,
        error: StageError,
        fatal: bool,
    },
}

impl Entry {
    fn bytes(&self) -> usize {
        match self {
            Entry::Run { bytes, .. } => *bytes,
            Entry::Reject { .. } => 0,
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            Entry::Run { request, .. } => Some(&request.id),
            Entry::Reject { id, .. } => id.as_deref(),
        }
    }
}

#[derive(Default)]
struct QueueState {
    items: VecDeque<Entry>,
    in_flight: Option<(String, Arc<OpCtx>)>,
    closed: bool,
    input_done: bool,
    queued_bytes: usize,
    in_flight_bytes: usize,
}

/// Agent-wide count of estimated request bytes held (queued or in flight), with its high water.
#[derive(Default)]
pub(crate) struct Meter {
    current: AtomicUsize,
    high: AtomicUsize,
}

impl Meter {
    fn add(&self, bytes: usize) {
        let now = self.current.fetch_add(bytes, Ordering::SeqCst) + bytes;
        self.high.fetch_max(now, Ordering::SeqCst);
    }

    fn sub(&self, bytes: usize) {
        self.current.fetch_sub(bytes, Ordering::SeqCst);
    }

    pub(crate) fn high_water(&self) -> usize {
        self.high.load(Ordering::SeqCst)
    }
}

/// When the connection last became idle (nothing queued or in flight); `None` while busy.
struct IdleClock {
    since: Mutex<Option<Instant>>,
}

impl IdleClock {
    fn new() -> Self {
        Self {
            since: Mutex::new(Some(Instant::now())),
        }
    }

    fn set(&self, since: Option<Instant>) {
        // Plain data: a poisoned lock is still safe to overwrite.
        *self
            .since
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = since;
    }

    fn mark_busy(&self) {
        self.set(None);
    }

    fn mark_idle(&self) {
        self.set(Some(Instant::now()));
    }

    /// How long the connection may still stay idle: all of `total` while busy (the idle timer
    /// restarts when the last op ends), the rest of it once idle.
    fn remaining(&self, total: Duration) -> Duration {
        let since = *self
            .since
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        since.map_or(total, |since| {
            total.saturating_sub(Instant::now().saturating_duration_since(since))
        })
    }
}

struct Queue {
    state: Mutex<QueueState>,
    changed: Condvar,
    clock: Arc<IdleClock>,
    meter: Arc<Meter>,
}

impl Queue {
    fn new(clock: Arc<IdleClock>, meter: Arc<Meter>) -> Self {
        Self {
            state: Mutex::new(QueueState::default()),
            changed: Condvar::new(),
            clock,
            meter,
        }
    }

    /// Why an entry of `incoming` raw bytes cannot be queued right now, if it cannot. One
    /// maximal frame always fits an empty queue.
    fn blocked(state: &QueueState, incoming: usize) -> Option<&'static str> {
        let held = state.queued_bytes + state.in_flight_bytes;
        if state.items.len() >= limits::MAX_QUEUED_PER_CONN {
            Some("count")
        } else if held > 0 && held.saturating_add(incoming) > limits::MAX_QUEUED_BYTES_PER_CONN {
            Some("bytes")
        } else {
            None
        }
    }

    /// The reason (and queued bytes) if `incoming` would have to wait.
    fn full(&self, incoming: usize) -> Result<Option<(&'static str, usize)>, StageError> {
        let state = lock(&self.state)?;
        Ok(Self::blocked(&state, incoming)
            .map(|reason| (reason, state.queued_bytes + state.in_flight_bytes)))
    }

    /// Queue an entry, blocking (so the reader stops reading) while the queue is full by count
    /// or by raw bytes. `false` means the connection closed first.
    fn push(&self, entry: Entry) -> Result<bool, StageError> {
        let incoming = entry.bytes();
        let mut state = lock(&self.state)?;
        while Self::blocked(&state, incoming).is_some() && !state.closed {
            state = self
                .changed
                .wait(state)
                .map_err(|_| invariant("connection queue lock poisoned"))?;
        }
        if state.closed {
            return Ok(false);
        }
        state.queued_bytes += incoming;
        self.meter.add(incoming);
        state.items.push_back(entry);
        self.clock.mark_busy();
        self.changed.notify_all();
        Ok(true)
    }

    fn pop(&self) -> Result<Option<Entry>, StageError> {
        let mut state = lock(&self.state)?;
        loop {
            if state.closed {
                return Ok(None);
            }
            if let Some(entry) = state.items.pop_front() {
                // The request moves from queued to in flight; it stays charged until it ends.
                state.queued_bytes = state.queued_bytes.saturating_sub(entry.bytes());
                state.in_flight_bytes = entry.bytes();
                if let Entry::Run { request, ctx, .. } = &entry {
                    state.in_flight = Some((request.id.clone(), Arc::clone(ctx)));
                }
                self.changed.notify_all();
                return Ok(Some(entry));
            }
            if state.input_done {
                return Ok(None);
            }
            state = self
                .changed
                .wait(state)
                .map_err(|_| invariant("connection queue lock poisoned"))?;
        }
    }

    fn finish(&self) -> Result<(), StageError> {
        let mut state = lock(&self.state)?;
        state.in_flight = None;
        self.meter.sub(state.in_flight_bytes);
        state.in_flight_bytes = 0;
        if state.items.is_empty() {
            self.clock.mark_idle();
        }
        Ok(())
    }

    /// Whether a full `idle` has passed since the last op ended (never while busy).
    fn idle_expired(&self, idle: Duration) -> Result<bool, StageError> {
        Ok(!self.busy()? && self.clock.remaining(idle).is_zero())
    }

    /// An op is queued or running: the connection is not idle (§1.3).
    fn busy(&self) -> Result<bool, StageError> {
        let state = lock(&self.state)?;
        Ok(state.in_flight.is_some() || !state.items.is_empty())
    }

    fn has_id(&self, id: &str) -> Result<bool, StageError> {
        let state = lock(&self.state)?;
        Ok(state.in_flight.as_ref().is_some_and(|(held, _)| held == id)
            || state.items.iter().any(|entry| entry.id() == Some(id)))
    }

    /// Cancel an in-flight op at its next cancellation point, or replace a queued one in place
    /// (its answer keeps its slot). `false` means the id is unknown or already answered.
    fn cancel(&self, target: &str) -> Result<bool, StageError> {
        let mut state = lock(&self.state)?;
        if let Some((_, ctx)) = state.in_flight.as_ref().filter(|(id, _)| id == target) {
            ctx.cancel();
            return Ok(true);
        }
        let slot = state
            .items
            .iter_mut()
            .find(|entry| matches!(entry, Entry::Run { request, .. } if request.id == target));
        match slot {
            Some(entry) => {
                let freed = entry.bytes();
                let version = match entry {
                    Entry::Run { request, .. } => request.v,
                    Entry::Reject { version, .. } => *version,
                };
                *entry = Entry::Reject {
                    id: Some(target.to_owned()),
                    version,
                    error: StageError::new(
                        ErrorCode::CancelRequested,
                        Phase::Execute,
                        "the request was cancelled before it started",
                    ),
                    fatal: false,
                };
                state.queued_bytes = state.queued_bytes.saturating_sub(freed);
                self.meter.sub(freed);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The reader has no more input: let the executor drain what is queued, then stop.
    fn finish_input(&self) -> Result<(), StageError> {
        lock(&self.state)?.input_done = true;
        self.changed.notify_all();
        Ok(())
    }

    /// Drop queued work and cancel the running op (a disconnect, §6).
    fn close(&self) {
        // A poisoned lock still has to close: the flags are plain data.
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.closed = true;
        if let Some((_, ctx)) = state.in_flight.as_ref() {
            ctx.cancel();
        }
        drop(state);
        self.changed.notify_all();
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // Whatever was still queued or running when the connection ended is no longer held.
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.meter.sub(state.queued_bytes + state.in_flight_bytes);
    }
}

#[derive(Default)]
struct Timing {
    hello_deadline: Cell<Option<Instant>>,
    frame_started: Cell<Option<Instant>>,
}

/// Applies the handshake, per-frame and idle read timeouts to every socket read.
struct Deadlined<'a> {
    stream: &'a UnixStream,
    clock: &'a IdleClock,
    timing: &'a Timing,
    limits: crate::limits::Timeouts,
}

impl Read for Deadlined<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        let budget = if let Some(deadline) = self.timing.hello_deadline.get() {
            deadline.saturating_duration_since(now)
        } else if let Some(started) = self.timing.frame_started.get() {
            Duration::from_millis(self.limits.frame_read_ms)
                .saturating_sub(now.saturating_duration_since(started))
        } else {
            self.clock
                .remaining(Duration::from_millis(self.limits.idle_ms))
        };
        if budget.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(budget))?;
        let read = stage_core::io_retry::read(&mut &*self.stream, buf)?;
        if read > 0 && self.timing.frame_started.get().is_none() {
            self.timing.frame_started.set(Some(Instant::now()));
        }
        Ok(read)
    }
}

/// What the reader needs to know about its connection.
struct Session<'a> {
    shared: &'a Shared,
    wire: &'a Wire<'a>,
    queue: &'a Queue,
    timing: &'a Timing,
    conn_id: u64,
    version: u64,
}

enum Next {
    Eof,
    Frame,
    Partial,
    TooLong,
    TimedOut(&'static str),
}

fn next_frame(
    reader: &mut BufReader<Deadlined<'_>>,
    timing: &Timing,
    line: &mut Vec<u8>,
) -> Result<Next, StageError> {
    match read_capped_line(reader, limits::MAX_REQUEST_FRAME_BYTES, line) {
        Ok(CappedLine::Line) => {
            let more = !reader.buffer().is_empty();
            timing.frame_started.set(more.then(Instant::now));
            Ok(Next::Frame)
        }
        Ok(CappedLine::Eof) => Ok(Next::Eof),
        Ok(CappedLine::Partial) => Ok(Next::Partial),
        Ok(CappedLine::TooLong) => Ok(Next::TooLong),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(Next::TimedOut(if timing.hello_deadline.get().is_some() {
                "handshake.timeout"
            } else if timing.frame_started.get().is_some() {
                "frame.timeout"
            } else {
                "idle.timeout"
            }))
        }
        Err(error) => Err(io_failure("read request frame", error)),
    }
}

/// Serve one accepted connection to completion and release its slot.
pub(crate) fn serve(shared: &Shared, stream: UnixStream, conn_id: u64) {
    let outcome = serve_connection(shared, &stream, conn_id);
    let removed = lock(&shared.streams).map(|mut streams| streams.remove(&conn_id));
    drop(stream.shutdown(std::net::Shutdown::Both));
    // The op loop has ended, so nothing can still be adding held state for this connection.
    let released = release_held(shared, conn_id);
    shared.connection_done();
    if let Some(error) = outcome.err().or(removed.err()).or(released.err()) {
        // If this write fails the journal's failed flag taints the session, so it is not silent.
        drop(shared.journal.record(
            "conn.error",
            json!({"conn_id": conn_id, "code": error.code.as_str()}),
        ));
    }
}

/// Undo everything a finished connection still holds, within `release_deadline_ms` (§6).
fn release_held(shared: &Shared, conn_id: u64) -> Result<(), StageError> {
    let items = shared.held.take_conn(conn_id)?;
    finish_release(shared, conn_id, &items)
}

/// Undo what one cancelled or timed-out op held (§1.7).
fn release_op(shared: &Shared, conn_id: u64, op_id: &str) -> Result<(), StageError> {
    let items = shared.held.take_op(conn_id, op_id)?;
    finish_release(shared, conn_id, &items)
}

fn finish_release(shared: &Shared, conn_id: u64, items: &[Held]) -> Result<(), StageError> {
    if items.is_empty() {
        return Ok(());
    }
    let started = Instant::now();
    let (failed, late) = release_with_deadline(shared, items);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis())
        .map_err(|_| invariant("release elapsed time overflow"))?;
    let data = json!({
        "conn_id": conn_id, "count": items.len(), "failed": failed, "late": late,
        "elapsed_ms": elapsed_ms,
    });
    shared.journal.record("input.released", data.clone())?;
    shared
        .events
        .emit(EventKind::InputReleased, None, data.clone())?;
    if failed > 0 || late {
        // Input may still be held on the platform: taint the session and say so.
        shared.release_failed.store(true, Ordering::SeqCst);
        shared.journal.record("release.late", data.clone())?;
        shared.events.emit(EventKind::SessionTainted, None, data)?;
    }
    Ok(())
}

/// Release every item on a helper thread and give up at `release_deadline_ms`: a backend that
/// hangs cannot hold the connection (or `close`) hostage. Returns (failed count, gave up).
fn release_with_deadline(shared: &Shared, items: &[Held]) -> (usize, bool) {
    let backend = Arc::clone(&shared.backend);
    let owned = items.to_vec();
    let outcome = Arc::new((Mutex::new(None::<usize>), Condvar::new()));
    let reporter = Arc::clone(&outcome);
    std::thread::spawn(move || {
        let failed = owned
            .iter()
            .filter(|held| backend.release(held).is_err())
            .count();
        // The slot is plain data, so a poisoned lock is still safe to fill.
        *reporter
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(failed);
        reporter.1.notify_all();
    });
    let Ok(slot) = outcome.0.lock() else {
        return (items.len(), true);
    };
    let waited = outcome.1.wait_timeout_while(
        slot,
        Duration::from_millis(shared.timeouts.release_ms),
        |slot| slot.is_none(),
    );
    match waited {
        Ok((slot, _)) => match *slot {
            Some(failed) => (failed, false),
            None => (items.len(), true),
        },
        Err(_) => (items.len(), true),
    }
}

fn serve_connection(shared: &Shared, stream: &UnixStream, conn_id: u64) -> Result<(), StageError> {
    stream
        .set_write_timeout(Some(Duration::from_millis(shared.timeouts.write_ms)))
        .map_err(|error| io_failure("set write timeout", error))?;
    lock(&shared.streams)?.insert(
        conn_id,
        stream
            .try_clone()
            .map_err(|error| io_failure("clone connection", error))?,
    );
    let wire = Wire::new(
        shared,
        stream
            .try_clone()
            .map_err(|error| io_failure("clone connection", error))?,
        conn_id,
    );
    let authorized = unix::peer_cred(stream)
        .map_err(|_| "peer credentials are unreadable")
        .and_then(|cred| peer::authorize_client(&cred, shared.euid));
    let peer_pid = match authorized {
        Ok(pid) => pid,
        Err(check) => {
            shared.journal.record(
                "auth.denied",
                json!({"conn_id": conn_id, "check": "peer", "reason": check}),
            )?;
            return wire.send_error(None, 1, &denied());
        }
    };
    // A failed journal write has set the failed flag, so the session is tainted: say so.
    drop(shared.journal.record(
        "conn.open",
        json!({"conn_id": conn_id, "peer_pid": peer_pid}),
    ));
    if shared.tainted() {
        return wire.send_error(None, 1, &tainted_error());
    }
    let timing = Timing::default();
    timing.hello_deadline.set(Some(
        Instant::now() + Duration::from_millis(shared.timeouts.handshake_ms),
    ));
    let clock = Arc::new(IdleClock::new());
    let mut reader = BufReader::new(Deadlined {
        stream,
        clock: &clock,
        timing: &timing,
        limits: shared.timeouts,
    });
    let mut line = Vec::new();
    let version = {
        match next_frame(&mut reader, &timing, &mut line)? {
            Next::Eof => return Ok(()),
            Next::Partial => {
                return shared.journal.record(
                    "frame.partial",
                    json!({"conn_id": conn_id, "bytes": line.len()}),
                )
            }
            Next::TimedOut(event) => {
                return shared.journal.record(event, json!({"conn_id": conn_id}))
            }
            Next::TooLong => {
                let error = wire::frame_too_large_error(limits::MAX_REQUEST_FRAME_BYTES);
                return wire.send_error(None, 1, &error);
            }
            Next::Frame => {}
        }
        let value = match parse_serialized(shared, &line[..line.len() - 1]) {
            Ok(value) => value,
            Err(fault) => return wire.send_error(None, 1, &wire::frame_fault_error(fault)),
        };
        let request = match Request::from_value(value) {
            Ok(request) => request,
            Err(EnvelopeError { id, error }) => {
                // Deviation from §1.2 (recorded in §12): before `hello` an envelope fault closes
                // the connection; an unauthenticated peer gets no retries.
                return wire.send_error(id.as_deref(), 1, &error);
            }
        };
        if request.op != "hello" {
            return deny(shared, &wire, &request, conn_id, "hello_required");
        }
        match hello(shared, &request, conn_id) {
            Ok(HelloOutcome::Accepted { version, result }) => {
                wire.send(wire::ok_frame(&request.id, version, result, 0))?;
                version
            }
            Ok(HelloOutcome::Denied(check)) => {
                return deny(shared, &wire, &request, conn_id, check)
            }
            Err(error) => return wire.send_error(Some(&request.id), 1, &error),
        }
    };
    timing.hello_deadline.set(None);
    timing.frame_started.set(None);
    clock.mark_idle();
    let queue = Queue::new(Arc::clone(&clock), Arc::clone(&shared.meter));
    let outcome = std::thread::scope(|scope| {
        let executor = scope.spawn(|| execute(shared, &wire, &queue, stream, conn_id));
        let session = Session {
            shared,
            wire: &wire,
            queue: &queue,
            timing: &timing,
            conn_id,
            version,
        };
        let read = read_requests(&session, &mut reader, &mut line);
        if read.is_err() {
            queue.close();
        }
        let executed = executor
            .join()
            .unwrap_or_else(|_| Err(invariant("connection executor panicked")));
        read.and(executed)
    });
    queue.close();
    outcome
}

/// Parse one frame; parsing is serialized agent-wide so only one parse tree is ever in flight
/// (`limits::PARSE_PEAK_BYTES` counts once).
fn parse_serialized(shared: &Shared, bytes: &[u8]) -> Result<Value, wire::FrameFault> {
    let _gate = shared
        .parse_gate
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    wire::parse_frame(bytes)
}

fn read_requests(
    session: &Session<'_>,
    reader: &mut BufReader<Deadlined<'_>>,
    line: &mut Vec<u8>,
) -> Result<(), StageError> {
    let Session {
        shared,
        queue,
        timing,
        conn_id,
        version,
        ..
    } = *session;
    let idle = Duration::from_millis(shared.timeouts.idle_ms);
    loop {
        let reject = |id: Option<String>, error: StageError, fatal: bool| Entry::Reject {
            id,
            version,
            error,
            fatal,
        };
        match next_frame(reader, timing, line)? {
            Next::Eof => return queue.finish_input(),
            Next::Partial => {
                // Journal first: closing the queue ends the connection, and the record must
                // exist by the time the peer sees it closed.
                let recorded = shared.journal.record(
                    "frame.partial",
                    json!({"conn_id": conn_id, "bytes": line.len()}),
                );
                queue.close();
                return recorded;
            }
            // The idle clock only runs while nothing is queued or in flight, and restarts when the
            // last op ends: the read timed out on a stale budget, so re-read with a fresh one.
            Next::TimedOut("idle.timeout") if queue.busy()? || !queue.idle_expired(idle)? => {
                continue
            }
            Next::TimedOut(event) => {
                let recorded = shared.journal.record(event, json!({"conn_id": conn_id}));
                queue.close();
                return recorded;
            }
            Next::TooLong => {
                let error = wire::frame_too_large_error(limits::MAX_REQUEST_FRAME_BYTES);
                queue.push(reject(None, error, true))?;
                return queue.finish_input();
            }
            Next::Frame => {}
        }
        let value = match parse_serialized(shared, &line[..line.len() - 1]) {
            Ok(value) => value,
            Err(fault) => {
                queue.push(reject(None, wire::frame_fault_error(fault), true))?;
                return queue.finish_input();
            }
        };
        let request = match Request::from_value(value) {
            Ok(request) => request,
            Err(EnvelopeError { id, error }) => {
                queue.push(reject(id, error, false))?;
                continue;
            }
        };
        let entry = admit(session, request)?;
        if let Some(entry) = entry {
            if let Some((reason, queued_bytes)) = queue.full(entry.bytes())? {
                shared.journal.record(
                    "queue.full",
                    json!({"conn_id": conn_id, "reason": reason, "queued_bytes": queued_bytes}),
                )?;
            }
            if !queue.push(entry)? {
                return Ok(());
            }
        }
    }
}

/// Decide what a parsed request becomes: a runnable op, an immediate rejection (queued so the
/// answer keeps its place), or nothing when it was answered inline (`cancel`).
fn admit(session: &Session<'_>, request: Request) -> Result<Option<Entry>, StageError> {
    let Session {
        shared,
        wire,
        queue,
        conn_id,
        version,
        ..
    } = *session;
    let reject = |request: &Request, error: StageError, fatal: bool| {
        Ok(Some(Entry::Reject {
            id: Some(request.id.clone()),
            version,
            error,
            fatal,
        }))
    };
    if request.v != version {
        return reject(&request, wire::bad_version_error(version), false);
    }
    if request.op == "hello" {
        shared.journal.record(
            "auth.denied",
            json!({"conn_id": conn_id, "check": "second_hello"}),
        )?;
        return reject(&request, denied(), true);
    }
    if request.op == CANCEL_OP {
        let outcome = cancel_target(&request.args).and_then(|target| queue.cancel(&target));
        let reply = match outcome {
            Ok(true) => Ok(json!({"state": "cancelled"})),
            Ok(false) => Ok(json!({"state": "not_found"})),
            Err(error) => Err(error),
        };
        match reply {
            Ok(result) => wire.send(wire::ok_frame(&request.id, version, result, 0))?,
            Err(error) => wire.send_error(Some(&request.id), version, &error)?,
        }
        return Ok(None);
    }
    if queue.has_id(&request.id)? {
        let error = StageError::new(
            ErrorCode::DriverConflict,
            Phase::Execute,
            "a request with this id is already queued or in flight",
        )
        .with_details(json!({"reason": "duplicate_id"}));
        return reject(&request, error, false);
    }
    let bytes = wire::estimate_object_bytes(&request.args) + request.id.len() + request.op.len();
    if bytes > limits::MAX_REQUEST_PARSED_BYTES {
        let error = wire::request_too_complex_error(limits::MAX_REQUEST_PARSED_BYTES);
        return reject(&request, error, false);
    }
    let timeout = match request.timeout_ms {
        Some(0) => {
            let error =
                wire::invalid_argument("/timeout_ms", "timeout_ms 0 is not valid for this op");
            return reject(&request, error, false);
        }
        Some(millis) => millis.min(limits::MAX_OP_TIMEOUT_MS),
        None => shared.timeouts.default_op_ms,
    };
    Ok(Some(Entry::Run {
        bytes,
        ctx: Arc::new(OpCtx::new(
            &request.id,
            Duration::from_millis(timeout),
            HeldScope::new(Arc::clone(&shared.held), conn_id, &request.id),
            shared.run_deadline,
        )),
        request,
    }))
}

fn cancel_target(args: &Map<String, Value>) -> Result<String, StageError> {
    wire::check_keys(args, &["target_id"])?;
    args.get("target_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| wire::invalid_argument("/args/target_id", "`target_id` must be a string"))
}

fn execute(
    shared: &Shared,
    wire: &Wire<'_>,
    queue: &Queue,
    stream: &UnixStream,
    conn_id: u64,
) -> Result<(), StageError> {
    let outcome = (|| {
        while let Some(entry) = queue.pop()? {
            match entry {
                Entry::Reject {
                    id,
                    version,
                    error,
                    fatal,
                } => {
                    wire.send_error(id.as_deref(), version, &error)?;
                    if fatal {
                        return Ok(());
                    }
                }
                Entry::Run { request, ctx, .. } => {
                    let started = Instant::now();
                    let result = run_op(shared, &request, &ctx, conn_id);
                    queue.finish()?;
                    if let Err(error) = &result {
                        if matches!(
                            error.code,
                            ErrorCode::CancelRequested | ErrorCode::TimeoutOperation
                        ) {
                            // Before the answer: the client must never see "cancelled" while
                            // input is still held.
                            release_op(shared, conn_id, &request.id)?;
                        }
                    }
                    match result {
                        Ok(value) => {
                            let elapsed = u64::try_from(started.elapsed().as_millis())
                                .map_err(|_| invariant("elapsed time overflow"))?;
                            wire.send(wire::ok_frame(&request.id, request.v, value, elapsed))?;
                        }
                        Err(error) => wire.send_error(Some(&request.id), request.v, &error)?,
                    }
                }
            }
        }
        Ok(())
    })();
    // Whatever ended the executor ends the connection: unblock the reader.
    queue.close();
    drop(stream.shutdown(std::net::Shutdown::Both));
    outcome
}

fn run_op(
    shared: &Shared,
    request: &Request,
    ctx: &OpCtx,
    conn_id: u64,
) -> Result<Value, StageError> {
    ctx.start()?;
    if shared.tainted() {
        return Err(tainted_error());
    }
    let class = match request.op.as_str() {
        "session.info" | EVENTS_POLL_OP => Some(OpClass::Read),
        other => shared.backend.op_class(other),
    };
    let outcome = match class {
        None => Err(StageError::new(
            ErrorCode::RequestUnknownOp,
            Phase::Parse,
            format!("unknown op `{}`", request.op),
        )),
        Some(class) => {
            shared.journal.record(
                "op.start",
                json!({"conn_id": conn_id, "id": shared.redactor.scrub_str(&request.id), "op": request.op}),
            )?;
            // A mutation holds the run-wide lane for the whole op; reads never wait for it.
            let lane = match class {
                OpClass::Mutation => Some(shared.lane.enter(ctx)?),
                OpClass::Read => None,
            };
            let result = dispatch(shared, request, ctx);
            drop(lane);
            result
        }
    };
    shared.journal.record(
        "op.end",
        json!({"conn_id": conn_id, "id": shared.redactor.scrub_str(&request.id), "ok": outcome.is_ok()}),
    )?;
    outcome
}

fn dispatch(shared: &Shared, request: &Request, ctx: &OpCtx) -> Result<Value, StageError> {
    match request.op.as_str() {
        "session.info" => wire::check_keys(&request.args, &[]).and_then(|()| {
            let info = shared.backend.session_info(ctx)?;
            serde_json::to_value(info).map_err(|error| invariant(format!("encode info: {error}")))
        }),
        EVENTS_POLL_OP => events_poll(shared, &request.args),
        other => shared.backend.call(other, &request.args, ctx),
    }
}

fn events_poll(shared: &Shared, args: &Map<String, Value>) -> Result<Value, StageError> {
    wire::check_keys(args, &["after_seq", "max"])?;
    let after = args
        .get("after_seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| wire::invalid_argument("/args/after_seq", "`after_seq` must be a number"))?;
    let max = match args.get("max") {
        None => limits::MAX_POLL_EVENTS,
        Some(value) => value
            .as_u64()
            .and_then(|max| usize::try_from(max).ok())
            .filter(|max| (1..=limits::MAX_POLL_EVENTS).contains(max))
            .ok_or_else(|| {
                wire::invalid_argument(
                    "/args/max",
                    &format!("`max` must be 1..={}", limits::MAX_POLL_EVENTS),
                )
            })?,
    };
    let polled = shared.events.poll(after, max)?;
    Ok(json!({"events": polled.events, "next_after_seq": polled.next_after_seq}))
}

fn deny(
    shared: &Shared,
    wire: &Wire<'_>,
    request: &Request,
    conn_id: u64,
    check: &str,
) -> Result<(), StageError> {
    shared
        .journal
        .record("auth.denied", json!({"conn_id": conn_id, "check": check}))?;
    wire.send_error(Some(&request.id), 1, &denied())
}

enum HelloOutcome {
    Accepted { version: u64, result: Value },
    Denied(&'static str),
}

fn string_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, StageError> {
    args.get(key).and_then(Value::as_str).ok_or_else(|| {
        wire::invalid_argument(
            &format!("/args/{key}"),
            &format!("`{key}` must be a string"),
        )
    })
}

fn range_arg(args: &Map<String, Value>) -> Result<(u64, u64), StageError> {
    let bad = || wire::invalid_argument("/args/protocol", "`protocol` must be {min,max}");
    let Some(Value::Object(range)) = args.get("protocol") else {
        return Err(bad());
    };
    wire::check_keys(range, &["min", "max"]).map_err(|_| bad())?;
    let min = range.get("min").and_then(Value::as_u64).ok_or_else(bad)?;
    let max = range.get("max").and_then(Value::as_u64).ok_or_else(bad)?;
    if min == 0 || min > max {
        return Err(bad());
    }
    Ok((min, max))
}

fn hello(shared: &Shared, request: &Request, conn_id: u64) -> Result<HelloOutcome, StageError> {
    wire::check_keys(
        &request.args,
        &["protocol", "run_id", "role", "token", "client"],
    )?;
    let client = range_arg(&request.args)?;
    let run_id = string_arg(&request.args, "run_id")?;
    let role = string_arg(&request.args, "role")?;
    let token = string_arg(&request.args, "token")?;
    if role != "client" {
        return Ok(HelloOutcome::Denied("role"));
    }
    if run_id != shared.run_id {
        return Ok(HelloOutcome::Denied("run_id"));
    }
    let Some(presented) = DriverToken::parse_hex(token) else {
        return Ok(HelloOutcome::Denied("token_format"));
    };
    if !shared.token.matches(&presented) {
        return Ok(HelloOutcome::Denied("token_value"));
    }
    let low = client.0.max(limits::PROTOCOL_MIN);
    let high = client.1.min(limits::PROTOCOL_MAX);
    if low > high {
        return Err(wire::protocol_unsupported(
            (limits::PROTOCOL_MIN, limits::PROTOCOL_MAX),
            client,
        ));
    }
    shared
        .journal
        .record("hello.ok", json!({"conn_id": conn_id, "protocol": high}))?;
    Ok(HelloOutcome::Accepted {
        version: high,
        result: json!({
            "protocol": high,
            "agent": {
                "version": env!("CARGO_PKG_VERSION"),
                "build_sha": option_env!("STAGE_BUILD_SHA").map_or_else(
                    || json!({"status": "unknown", "reason": "not stamped at build"}),
                    |sha| json!(sha),
                ),
            },
            "session_id": shared.session_id,
            "limits": limits::advertised(),
            "conn_id": format!("c{conn_id}"),
        }),
    })
}

/// Answer a connection over the cap with a conflict and close it (contract §1.3).
pub(crate) fn refuse_full(shared: &Shared, stream: &UnixStream, conn_id: u64) {
    let error = StageError::new(
        ErrorCode::DriverConflict,
        Phase::Execute,
        "the driver is serving its maximum number of connections",
    )
    .with_details(json!({"reason": "too_many_connections"}));
    // Only the owner gets an answer; anyone else is closed without a byte (§2.4 step 1).
    let authorized = unix::peer_cred(stream)
        .map_err(|_| "peer credentials are unreadable")
        .and_then(|cred| peer::authorize_client(&cred, shared.euid));
    if let Err(check) = authorized {
        drop(shared.journal.record(
            "auth.denied",
            json!({"conn_id": conn_id, "check": "peer", "reason": check}),
        ));
        drop(stream.shutdown(std::net::Shutdown::Both));
        return;
    }
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    drop(
        shared
            .journal
            .record("conn.refused", json!({"conn_id": conn_id})),
    );
    drop(stream.set_write_timeout(Some(Duration::from_millis(shared.timeouts.write_ms))));
    drop(Wire::new(shared, writer, conn_id).send_error(None, 1, &error));
    drop(stream.shutdown(std::net::Shutdown::Both));
}
