//! Opt-in request-local timings for native exec. Never log a request, payload or address.
//! Each trace aggregates fixed numeric fields, one bounded event after request completion.
use std::{cell::RefCell, collections::BTreeMap, sync::atomic::{AtomicU64, Ordering}, time::Instant};
use nexus_fabric::diag::{self, json};

const MAX_ATTEMPTS: usize = 12;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
type Marks = BTreeMap<&'static str, u64>;

#[cfg(not(target_arch = "wasm32"))]
fn enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("NEXUS_DIAG_EXEC_TIMING").as_deref() == Some(std::ffi::OsStr::new("1")))
}
#[cfg(target_arch = "wasm32")]
fn enabled() -> bool { false }

pub(super) struct Trace {
    started: Instant,
    id: u64,
    direction: u8,
    marks: Marks,
    attempts: Vec<Marks>,
    attempt: Option<usize>,
    overflow: bool,
    stdout_bytes: u64,
    stderr_bytes: u64,
}

pub(super) fn start_clock() -> Option<Instant> {
    enabled().then(Instant::now)
}

impl Trace {
    pub(super) fn new(started: Instant, direction: u8) -> Self {
        Self {
            started, id: NEXT_ID.fetch_add(1, Ordering::Relaxed), direction,
            marks: Marks::new(), attempts: Vec::new(), attempt: None,
            overflow: false, stdout_bytes: 0, stderr_bytes: 0,
        }
    }
    fn now_us(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
    pub(super) fn mark(&mut self, stage: &'static str) {
        self.mark_at(stage, self.now_us());
    }
    pub(super) fn mark_at(&mut self, stage: &'static str, at: u64) {
        self.marks.entry(stage).or_insert(at);
    }
    pub(super) fn last(&mut self, stage: &'static str) {
        let now = self.now_us();
        self.marks.insert(stage, now);
    }
    pub(super) fn begin_attempt(&mut self) {
        if self.attempts.len() == MAX_ATTEMPTS {
            self.overflow = true;
            self.attempt = None;
            return;
        }
        self.attempt = Some(self.attempts.len());
        self.attempts.push(Marks::new());
        self.attempt_mark("begin");
    }
    pub(super) fn attempt_mark(&mut self, stage: &'static str) {
        let now = self.now_us();
        if let Some(i) = self.attempt {
            self.attempts[i].entry(stage).or_insert(now);
        }
    }
    pub(super) fn output(&mut self, is_err: bool, bytes: usize) {
        if is_err {
            self.mark("first_stderr");
            self.last("last_stderr");
            self.stderr_bytes = self.stderr_bytes.saturating_add(bytes as u64);
        } else {
            self.mark("first_stdout");
            self.last("last_stdout");
            self.stdout_bytes = self.stdout_bytes.saturating_add(bytes as u64);
        }
    }
    fn projection(&self) -> diag::Value {
        // Local ID is only process-scoped, never a cross-host correlation key.
        let marked = |key| self.marks.contains_key(key);
        let terminal = if self.direction == 0 {
            marked("exit_enqueued")
        } else {
            marked("exit_flushed")
        };
        let outcome: u8 = if marked("timed_out") {
            2 // Deadline killed the command, even when a terminal frame arrived.
        } else if marked("truncated") {
            3
        } else if ["cancelled_or_lost", "stream_lost", "write_failed", "encode_failed", "exit_enqueue_failed"].into_iter().any(marked) {
            4 // Cancel/disconnect, never a completed execution.
        } else if ["spawn_failed", "resolve_failed", "open_failed", "invalid_reason", "authorize_failed", "not_dispatched"].into_iter().any(marked) {
            5
        } else if terminal && !self.overflow && marked("exit_success") {
            1
        } else if terminal && !self.overflow && marked("exit_failure") {
            6
        } else {
            0 // Incomplete/unknown including attempt overflow.
        };
        json!({
            "schema": 1, "local_id": self.id, "direction": self.direction,
            "local_execution": marked("local_execution"),
            "transport_terminal": terminal, "outcome": outcome,
            "marks_us": self.marks, "attempts_us": self.attempts,
            "attempt_overflow": self.overflow,
            "stdout_bytes": self.stdout_bytes, "stderr_bytes": self.stderr_bytes,
        })
    }
    pub(super) fn emit(self) {
        diag::emit("exec.timing_v1", self.projection());
    }
}

tokio::task_local! {
    pub(super) static OUT: RefCell<Option<Trace>>;
}

pub(super) fn with_out(f: impl FnOnce(&mut Trace)) {
    let _ = OUT.try_with(|slot| {
        if let Some(trace) = slot.borrow_mut().as_mut() {
            f(trace);
        }
    });
}

pub(super) fn finish_out() {
    if let Ok(Some(trace)) = OUT.try_with(|slot| slot.borrow_mut().take()) {
        trace.emit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_mark_and_bounded_attempts() {
        let mut t = Trace::new(Instant::now(), 0);
        t.mark_at("first_stdout", 2);
        t.mark_at("first_stdout", 9);
        for _ in 0..MAX_ATTEMPTS+1 { t.begin_attempt(); }
        assert_eq!(t.marks["first_stdout"], 2);
        assert_eq!(t.attempts.len(), MAX_ATTEMPTS);
        assert!(t.overflow && t.attempt.is_none());
        t.output(false, 4);
        t.output(true, 7);
        let p=t.projection();
        assert_eq!(p["stdout_bytes"], 4);
        assert_eq!(p["stderr_bytes"], 7);
        assert!(p["marks_us"].get("exit").is_none());
    }

    #[test]
    fn outcome_keeps_partial_deadline_and_cancel_distinct() {
        let mut t = Trace::new(Instant::now(), 0);
        assert_eq!(t.projection()["outcome"], 0);
        t.mark_at("exit_success", 1);
        assert_eq!(t.projection()["outcome"], 0);
        t.mark_at("exit_enqueued", 2);
        assert_eq!(t.projection()["outcome"], 1);
        assert_eq!(t.projection()["transport_terminal"], true);
        t.mark_at("timed_out", 3);
        assert_eq!(t.projection()["outcome"], 2);
        let mut cancelled = Trace::new(Instant::now(), 1);
        cancelled.mark_at("cancelled_or_lost", 1);
        assert_eq!(cancelled.projection()["outcome"], 4);
        assert_eq!(cancelled.projection()["transport_terminal"], false);
        let mut local = Trace::new(Instant::now(), 0);
        local.mark_at("local_execution", 1);
        assert_eq!(local.projection()["local_execution"], true);
        let mut failure = Trace::new(Instant::now(), 1);
        failure.mark_at("spawn_failed", 1);
        assert_eq!(failure.projection()["outcome"], 5);
        let mut overflow = Trace::new(Instant::now(), 0);
        for _ in 0..=MAX_ATTEMPTS { overflow.begin_attempt(); }
        overflow.mark_at("exit_success", 1);
        overflow.mark_at("exit_enqueued", 2);
        assert_eq!(overflow.projection()["outcome"], 0);
    }

    #[tokio::test]
    async fn request_scopes_remain_separate() {
        let a = OUT.scope(RefCell::new(Some(Trace::new(Instant::now(),0))), async {
            with_out(|t| t.output(false, 2));
            tokio::task::yield_now().await;
            with_out(|t| t.output(false, 4));
            OUT.with(|s| s.borrow_mut().take().unwrap())
        });
        let b = OUT.scope(RefCell::new(Some(Trace::new(Instant::now(),0))), async {
            with_out(|t| t.output(false, 8));
            tokio::task::yield_now().await;
            OUT.with(|s| s.borrow_mut().take().unwrap())
        });
        let (a,b)=tokio::join!(a,b);
        assert_ne!(a.id,b.id);
        assert_eq!(a.stdout_bytes,6);
        assert_eq!(b.stdout_bytes,8);
        // Missing scope is an intentional no-op.
        with_out(|_| panic!("unscoped trace"));
    }
}
