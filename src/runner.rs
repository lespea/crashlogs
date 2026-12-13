//! Collector trait and the runner: slow collectors run in parallel threads, fast ones one
//! after another on a worker thread; each is isolated with `catch_unwind` and has a time
//! budget. A thread cannot be killed, so a collector that overruns its budget is reported as
//! `timeout` and left running in the background (its subprocesses die once `Ctx::cancel` is
//! called before archiving).
//!
//! Files per collector: every staging path handed out by `Ctx::path`/`Ctx::dir` of the
//! collector's scoped `Ctx` (scope = collector name) is attributed to it; `fill_files`
//! resolves those into the manifest's `files` lists.

use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::ctx::Ctx;
use crate::model::{CollectorEntry, Status};

/// Whether a collector applies to this run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applicability {
    Yes,
    /// Printed as `[skip] name: reason` (e.g. "offline", "needs --deep").
    Skip(String),
}

impl Applicability {
    /// `Skip("offline")` in offline mode, `Yes` otherwise.
    pub fn live_only(ctx: &Ctx) -> Applicability {
        if ctx.target.is_offline() {
            Applicability::Skip("offline".into())
        } else {
            Applicability::Yes
        }
    }
}

/// What a successful collector reports. Any warning turns the status into `warn`.
#[derive(Debug, Default, Clone)]
pub struct CollectorReport {
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
}

impl CollectorReport {
    pub fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }
    pub fn warn(&mut self, s: impl Into<String>) {
        self.warnings.push(s.into());
    }
}

/// One unit of collection. Implementations must not panic on purpose, but if they do the
/// runner records it as `fail`.
pub trait Collector: Send + Sync {
    /// Short display name, unique; also the log scope and manifest key (e.g. "Event logs").
    fn name(&self) -> &'static str;
    /// Checked before running; return `Skip(reason)` to not run (e.g. live-only collectors
    /// offline: `Applicability::live_only(ctx)`).
    fn applies(&self, _ctx: &Ctx) -> Applicability {
        Applicability::Yes
    }
    /// Wall-clock budget, after which the runner stops waiting.
    fn budget(&self) -> Duration;
    /// Slow collectors start immediately in their own thread, in parallel with everything.
    fn slow(&self) -> bool {
        false
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport>;
}

thread_local! {
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Thread name prefix for collector threads; their panics are reported via the manifest
/// instead of stderr.
const THREAD_PREFIX: &str = "collector:";

/// Remember panic messages (with location) for the runner; print panics of other threads.
pub fn install_panic_hook() {
    panic::set_hook(Box::new(|info| {
        let msg = info.to_string().replace('\n', " ");
        let in_collector = thread::current()
            .name()
            .is_some_and(|n| n.starts_with(THREAD_PREFIX));
        if !in_collector {
            errln!("internal error: {msg}");
        }
        let _ = LAST_PANIC.try_with(|p| *p.borrow_mut() = Some(msg));
    }));
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Ok(Some(m)) = LAST_PANIC.try_with(|p| p.borrow_mut().take()) {
        return m;
    }
    payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".into())
}

type Outcome = Result<anyhow::Result<CollectorReport>, String>;

/// Run `f` with a panic guard; `Err(msg)` on panic.
fn guarded<F: FnOnce() -> anyhow::Result<CollectorReport>>(f: F) -> Outcome {
    panic::catch_unwind(AssertUnwindSafe(f)).map_err(|p| panic_message(p.as_ref()))
}

struct Job {
    name: &'static str,
    budget: Duration,
    started: Instant,
}

fn entry(name: &str, status: Status, dur: Duration, err: Option<String>) -> CollectorEntry {
    CollectorEntry {
        name: name.to_string(),
        status,
        duration_ms: dur.as_millis() as u64,
        notes: Vec::new(),
        warnings: Vec::new(),
        error: err,
        files: Vec::new(),
    }
}

/// Turn an outcome into a manifest entry and print the progress line.
fn finish(ctx: &Ctx, name: &str, outcome: Outcome, dur: Duration) -> CollectorEntry {
    let secs = dur.as_secs_f64();
    let e = match outcome {
        Ok(Ok(report)) => {
            let status = if report.warnings.is_empty() {
                Status::Ok
            } else {
                Status::Warn
            };
            let mut e = entry(name, status, dur, None);
            e.notes = report.notes;
            e.warnings = report.warnings;
            e
        }
        Ok(Err(err)) => entry(name, Status::Fail, dur, Some(format!("{err:#}"))),
        Err(panic_msg) => entry(
            name,
            Status::Fail,
            dur,
            Some(format!("panicked: {panic_msg}")),
        ),
    };
    match e.status {
        Status::Ok => outln!("[ok] {name} ({secs:.1}s)"),
        Status::Warn => {
            let more = e.warnings.len().saturating_sub(1);
            let extra = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            outln!("[warn] {name} ({secs:.1}s): {}{extra}", e.warnings[0]);
        }
        _ => outln!(
            "[fail] {name} ({secs:.1}s): {}",
            e.error.as_deref().unwrap_or("")
        ),
    }
    ctx.log(format!(
        "{name}: {:?} in {secs:.1}s; error={:?}; warnings={:?}; notes={:?}",
        e.status, e.error, e.warnings, e.notes
    ));
    e
}

/// Run all collectors; returns one entry per collector in input order (files not yet filled:
/// call [`fill_files`]).
pub fn run_all(ctx: &Ctx, collectors: Vec<Box<dyn Collector>>) -> Vec<CollectorEntry> {
    let collectors: Vec<Arc<dyn Collector>> = collectors.into_iter().map(Arc::from).collect();
    let mut results: Vec<Option<CollectorEntry>> = vec![None; collectors.len()];
    let (tx, rx) = mpsc::channel::<(usize, Outcome, Duration)>();

    let mut slow = Vec::new();
    let mut fast = VecDeque::new();
    for (i, c) in collectors.iter().enumerate() {
        let name = c.name();
        match guarded(|| match c.applies(&ctx.scoped(name)) {
            Applicability::Yes => Ok(CollectorReport::default()),
            Applicability::Skip(r) => Err(anyhow::anyhow!(r)),
        }) {
            Ok(Ok(_)) if c.slow() => slow.push(i),
            Ok(Ok(_)) => fast.push_back(i),
            Ok(Err(reason)) => {
                outln!("[skip] {name}: {reason}");
                ctx.log(format!("{name}: skipped: {reason}"));
                results[i] = Some(entry(
                    name,
                    Status::Skip,
                    Duration::ZERO,
                    Some(reason.to_string()),
                ));
            }
            Err(panic_msg) => {
                results[i] = Some(finish(ctx, name, Err(panic_msg), Duration::ZERO));
            }
        }
    }

    let mut running: HashMap<usize, Job> = HashMap::new();
    let start =
        |i: usize, running: &mut HashMap<usize, Job>, results: &mut Vec<Option<CollectorEntry>>| {
            let c = Arc::clone(&collectors[i]);
            let name = c.name();
            let cctx = ctx.scoped(name);
            let tx = tx.clone();
            cctx.log("start");
            let spawned = thread::Builder::new()
                .name(format!("{THREAD_PREFIX}{name}"))
                .spawn(move || {
                    let t = Instant::now();
                    let outcome = guarded(|| c.run(&cctx));
                    let _ = tx.send((i, outcome, t.elapsed()));
                });
            match spawned {
                Ok(_) => {
                    running.insert(
                        i,
                        Job {
                            name,
                            budget: collectors[i].budget(),
                            started: Instant::now(),
                        },
                    );
                }
                Err(e) => {
                    results[i] = Some(finish(
                        ctx,
                        name,
                        Ok(Err(anyhow::anyhow!("cannot start thread: {e}"))),
                        Duration::ZERO,
                    ));
                }
            }
        };

    for &i in &slow {
        start(i, &mut running, &mut results);
    }
    let mut current_fast: Option<usize> = None;
    loop {
        // Keep exactly one fast collector running at a time.
        while current_fast.is_none() {
            let Some(i) = fast.pop_front() else { break };
            start(i, &mut running, &mut results);
            if running.contains_key(&i) {
                current_fast = Some(i);
            }
        }
        if running.is_empty() {
            break;
        }
        let now = Instant::now();
        let wait = running
            .values()
            .map(|j| (j.started + j.budget).saturating_duration_since(now))
            .min()
            .unwrap_or(Duration::ZERO);
        match rx.recv_timeout(wait) {
            Ok((i, outcome, dur)) => {
                if let Some(job) = running.remove(&i) {
                    results[i] = Some(finish(ctx, job.name, outcome, dur));
                    if current_fast == Some(i) {
                        current_fast = None;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                let expired: Vec<usize> = running
                    .iter()
                    .filter(|(_, j)| now >= j.started + j.budget)
                    .map(|(&i, _)| i)
                    .collect();
                for i in expired {
                    if let Some(job) = running.remove(&i) {
                        let msg = format!(
                            "timed out after {}s, left running in background",
                            job.budget.as_secs()
                        );
                        outln!("[warn] {}: {msg}", job.name);
                        ctx.log(format!("{}: {msg}", job.name));
                        results[i] = Some(entry(
                            job.name,
                            Status::Timeout,
                            job.started.elapsed(),
                            Some(msg),
                        ));
                        if current_fast == Some(i) {
                            current_fast = None;
                        }
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    results
        .into_iter()
        .zip(&collectors)
        .map(|(r, c)| {
            r.unwrap_or_else(|| {
                entry(
                    c.name(),
                    Status::Fail,
                    Duration::ZERO,
                    Some("no result".into()),
                )
            })
        })
        .collect()
}

/// Run one closure (the analysis step) isolated like a collector, under scope `name`.
pub fn run_isolated<F>(ctx: &Ctx, name: &'static str, budget: Duration, f: F) -> CollectorEntry
where
    F: FnOnce(&Ctx) -> anyhow::Result<CollectorReport> + Send + 'static,
{
    let cctx = ctx.scoped(name);
    let (tx, rx) = mpsc::channel();
    let t = Instant::now();
    let spawned = thread::Builder::new()
        .name(format!("{THREAD_PREFIX}{name}"))
        .spawn(move || {
            let outcome = guarded(|| f(&cctx));
            let _ = tx.send(outcome);
        });
    let mut e = match spawned {
        Err(e) => finish(
            ctx,
            name,
            Ok(Err(anyhow::anyhow!("cannot start thread: {e}"))),
            t.elapsed(),
        ),
        Ok(_) => match rx.recv_timeout(budget) {
            Ok(outcome) => finish(ctx, name, outcome, t.elapsed()),
            Err(_) => {
                let msg = format!("timed out after {}s", budget.as_secs());
                outln!("[warn] {name}: {msg}");
                entry(name, Status::Timeout, t.elapsed(), Some(msg))
            }
        },
    };
    e.files = ctx.files_of(name);
    e
}

/// Fill each entry's `files` from what its scope wrote.
pub fn fill_files(ctx: &Ctx, entries: &mut [CollectorEntry]) {
    for e in entries {
        e.files = ctx.files_of(&e.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct T {
        name: &'static str,
        slow: bool,
        skip: bool,
        sleep_ms: u64,
        panic: bool,
        fail: bool,
        budget_ms: u64,
    }

    impl Collector for T {
        fn name(&self) -> &'static str {
            self.name
        }
        fn applies(&self, _ctx: &Ctx) -> Applicability {
            if self.skip {
                Applicability::Skip("test skip".into())
            } else {
                Applicability::Yes
            }
        }
        fn budget(&self) -> Duration {
            Duration::from_millis(self.budget_ms)
        }
        fn slow(&self) -> bool {
            self.slow
        }
        fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
            thread::sleep(Duration::from_millis(self.sleep_ms));
            if self.panic {
                panic!("boom");
            }
            if self.fail {
                anyhow::bail!("failed on purpose");
            }
            ctx.write_text(&format!("out/{}.txt", self.name), "x")?;
            let mut r = CollectorReport::default();
            if self.slow {
                r.warn("slow warning");
            }
            Ok(r)
        }
    }

    fn t(name: &'static str) -> T {
        T {
            name,
            slow: false,
            skip: false,
            sleep_ms: 0,
            panic: false,
            fail: false,
            budget_ms: 10_000,
        }
    }

    #[test]
    fn statuses() {
        install_panic_hook();
        let ctx = crate::ctx::tests::test_ctx("runner");
        let cs: Vec<Box<dyn Collector>> = vec![
            Box::new(t("ok")),
            Box::new(T {
                slow: true,
                sleep_ms: 100,
                ..t("slowwarn")
            }),
            Box::new(T {
                skip: true,
                ..t("skipped")
            }),
            Box::new(T {
                panic: true,
                ..t("panics")
            }),
            Box::new(T {
                fail: true,
                ..t("fails")
            }),
            Box::new(T {
                sleep_ms: 30_000,
                budget_ms: 1_000,
                ..t("hangs")
            }),
            Box::new(T {
                sleep_ms: 10,
                ..t("after")
            }),
        ];
        let t0 = Instant::now();
        let mut e = run_all(&ctx, cs);
        assert!(
            t0.elapsed() < Duration::from_secs(8),
            "runner waited for the hung collector"
        );
        fill_files(&ctx, &mut e);
        let st: Vec<Status> = e.iter().map(|e| e.status).collect();
        assert_eq!(
            st,
            [
                Status::Ok,
                Status::Warn,
                Status::Skip,
                Status::Fail,
                Status::Fail,
                Status::Timeout,
                Status::Ok
            ]
        );
        assert!(
            e[3].error.as_deref().is_some_and(|m| m.contains("boom")),
            "{:?}",
            e[3].error
        );
        assert_eq!(e[0].files.len(), 1);
        assert_eq!(e[0].files[0].path, "out/ok.txt");
        assert_eq!(e[6].files.len(), 1);
        let _ = std::fs::remove_dir_all(&ctx.staging);
    }
}
