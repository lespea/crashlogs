//! Collector trait and the runner: ONE queue ordered longest-[`Collector::expected`]-first,
//! at most `jobs` collectors running at once (default [`DEFAULT_JOBS`], `--jobs`), each on its
//! own thread, isolated with `catch_unwind`, with a time budget. A thread cannot be killed,
//! so a collector that overruns its budget is reported as `timeout`, left running in the
//! background and no longer counted against `jobs` (its subprocesses die once `Ctx::cancel`
//! is called).
//!
//! Files per collector: every staging path handed out by `Ctx::path`/`Ctx::dir` of the
//! collector's scoped `Ctx` (scope = collector name) is attributed to it. When a collector
//! finishes (ok/warn/fail) the runner hands its files off (`Ctx::hand_off`: the scope is
//! sealed) and calls `on_done(entry, true)`; main streams them into the archive. Timed-out
//! collectors are handled by [`Detached::settle`] at the end.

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
    /// Printed as `[skip] name: reason` (e.g. "offline", "skipped with --lite").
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
    /// Wall-clock budget, counted from the collector's own start, after which the runner
    /// stops waiting.
    fn budget(&self) -> Duration;
    /// Hint only: used by the default [`Collector::expected`] (slow ⇒ budget/4, else 1 s).
    fn slow(&self) -> bool {
        false
    }
    /// Typical run time on a normal PC. The runner starts collectors longest-expected-first
    /// so the long ones overlap with everything else.
    fn expected(&self) -> Duration {
        if self.slow() {
            self.budget() / 4
        } else {
            Duration::from_secs(1)
        }
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport>;
}

/// Default for `--jobs`: collectors running at once.
pub const DEFAULT_JOBS: usize = 4;

/// Called when a collector's files were handed off: `(entry, complete)`. `complete` is false
/// for collectors still running when the run ended (files possibly incomplete).
pub type OnDone<'a> = &'a mut dyn FnMut(&CollectorEntry, bool);

thread_local! {
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Thread name prefix for collector threads; their panics are reported via the manifest
/// instead of stderr.
pub const THREAD_PREFIX: &str = "collector:";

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
    // A panic caught elsewhere on this thread may have left a stale message.
    let _ = LAST_PANIC.try_with(|p| p.borrow_mut().take());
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
    let (line, note) = match e.status {
        Status::Ok => (format!("[ok] {name} ({secs:.1}s)"), None),
        Status::Warn => {
            let more = e.warnings.len().saturating_sub(1);
            let extra = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            (
                format!("[warn] {name} ({secs:.1}s): {}{extra}", e.warnings[0]),
                Some(e.warnings[0].clone()),
            )
        }
        _ => (
            format!(
                "[fail] {name} ({secs:.1}s): {}",
                e.error.as_deref().unwrap_or("")
            ),
            e.error.clone(),
        ),
    };
    report_done(name, e.status, secs, note, line);
    ctx.log(format!(
        "{name}: {:?} in {secs:.1}s; error={:?}; warnings={:?}; notes={:?}",
        e.status, e.error, e.warnings, e.notes
    ));
    e
}

/// Tell the UI a collector finished; `line` is its console progress line.
pub fn report_done(name: &str, status: Status, secs: f64, note: Option<String>, line: String) {
    crate::ui::emit(crate::ui::UiEvent::CollectorDone {
        name: name.to_string(),
        status,
        secs,
        note,
        line,
    });
}

/// Run all collectors with the default [`DEFAULT_JOBS`] and no streaming; returns one entry
/// per collector in input order. Files are filled for finished collectors; call
/// [`fill_files`] to refresh (e.g. for timed-out ones).
pub fn run_all(ctx: &Ctx, collectors: Vec<Box<dyn Collector>>) -> Vec<CollectorEntry> {
    run_streaming(ctx, collectors, DEFAULT_JOBS, &mut |_, _| {}).0
}

/// Message from a collector thread: (index, outcome, run time).
type Msg = (usize, Outcome, Duration);

/// Collectors that timed out and may still be running; see [`Detached::settle`].
pub struct Detached {
    rx: mpsc::Receiver<Msg>,
    /// index → (name, start)
    pending: HashMap<usize, (&'static str, Instant)>,
}

impl Detached {
    /// Names of the collectors still unaccounted for.
    pub fn pending(&self) -> Vec<&'static str> {
        let mut v: Vec<_> = self.pending.values().map(|p| p.0).collect();
        v.sort_unstable();
        v
    }

    /// Call after `ctx.cancel()`: waits up to `grace` for timed-out collectors to return,
    /// then hands off every timed-out collector's files: `on_done(entry, true)` for those
    /// that returned within the grace period, `on_done(entry, false)` (files noted "possibly
    /// incomplete") for those still running. Their scopes are sealed, so a thread that keeps
    /// running can no longer create staging files. `entries` is the result of
    /// [`run_streaming`] (indices must match).
    pub fn settle(
        mut self,
        ctx: &Ctx,
        grace: Duration,
        entries: &mut [CollectorEntry],
        on_done: OnDone<'_>,
    ) {
        let end = Instant::now() + grace;
        while !self.pending.is_empty() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match self.rx.recv_timeout(left) {
                Ok((i, _outcome, dur)) => {
                    if let Some((name, _)) = self.pending.remove(&i)
                        && let Some(e) = entries.get_mut(i)
                    {
                        late_finish(ctx, name, e, dur);
                        e.files = ctx.hand_off(name);
                        on_done(e, true);
                    }
                }
                Err(_) => break,
            }
        }
        let mut rest: Vec<_> = self.pending.drain().collect();
        rest.sort_by_key(|(i, _)| *i);
        for (i, (name, started)) in rest {
            let Some(e) = entries.get_mut(i) else {
                continue;
            };
            let msg = format!(
                "still running after {:.0}s when the run ended; its files were archived as they were (possibly incomplete)",
                started.elapsed().as_secs_f64()
            );
            ctx.log(format!("{name}: {msg}"));
            e.warnings.push(msg);
            ctx.seal_scope(name);
            for f in ctx.files_of(name) {
                ctx.note_file(&f.path, "possibly incomplete: collector timed out");
            }
            e.files = ctx.hand_off(name);
            on_done(e, false);
        }
    }
}

/// A timed-out collector returned after all: keep status `timeout`, add a note.
fn late_finish(ctx: &Ctx, name: &str, e: &mut CollectorEntry, dur: Duration) {
    let msg = format!(
        "finished after its budget, in {:.1}s; its files are complete",
        dur.as_secs_f64()
    );
    ctx.log(format!("{name}: {msg}"));
    e.notes.push(msg);
}

/// Run collectors from one queue, longest [`Collector::expected`] first, at most `jobs` at
/// once. When one finishes (ok/warn/fail, or later after a timeout) its files are handed off
/// (`Ctx::hand_off`, which seals its scope) and `on_done(entry, true)` is called on this
/// thread. Returns one entry per collector in input order, plus the collectors still
/// running after their timeout.
pub fn run_streaming(
    ctx: &Ctx,
    collectors: Vec<Box<dyn Collector>>,
    jobs: usize,
    on_done: OnDone<'_>,
) -> (Vec<CollectorEntry>, Detached) {
    let jobs = jobs.max(1);
    let collectors: Vec<Arc<dyn Collector>> = collectors.into_iter().map(Arc::from).collect();
    let mut results: Vec<Option<CollectorEntry>> = vec![None; collectors.len()];
    let (tx, rx) = mpsc::channel::<Msg>();

    let expected = |c: &Arc<dyn Collector>| {
        panic::catch_unwind(AssertUnwindSafe(|| c.expected())).unwrap_or(Duration::from_secs(1))
    };
    crate::ui::emit(crate::ui::UiEvent::Planned(
        collectors
            .iter()
            .map(|c| (c.name().to_string(), expected(c).as_secs_f64()))
            .collect(),
    ));
    let mut queue: Vec<(usize, Duration)> = Vec::new();
    for (i, c) in collectors.iter().enumerate() {
        let name = c.name();
        match guarded(|| match c.applies(&ctx.scoped(name)) {
            Applicability::Yes => Ok(CollectorReport::default()),
            Applicability::Skip(r) => Err(anyhow::anyhow!(r)),
        }) {
            Ok(Ok(_)) => queue.push((i, expected(c))),
            Ok(Err(reason)) => {
                report_done(
                    name,
                    Status::Skip,
                    0.0,
                    Some(reason.to_string()),
                    format!("[skip] {name}: {reason}"),
                );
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
    // Longest first; stable, so equal estimates keep registration order.
    queue.sort_by_key(|&(_, exp)| std::cmp::Reverse(exp));
    let mut queue: VecDeque<usize> = queue.into_iter().map(|(i, _)| i).collect();
    ctx.log(format!(
        "runner: {} collectors queued, at most {jobs} at once, order: {}",
        queue.len(),
        queue
            .iter()
            .map(|&i| collectors[i].name())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    let mut running: HashMap<usize, Job> = HashMap::new();
    let mut timed_out: HashMap<usize, (&'static str, Instant)> = HashMap::new();
    let start =
        |i: usize, running: &mut HashMap<usize, Job>, results: &mut Vec<Option<CollectorEntry>>| {
            let c = Arc::clone(&collectors[i]);
            let name = c.name();
            let cctx = ctx.scoped(name);
            let tx = tx.clone();
            cctx.log("start");
            crate::ui::emit(crate::ui::UiEvent::CollectorStarted(name.to_string()));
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

    loop {
        while running.len() < jobs {
            let Some(i) = queue.pop_front() else { break };
            if ctx.is_cancelled() {
                // The person stopped the run: don't start anything new.
                let name = collectors[i].name();
                let why = "not started: the run was stopped";
                ctx.log(format!("{name}: {why}"));
                report_done(
                    name,
                    Status::Skip,
                    0.0,
                    Some(why.into()),
                    format!("[skip] {name}: {why}"),
                );
                let mut e = entry(name, Status::Skip, Duration::ZERO, Some(why.into()));
                e.files = ctx.hand_off(name);
                on_done(&e, true);
                results[i] = Some(e);
                continue;
            }
            start(i, &mut running, &mut results);
            if let Some(e) = &mut results[i] {
                // Could not start: nothing to hand off but the (empty) file list.
                e.files = ctx.hand_off(&e.name);
                on_done(e, true);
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
                    let mut e = finish(ctx, job.name, outcome, dur);
                    e.files = ctx.hand_off(job.name);
                    on_done(&e, true);
                    results[i] = Some(e);
                } else if let Some((name, _)) = timed_out.remove(&i)
                    && let Some(e) = &mut results[i]
                {
                    late_finish(ctx, name, e, dur);
                    e.files = ctx.hand_off(name);
                    on_done(e, true);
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
                        report_done(
                            job.name,
                            Status::Timeout,
                            job.started.elapsed().as_secs_f64(),
                            Some(msg.clone()),
                            format!("[warn] {}: {msg}", job.name),
                        );
                        ctx.log(format!("{}: {msg}", job.name));
                        results[i] = Some(entry(
                            job.name,
                            Status::Timeout,
                            job.started.elapsed(),
                            Some(msg),
                        ));
                        timed_out.insert(i, (job.name, job.started));
                    }
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(tx);

    let entries = results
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
        .collect();
    (
        entries,
        Detached {
            rx,
            pending: timed_out,
        },
    )
}

/// Run one closure (the analysis step) isolated like a collector, under scope `name`.
pub fn run_isolated<F>(ctx: &Ctx, name: &'static str, budget: Duration, f: F) -> CollectorEntry
where
    F: FnOnce(&Ctx) -> anyhow::Result<CollectorReport> + Send + 'static,
{
    let cctx = ctx.scoped(name);
    let (tx, rx) = mpsc::channel();
    let t = Instant::now();
    crate::ui::emit(crate::ui::UiEvent::CollectorStarted(name.to_string()));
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
                report_done(
                    name,
                    Status::Timeout,
                    t.elapsed().as_secs_f64(),
                    Some(msg.clone()),
                    format!("[warn] {name}: {msg}"),
                );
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
        // A finished collector's scope is sealed.
        assert!(ctx.scoped("ok").path("out/again.txt").is_err());
        let _ = std::fs::remove_dir_all(&ctx.staging);
    }

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct Track {
        started: Mutex<Vec<&'static str>>,
        now: AtomicUsize,
        max: AtomicUsize,
    }

    /// Records start order and concurrency; sleeps `sleep_ms`.
    struct Q {
        name: &'static str,
        expected_ms: u64,
        sleep_ms: u64,
        track: Arc<Track>,
    }

    impl Collector for Q {
        fn name(&self) -> &'static str {
            self.name
        }
        fn budget(&self) -> Duration {
            Duration::from_secs(30)
        }
        fn expected(&self) -> Duration {
            Duration::from_millis(self.expected_ms)
        }
        fn run(&self, _ctx: &Ctx) -> anyhow::Result<CollectorReport> {
            self.track.started.lock().unwrap().push(self.name);
            let n = self.track.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.track.max.fetch_max(n, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(self.sleep_ms));
            self.track.now.fetch_sub(1, Ordering::SeqCst);
            Ok(CollectorReport::default())
        }
    }

    #[test]
    fn longest_expected_first_and_cap() {
        let ctx = crate::ctx::tests::test_ctx("order");
        let track = Arc::new(Track::default());
        let q = |name, expected_ms| -> Box<dyn Collector> {
            Box::new(Q {
                name,
                expected_ms,
                sleep_ms: 150,
                track: Arc::clone(&track),
            })
        };
        let cs = vec![
            q("short", 10),
            q("long", 5000),
            q("mid", 300),
            q("tie-a", 100),
            q("tie-b", 100),
            q("longer", 9000),
        ];
        let mut done = Vec::new();
        let (e, _) = run_streaming(&ctx, cs, 2, &mut |e, complete| {
            assert!(complete);
            done.push(e.name.clone());
        });
        assert!(e.iter().all(|e| e.status == Status::Ok));
        // Every job sleeps the same time, so the two workers pop in pairs and
        // record their start from their own threads: order within a pair is
        // a race, the order of the pairs is not.
        let started = track.started.lock().unwrap().clone();
        assert_eq!(started.len(), 6, "{started:?}");
        let mut pairs: Vec<Vec<&str>> = started.chunks(2).map(|c| c.to_vec()).collect();
        pairs.iter_mut().for_each(|p| p.sort_unstable());
        assert_eq!(
            pairs,
            [["long", "longer"], ["mid", "tie-a"], ["short", "tie-b"]],
            "{started:?}"
        );
        assert_eq!(
            track.max.load(Ordering::SeqCst),
            2,
            "cap of 2 not respected"
        );
        assert_eq!(done.len(), 6);
        // Default expected(): slow ⇒ budget/4, otherwise 1s.
        assert_eq!(
            T {
                slow: true,
                budget_ms: 8000,
                ..t("x")
            }
            .expected(),
            Duration::from_secs(2)
        );
        assert_eq!(t("y").expected(), Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn stopped_run_starts_nothing_new() {
        // "Stop collecting" in the window cancels the Ctx: queued collectors are skipped
        // (and still handed off), running ones finish as usual.
        let ctx = crate::ctx::tests::test_ctx("stopped");
        ctx.cancel();
        let cs: Vec<Box<dyn Collector>> = vec![Box::new(t("a")), Box::new(t("b"))];
        let mut handed = Vec::new();
        let (e, detached) = run_streaming(&ctx, cs, 1, &mut |e, complete| {
            assert!(complete);
            handed.push(e.name.clone());
        });
        assert!(e.iter().all(|e| e.status == Status::Skip), "{e:?}");
        assert!(
            e[0].error
                .as_deref()
                .is_some_and(|m| m.contains("run was stopped"))
        );
        assert_eq!(handed, ["a", "b"]);
        assert!(detached.pending().is_empty());
        let _ = std::fs::remove_dir_all(&ctx.staging);
    }

    /// Writes files; `slow` waits (up to 10s) until `watch` is gone from staging.
    struct S {
        name: &'static str,
        expected_ms: u64,
        budget_ms: u64,
        files: &'static [(&'static str, usize)],
        watch: Option<&'static str>,
        seen_deleted: Arc<AtomicBool>,
        hang_ms: u64,
    }

    impl Collector for S {
        fn name(&self) -> &'static str {
            self.name
        }
        fn budget(&self) -> Duration {
            Duration::from_millis(self.budget_ms)
        }
        fn expected(&self) -> Duration {
            Duration::from_millis(self.expected_ms)
        }
        fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
            for (rel, n) in self.files {
                ctx.write_text(rel, &"z".repeat(*n))?;
            }
            if let Some(w) = self.watch {
                let p = ctx.staging.join(w.replace('/', "\\"));
                let end = Instant::now() + Duration::from_secs(10);
                while Instant::now() < end {
                    // Handed to the writer (listed for "big") and gone from staging.
                    let handed = ctx.files_of("big").iter().any(|f| f.path == w);
                    if handed && !p.exists() {
                        self.seen_deleted.store(true, Ordering::SeqCst);
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                ctx.write_text("slow/after.txt", "written after the big file was archived")?;
            }
            if self.hang_ms > 0 {
                thread::sleep(Duration::from_millis(self.hang_ms));
                // A detached, timed-out collector trying to write after the run ended.
                let _ = ctx.write_text("hang/late.txt", "too late");
            }
            Ok(CollectorReport::default())
        }
    }

    #[test]
    fn streaming_archive_end_to_end() {
        use crate::archive::{ArchiveWriter, Batch, BatchFile, WriterOptions};
        use crate::model::{self, FINAL_ENTRIES};
        install_panic_hook();
        let ctx = crate::ctx::tests::test_ctx("stream");
        let dest = ctx.staging.with_file_name(format!(
            "{}-out.tar.zst",
            ctx.staging.file_name().unwrap().to_string_lossy()
        ));
        let removed = Arc::new(Mutex::new(Vec::<String>::new()));
        let r2 = Arc::clone(&removed);
        let rctx = ctx.clone();
        let writer = ArchiveWriter::spawn(
            &ctx.staging,
            &dest,
            WriterOptions {
                level: 3,
                ..WriterOptions::default()
            },
            Some(Box::new(move |rel: &str| {
                rctx.staging_removed(rel);
                r2.lock().unwrap().push(rel.to_string());
            })),
        )
        .unwrap();
        let seen = Arc::new(AtomicBool::new(false));
        let s = |name: &'static str,
                 expected_ms: u64,
                 budget_ms: u64,
                 files: &'static [(&'static str, usize)],
                 watch: Option<&'static str>,
                 hang_ms: u64|
         -> Box<dyn Collector> {
            Box::new(S {
                name,
                expected_ms,
                budget_ms,
                files,
                watch,
                seen_deleted: Arc::clone(&seen),
                hang_ms,
            })
        };
        let cs = vec![
            s(
                "big",
                100,
                20_000,
                &[
                    ("dumps/big.bin", 2 << 20),
                    ("system/cim/Win32_BIOS.json", 10),
                ],
                None,
                0,
            ),
            s(
                "slow",
                5000,
                20_000,
                &[("slow/before.txt", 10)],
                Some("dumps/big.bin"),
                0,
            ),
            s("hang", 9000, 700, &[("hang/early.txt", 10)], None, 3_000),
        ];
        let mut on_done = |e: &CollectorEntry, complete: bool| {
            writer.send(Batch {
                label: e.name.clone(),
                files: e
                    .files
                    .iter()
                    .map(|f| BatchFile {
                        rel: f.path.clone(),
                        delete: complete && !model::is_analysis_input(&f.path),
                    })
                    .collect(),
                ignore_cap: false,
            });
        };
        let (mut entries, detached) = run_streaming(&ctx, cs, 4, &mut on_done);
        assert!(
            seen.load(Ordering::SeqCst),
            "big.bin was not archived+deleted while the slow collector ran"
        );
        assert_eq!(entries[2].status, Status::Timeout);
        assert_eq!(detached.pending(), ["hang"]);
        // Analysis inputs survive until the end; the big file is gone.
        assert!(ctx.staging.join(r"system\cim\Win32_BIOS.json").is_file());
        assert!(!ctx.staging.join(r"dumps\big.bin").exists());
        let (_, peak) = ctx.staged_bytes();
        assert!(peak >= 2 << 20);

        // "Analysis" writes the summary; then the end of the run.
        let actx = ctx.scoped("analysis");
        actx.write_text(model::SUMMARY_TXT, "summary").unwrap();
        actx.write_text(model::SUMMARY_JSON, "{}").unwrap();
        ctx.cancel();
        detached.settle(&ctx, Duration::from_millis(200), &mut entries, &mut on_done);
        assert!(
            entries[2]
                .warnings
                .iter()
                .any(|w| w.contains("possibly incomplete"))
        );
        assert!(entries[2].files.iter().all(|f| {
            f.note
                .as_deref()
                .is_some_and(|n| n.starts_with("possibly incomplete"))
        }));
        let st = writer.sync();
        assert!(st.failed.is_none());
        ctx.write_text(model::MANIFEST_JSON, "{}").unwrap();
        ctx.seal_all();
        ctx.close_log();
        writer.send(Batch {
            label: "final".into(),
            files: FINAL_ENTRIES
                .iter()
                .map(|f| BatchFile {
                    rel: f.to_string(),
                    delete: false,
                })
                .collect(),
            ignore_cap: true,
        });
        let info = writer.finish().unwrap();
        let names = crate::archive::entry_names(&info.path).unwrap();
        let pos = |n: &str| {
            names
                .iter()
                .position(|x| x == n)
                .unwrap_or_else(|| panic!("{n} missing: {names:?}"))
        };
        // Streamed in finishing order, timed-out collector after, final four last.
        assert!(pos("dumps/big.bin") < pos("slow/after.txt"));
        assert!(pos("slow/after.txt") < pos("hang/early.txt"));
        assert_eq!(names[names.len() - 4..], FINAL_ENTRIES);
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len(), "duplicate entries: {names:?}");
        // The detached thread wakes up after sealing: it can't write any more.
        thread::sleep(Duration::from_millis(3_500));
        assert!(!ctx.staging.join(r"hang\late.txt").exists());
        assert!(
            removed
                .lock()
                .unwrap()
                .contains(&"dumps/big.bin".to_string())
        );
        let _ = std::fs::remove_dir_all(&ctx.staging);
        let _ = std::fs::remove_file(&info.path);
    }
}
