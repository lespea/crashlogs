//! What the window shows, as a pure reducer over [`UiEvent`]s (no Win32 here, unit-tested).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::UiEvent;
use crate::model::Status;

/// Log lines kept for the scrolling tail.
pub const LOG_KEEP: usize = 300;
/// Share of the progress bar for the collectors; the rest is analysis and the archive end.
const COLLECT_SHARE: f64 = 0.92;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Collectors running, analysis, writing the archive.
    Collecting,
    /// The archive is written; the stability test may start.
    Done,
    /// Stability test running.
    Stress,
    /// Nothing more will happen: the Close button.
    Finished,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RowState {
    Waiting,
    Running(Instant),
    Done {
        status: Status,
        secs: f64,
        note: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub name: String,
    /// Expected seconds (progress weight).
    pub expected: f64,
    pub state: RowState,
}

/// How a row is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Waiting,
    Running,
    Ok,
    Warn,
    Bad,
    Skipped,
}

impl Row {
    /// (tag, time text, tone): `("running", "12s")`, `("ok", "1.2s")`, `("FAILED", ..)`.
    pub fn display(&self, now: Instant) -> (&'static str, String, Tone) {
        match &self.state {
            RowState::Waiting => ("waiting", String::new(), Tone::Waiting),
            RowState::Running(t) => (
                "running",
                format!("{}s", now.saturating_duration_since(*t).as_secs()),
                Tone::Running,
            ),
            RowState::Done { status, secs, .. } => {
                let t = format!("{secs:.1}s");
                match status {
                    Status::Ok => ("ok", t, Tone::Ok),
                    Status::Warn => ("warn", t, Tone::Warn),
                    Status::Fail => ("FAILED", t, Tone::Bad),
                    Status::Timeout => ("timed out", t, Tone::Bad),
                    Status::Skip => ("skipped", String::new(), Tone::Skipped),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArchiveView {
    pub files: Vec<PathBuf>,
    pub bytes: u64,
    pub secs: f64,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct StressView {
    pub minutes: u32,
    pub log: Option<PathBuf>,
    pub log_error: Option<String>,
    pub phases: Vec<(String, u64)>,
    pub step: usize,
    pub steps: usize,
    pub phase: String,
    pub phase_left: u64,
    pub phase_total: u64,
    pub total_left: u64,
    pub detail: String,
    pub errors: u64,
    pub checking: bool,
    /// "[1/3] Memory test: PASS 135.0s, ..." per finished phase.
    pub done_phases: Vec<String>,
}

impl StressView {
    pub fn total(&self) -> u64 {
        self.phases.iter().map(|p| p.1).sum()
    }
    /// Fraction of the whole test done (0..1).
    pub fn fraction(&self) -> f64 {
        let total = self.total();
        if total == 0 {
            return 0.0;
        }
        if self.checking {
            return 1.0;
        }
        (1.0 - self.total_left as f64 / total as f64).clamp(0.0, 1.0)
    }
    /// Fraction of the current phase done (0..1).
    pub fn phase_fraction(&self) -> f64 {
        if self.phase_total == 0 {
            return 0.0;
        }
        (1.0 - self.phase_left as f64 / self.phase_total as f64).clamp(0.0, 1.0)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StressResult {
    pub result: String,
    pub verdict: String,
    pub files: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GuiState {
    pub mode: String,
    pub admin: Option<bool>,
    pub days: u32,
    pub rows: Vec<Row>,
    pub activity: String,
    pub log: VecDeque<String>,
    pub stage: Stage,
    pub archive: Option<ArchiveView>,
    pub archive_error: Option<String>,
    pub stress: Option<StressView>,
    pub stress_skipped: Option<String>,
    pub result: Option<StressResult>,
    pub finished_ok: Option<bool>,
    /// The person asked to stop collecting (set by the window).
    pub cancelling: bool,
    /// The person asked to skip the stability test (set by the window).
    pub skipping: bool,
    pub started: Instant,
    /// Collection time (frozen when the archive is done).
    pub collect_secs: Option<f64>,
}

impl GuiState {
    pub fn new(now: Instant) -> GuiState {
        GuiState {
            mode: String::new(),
            admin: None,
            days: 0,
            rows: Vec::new(),
            activity: "Starting...".into(),
            log: VecDeque::new(),
            stage: Stage::Collecting,
            archive: None,
            archive_error: None,
            stress: None,
            stress_skipped: None,
            result: None,
            finished_ok: None,
            cancelling: false,
            skipping: false,
            started: now,
            collect_secs: None,
        }
    }

    fn row_mut(&mut self, name: &str) -> &mut Row {
        let i = match self.rows.iter().position(|r| r.name == name) {
            Some(i) => i,
            None => {
                self.rows.push(Row {
                    name: name.to_string(),
                    expected: 1.0,
                    state: RowState::Waiting,
                });
                self.rows.len() - 1
            }
        };
        &mut self.rows[i]
    }

    fn push_log(&mut self, s: &str) {
        // Multi-line messages (the console boxes start with "\n") become separate lines;
        // empty lines are dropped, the tail is short.
        for l in s.lines() {
            if !l.trim().is_empty() {
                self.log.push_back(l.trim_end().to_string());
            }
        }
        while self.log.len() > LOG_KEEP {
            self.log.pop_front();
        }
    }

    pub fn apply(&mut self, ev: UiEvent, now: Instant) {
        match ev {
            UiEvent::RunStarted { mode, admin, days } => {
                self.mode = mode;
                self.admin = Some(admin);
                self.days = days;
                self.activity = "Starting the collectors...".into();
            }
            UiEvent::Planned(list) => {
                for (name, expected) in list {
                    let r = self.row_mut(&name);
                    r.expected = expected.max(0.5);
                }
            }
            UiEvent::CollectorStarted(name) => {
                self.row_mut(&name).state = RowState::Running(now);
            }
            UiEvent::CollectorDone {
                name,
                status,
                secs,
                note,
                line,
            } => {
                self.row_mut(&name).state = RowState::Done { status, secs, note };
                self.push_log(&line);
            }
            // Not logged: the console lines that go with it already are.
            UiEvent::Activity(s) => self.activity = s,
            UiEvent::Log(s) | UiEvent::Error(s) => self.push_log(&s),
            UiEvent::ArchiveDone {
                files,
                bytes,
                secs,
                warning,
            } => {
                self.archive = Some(ArchiveView {
                    files,
                    bytes,
                    secs,
                    warning,
                });
                self.collect_secs = Some(secs);
                self.stage = Stage::Done;
                self.activity = "The file is saved.".into();
                // Anything still shown as running was left behind (timed out).
                for r in &mut self.rows {
                    if let RowState::Running(t) = r.state {
                        r.state = RowState::Done {
                            status: Status::Timeout,
                            secs: now.saturating_duration_since(t).as_secs_f64(),
                            note: None,
                        };
                    }
                }
            }
            UiEvent::ArchiveFailed(msg) => {
                self.push_log(&msg);
                self.archive_error = Some(msg);
                self.activity = "No file could be written.".into();
            }
            UiEvent::StressSkipped(reason) => {
                self.stress_skipped = Some(reason);
                self.stress = None;
                self.stage = self.stage.max(Stage::Done);
            }
            UiEvent::StressPlanned {
                minutes,
                log,
                log_error,
                phases,
            } => {
                let total = phases.iter().map(|p| p.1).sum();
                self.stress = Some(StressView {
                    minutes,
                    log,
                    log_error,
                    steps: phases.len(),
                    phases,
                    total_left: total,
                    ..StressView::default()
                });
                self.stage = Stage::Stress;
                self.activity = format!("Stability test ({minutes} min) running.");
            }
            UiEvent::StressProgress {
                step,
                steps,
                phase,
                phase_left,
                phase_total,
                total_left,
                detail,
                errors,
            } => {
                let s = self.stress.get_or_insert_with(StressView::default);
                s.step = step;
                s.steps = steps;
                s.phase = phase;
                s.phase_left = phase_left;
                s.phase_total = phase_total;
                s.total_left = total_left;
                s.detail = detail;
                s.errors = errors;
                self.stage = self.stage.max(Stage::Stress);
            }
            UiEvent::StressPhaseDone {
                step,
                steps,
                phase,
                summary,
            } => {
                let line = format!("[{step}/{steps}] {phase}: {summary}");
                self.push_log(&line);
                if let Some(s) = &mut self.stress {
                    s.done_phases.push(line);
                }
            }
            UiEvent::StressChecking(on) => {
                if let Some(s) = &mut self.stress {
                    s.checking = on;
                }
                if on {
                    self.activity = "Checking the Windows hardware error log...".into();
                }
            }
            UiEvent::StressDone {
                result,
                verdict,
                files,
            } => {
                self.push_log(&format!("STABILITY TEST: {result}"));
                self.result = Some(StressResult {
                    result,
                    verdict,
                    files,
                });
                self.stage = Stage::Finished;
                self.activity = "Finished.".into();
            }
            UiEvent::RunFinished { ok } => {
                self.finished_ok = Some(ok);
                self.stage = Stage::Finished;
                if self.collect_secs.is_none() {
                    self.collect_secs =
                        Some(now.saturating_duration_since(self.started).as_secs_f64());
                }
                if self.result.is_none() {
                    self.activity = if self.archive.is_some() {
                        "Finished.".into()
                    } else {
                        "Finished with errors (see the log below).".into()
                    };
                }
            }
        }
    }

    /// (finished, total) collectors; skipped ones count as neither.
    pub fn counts(&self) -> (usize, usize) {
        let skipped = |r: &&Row| {
            matches!(
                r.state,
                RowState::Done {
                    status: Status::Skip,
                    ..
                }
            )
        };
        let total = self.rows.iter().filter(|r| !skipped(r)).count();
        let done = self
            .rows
            .iter()
            .filter(|r| !skipped(r) && matches!(r.state, RowState::Done { .. }))
            .count();
        (done, total)
    }

    /// Overall progress 0..1 (collectors weighted by their expected run time).
    pub fn progress(&self, now: Instant) -> f64 {
        if self.stage >= Stage::Done || self.archive.is_some() {
            return 1.0;
        }
        let (mut sum, mut done) = (0.0f64, 0.0f64);
        for r in &self.rows {
            let w = r.expected.max(0.5);
            match &r.state {
                RowState::Done {
                    status: Status::Skip,
                    ..
                } => {}
                RowState::Done { .. } => {
                    sum += w;
                    done += w;
                }
                RowState::Running(t) => {
                    sum += w;
                    let el = now.saturating_duration_since(*t).as_secs_f64();
                    done += w * (el / w).min(0.95);
                }
                RowState::Waiting => sum += w,
            }
        }
        if sum <= 0.0 {
            return 0.0;
        }
        (done / sum * COLLECT_SHARE).clamp(0.0, COLLECT_SHARE)
    }

    /// "Event logs (raw) 34s, SMART disk health 2s" for what is running now.
    pub fn running_text(&self, now: Instant) -> String {
        let v: Vec<String> = self
            .rows
            .iter()
            .filter_map(|r| match r.state {
                RowState::Running(t) => Some(format!(
                    "{} {}s",
                    r.name,
                    now.saturating_duration_since(t).as_secs()
                )),
                _ => None,
            })
            .collect();
        v.join(", ")
    }

    /// What to send: the stability test's list once it is over, else the archive file(s).
    pub fn files_to_send(&self) -> Vec<PathBuf> {
        if let Some(r) = &self.result
            && !r.files.is_empty()
        {
            return r.files.clone();
        }
        self.archive
            .as_ref()
            .map(|a| a.files.clone())
            .unwrap_or_default()
    }

    /// Short "22 ok, 3 warnings, 1 failed, 2 skipped" summary of the finished collectors.
    pub fn summary(&self) -> String {
        let mut n = [0usize; 5];
        for r in &self.rows {
            if let RowState::Done { status, .. } = r.state {
                n[match status {
                    Status::Ok => 0,
                    Status::Warn => 1,
                    Status::Fail => 2,
                    Status::Timeout => 3,
                    Status::Skip => 4,
                }] += 1;
            }
        }
        let names = ["ok", "with warnings", "failed", "timed out", "skipped"];
        let parts: Vec<String> = n
            .iter()
            .zip(names)
            .filter(|(c, _)| **c > 0)
            .map(|(c, name)| format!("{c} {name}"))
            .collect();
        parts.join(", ")
    }

    /// Seconds since the run started (for the header while collecting).
    pub fn elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.started)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(name: &str, status: Status, secs: f64) -> UiEvent {
        UiEvent::CollectorDone {
            name: name.into(),
            status,
            secs,
            note: None,
            line: format!("[x] {name}"),
        }
    }

    #[test]
    fn collectors_and_progress() {
        let t0 = Instant::now();
        let mut s = GuiState::new(t0);
        s.apply(
            UiEvent::RunStarted {
                mode: "This PC (PC)".into(),
                admin: true,
                days: 30,
            },
            t0,
        );
        s.apply(
            UiEvent::Planned(vec![
                ("Event logs".into(), 30.0),
                ("SMART".into(), 2.0),
                ("Skipme".into(), 1.0),
                ("Short".into(), 0.0),
            ]),
            t0,
        );
        assert_eq!(s.rows.len(), 4);
        assert_eq!(s.rows[3].expected, 0.5, "minimum weight");
        assert_eq!(s.progress(t0), 0.0);
        assert_eq!(s.counts(), (0, 4));

        s.apply(
            UiEvent::CollectorDone {
                name: "Skipme".into(),
                status: Status::Skip,
                secs: 0.0,
                note: Some("offline".into()),
                line: "[skip] Skipme: offline".into(),
            },
            t0,
        );
        assert_eq!(s.counts(), (0, 3), "skipped ones don't count");
        s.apply(UiEvent::CollectorStarted("Event logs".into()), t0);
        let t10 = t0 + Duration::from_secs(10);
        assert_eq!(
            s.rows[0].display(t10),
            ("running", "10s".into(), Tone::Running)
        );
        assert_eq!(s.running_text(t10), "Event logs 10s");
        let p = s.progress(t10);
        // 10 of 30 s of a 32.5 s total, times the collection share.
        assert!((p - 10.0 / 32.5 * COLLECT_SHARE).abs() < 1e-9, "{p}");
        // A running collector never shows as complete.
        assert!(s.progress(t0 + Duration::from_secs(1000)) < COLLECT_SHARE);

        s.apply(done("Event logs", Status::Warn, 31.0), t10);
        s.apply(done("SMART", Status::Fail, 1.5), t10);
        s.apply(UiEvent::CollectorStarted("Short".into()), t10);
        assert_eq!(s.counts(), (2, 3));
        assert_eq!(s.rows[1].display(t10), ("FAILED", "1.5s".into(), Tone::Bad));
        assert_eq!(s.rows[2].display(t10).0, "skipped");
        // Unknown names (sensors, analysis) are added.
        s.apply(UiEvent::CollectorStarted("analysis".into()), t10);
        assert_eq!(s.rows.len(), 5);
        assert_eq!(s.log.back().map(String::as_str), Some("[x] SMART"));

        s.apply(
            UiEvent::ArchiveDone {
                files: vec![PathBuf::from(r"D:\a.tar.zst")],
                bytes: 10,
                secs: 40.0,
                warning: None,
            },
            t10,
        );
        assert_eq!(s.stage, Stage::Done);
        assert_eq!(s.progress(t10), 1.0);
        // Left running = timed out.
        assert_eq!(s.rows[3].display(t10).0, "timed out");
        assert_eq!(s.files_to_send(), [PathBuf::from(r"D:\a.tar.zst")]);
        assert_eq!(
            s.summary(),
            "1 with warnings, 1 failed, 2 timed out, 1 skipped"
        );
    }

    #[test]
    fn stress_flow() {
        let t0 = Instant::now();
        let mut s = GuiState::new(t0);
        s.apply(
            UiEvent::ArchiveDone {
                files: vec![PathBuf::from("a.tar.zst")],
                bytes: 1,
                secs: 1.0,
                warning: None,
            },
            t0,
        );
        s.apply(
            UiEvent::StressPlanned {
                minutes: 5,
                log: Some(PathBuf::from("a-stress.txt")),
                log_error: None,
                phases: vec![
                    ("Memory test".into(), 135),
                    ("CPU+memory load".into(), 75),
                    ("Per-core test".into(), 90),
                ],
            },
            t0,
        );
        assert_eq!(s.stage, Stage::Stress);
        let st = s.stress.as_ref().unwrap();
        assert_eq!((st.total(), st.steps, st.fraction()), (300, 3, 0.0));
        s.apply(
            UiEvent::StressProgress {
                step: 2,
                steps: 3,
                phase: "CPU+memory load".into(),
                phase_left: 25,
                phase_total: 75,
                total_left: 115,
                detail: "123 checks".into(),
                errors: 0,
            },
            t0,
        );
        let st = s.stress.as_ref().unwrap();
        assert!((st.phase_fraction() - 50.0 / 75.0).abs() < 1e-9);
        assert!((st.fraction() - 185.0 / 300.0).abs() < 1e-9);
        s.apply(
            UiEvent::StressPhaseDone {
                step: 2,
                steps: 3,
                phase: "CPU+memory load".into(),
                summary: "PASS 75.0s, 0 error(s)".into(),
            },
            t0,
        );
        assert_eq!(s.stress.as_ref().unwrap().done_phases.len(), 1);
        s.apply(UiEvent::StressChecking(true), t0);
        assert_eq!(s.stress.as_ref().unwrap().fraction(), 1.0);
        s.apply(
            UiEvent::StressDone {
                result: "CANCELLED".into(),
                verdict: "skipped".into(),
                files: vec![PathBuf::from("a.tar.zst"), PathBuf::from("a-stress.txt")],
            },
            t0,
        );
        assert_eq!(s.stage, Stage::Finished);
        assert_eq!(s.files_to_send().len(), 2);
        s.apply(UiEvent::RunFinished { ok: true }, t0);
        assert_eq!(s.finished_ok, Some(true));
        assert_eq!(s.activity, "Finished.");
    }

    #[test]
    fn skipped_test_and_failed_archive() {
        let t0 = Instant::now();
        let mut s = GuiState::new(t0);
        s.apply(UiEvent::ArchiveFailed("disk full".into()), t0);
        assert_eq!(s.stage, Stage::Collecting);
        assert_eq!(s.archive_error.as_deref(), Some("disk full"));
        s.apply(UiEvent::RunFinished { ok: false }, t0);
        assert_eq!(s.stage, Stage::Finished);
        assert!(s.activity.contains("errors"));
        assert!(s.files_to_send().is_empty());

        let mut s = GuiState::new(t0);
        s.apply(
            UiEvent::ArchiveDone {
                files: vec![PathBuf::from("a")],
                bytes: 1,
                secs: 1.0,
                warning: None,
            },
            t0,
        );
        s.apply(UiEvent::StressSkipped("on battery".into()), t0);
        assert_eq!(s.stage, Stage::Done);
        assert_eq!(s.stress_skipped.as_deref(), Some("on battery"));
    }

    #[test]
    fn log_tail_is_bounded_and_split() {
        let t0 = Instant::now();
        let mut s = GuiState::new(t0);
        s.apply(UiEvent::Log("\n####\n#   DONE\n".into()), t0);
        assert_eq!(s.log.len(), 2);
        for i in 0..(LOG_KEEP + 50) {
            s.apply(UiEvent::Log(format!("line {i}")), t0);
        }
        assert_eq!(s.log.len(), LOG_KEEP);
        assert_eq!(s.log.back().unwrap(), &format!("line {}", LOG_KEEP + 49));
    }
}
