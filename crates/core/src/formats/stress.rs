//! The stability test's log file: format, parser and the verdict text the analysis looks
//! for. The test itself is the collector's (`crashlogs::stress`).
//!
//! # `<archive base>-stress.txt`
//!
//! Written next to the archive (fallback: the other output locations), APPEND-ONLY, every
//! write followed by `File::sync_all`, so a crash mid-test leaves a file that says where it
//! stopped. Lines (`KEY value`; parsed by [`parse`]):
//!
//! ```text
//! crashlogs stability test
//! VERSION 0.1.0
//! HOST MYPC
//! ARCHIVE crashlogs-MYPC-20261213-153440.tar.zst      ("none" for `crashlogs stress`)
//! STARTED 2026-12-13T15:40:02Z
//! PLANNED 5 min: memory 135s (31 threads, 20.1 GiB), mixed 75s (32 threads), per-core 90s (32 logical CPUs)
//! WHEA_BEFORE 3 WHEA-Logger events in the System log
//! PHASE memory START 2026-12-13T15:40:03Z
//! ERROR memory: thread 3, CPU 7, moving inversions, offset 0x1234560, expected 0x..., actual 0x..., flipped bits 0x8 (1 bit)
//! NOTE memory: ...
//! PHASE memory END FAIL 135.0s, 1 error(s), 512.3 GiB verified (3.80 GiB/s)
//! THERMAL ABORT 96 C at 2026-12-13T15:41:00Z               (only when it happened)
//! THROTTLING clock at 42% of max for 10s or more             (only when it happened)
//! WHEA_DURING 0 (17:0 18:0 19:0 47:0)                         (or WHEA_DURING ? <error>)
//! CAUSE none|memory|cpu|whea|thermal
//! VERDICT <one line for the human>
//! FINISHED 2026-12-13T15:45:10Z RESULT: PASS|FAIL|ABORTED
//! ```
//!
//! A file without `FINISHED` means the PC crashed (or the window was closed) during the test.
//! The next run's "Previous stress tests" collector archives these files and analysis.rs
//! reports them.

use jiff::Timestamp;

/// Verdict line of a memory failure (also recognised by the analysis).
pub const MEMORY_VERDICT: &str = "Memory/memory-controller instability likely: disable EXPO/XMP (or lower the RAM speed) and test again";

/// A parsed `-stress.txt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StressFile {
    pub archive: Option<String>,
    pub started: Option<String>,
    pub planned: Option<String>,
    pub finished: Option<String>,
    /// PASS | FAIL | ABORTED | CANCELLED (window closed / Ctrl+C)
    pub result: Option<String>,
    pub cause: Option<String>,
    pub verdict: Option<String>,
    /// Phases that were started, in order.
    pub phases_started: Vec<String>,
    /// `PHASE x END ...` lines without the `PHASE ` prefix.
    pub phases_ended: Vec<String>,
    pub error_lines: usize,
    pub thermal_abort: Option<String>,
    pub throttling: Option<String>,
    pub whea_during: Option<String>,
    /// `NOTE fault injection active`: a deliberate test, not a real error.
    pub injected: bool,
}

impl StressFile {
    pub fn started_time(&self) -> Option<Timestamp> {
        self.started.as_deref()?.trim().parse().ok()
    }
    /// The phase that was running when the file stopped (no END line).
    pub fn running_phase(&self) -> Option<&str> {
        let last = self.phases_started.last()?;
        let ended = self
            .phases_ended
            .iter()
            .any(|l| l.split_whitespace().next() == Some(last.as_str()));
        (!ended).then_some(last.as_str())
    }
}

pub fn parse(text: &str) -> StressFile {
    let mut f = StressFile::default();
    for raw in text.lines() {
        let l = raw.trim();
        let (key, rest) = l.split_once(' ').unwrap_or((l, ""));
        let rest = rest.trim().to_string();
        match key {
            "ARCHIVE" => f.archive = Some(rest),
            "STARTED" => f.started = Some(rest),
            "PLANNED" => f.planned = Some(rest),
            "CAUSE" => f.cause = Some(rest),
            "VERDICT" => f.verdict = Some(rest),
            "WHEA_DURING" => f.whea_during = Some(rest),
            "THROTTLING" => f.throttling = Some(rest),
            "THERMAL" => f.thermal_abort = Some(rest),
            "ERROR" => f.error_lines += 1,
            "NOTE" if rest.starts_with("fault injection") => f.injected = true,
            "PHASE" => {
                let mut w = rest.split_whitespace();
                match (w.next(), w.next()) {
                    (Some(name), Some("START")) => f.phases_started.push(name.to_string()),
                    (Some(_), Some("END")) => f.phases_ended.push(rest.clone()),
                    _ => {}
                }
            }
            "FINISHED" => {
                let (t, res) = match rest.split_once("RESULT:") {
                    Some((t, r)) => (t.trim().to_string(), Some(r.trim().to_string())),
                    None => (rest.clone(), None),
                };
                f.finished = Some(t);
                f.result = res;
            }
            _ => {}
        }
    }
    f
}
