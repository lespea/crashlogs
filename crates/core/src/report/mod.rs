//! Debugging-side analysis of a crashlogs archive (`crashlogs-report.exe`).
//!
//! The collector's own `analysis.rs` writes SUMMARY.txt on the brother's PC from a few small
//! inputs. This module goes through *everything* in an unpacked archive (raw .evtx, dumps,
//! msinfo32, dxdiag, logs, ...) and writes `REPORT.md` + `report.json` next to it.
//!
//! # Architecture (contract for section authors)
//! - Each area is a [`Section`] in its own directory module under `src/report/<area>/`
//!   (`dumps`, `events`, `software`, `hardware`, plus the built-in `overview`). A section
//!   reads files through [`Archive`] only and never writes into the archive directory.
//! - [`Section::run`] returns a [`SectionReport`]:
//!   - `findings`: the conclusions, each with a [`Severity`] and a `score` (how strongly it
//!     points at a cause; 0 = informational). REPORT.md lists all findings of all sections
//!     sorted by severity, then score, at the top.
//!   - `markdown`: the section's own detailed chapter (use `###` and deeper headings; the
//!     framework writes the `##` heading).
//!   - `timeline`: dated events ([`TimelineEvent`]) merged across sections into one timeline,
//!     so crashes can be correlated with what happened before them.
//!   - `data`: free-form JSON for `report.json` (machine-readable, e.g. for a later tool).
//! - Sections run in parallel threads; a panic or `Err` in one is reported in REPORT.md and
//!   never stops the others. Missing files are normal (non-elevated run, offline mode,
//!   `--lite`): say what is missing in the markdown, don't fail.
//! - Everything in the archive is untrusted input from another PC: never panic on bad data,
//!   cap memory (files can be GBs), no unbounded recursion.
//! - Timestamps: UTC [`jiff::Timestamp`], displayed as RFC3339 `...Z`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};
use jiff::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::model::Manifest;
use crate::text::decode_text;

pub mod dumps;
pub mod events;
pub mod hardware;
mod overview;
pub mod software;

/// Every section, in REPORT.md order.
pub fn sections() -> Vec<Box<dyn Section>> {
    vec![
        Box::new(overview::Overview),
        Box::new(dumps::Dumps),
        Box::new(events::Events),
        Box::new(software::Software),
        Box::new(hardware::Hardware),
    ]
}

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Context, nothing wrong.
    Info,
    /// Worth knowing (unusual but not clearly a problem).
    Note,
    /// Probably a problem or a risk factor.
    Warn,
    /// Strong evidence of a problem.
    Bad,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Note => "NOTE",
            Severity::Warn => "WARN",
            Severity::Bad => "BAD",
        }
    }
}

/// One conclusion.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// One line, e.g. "7 BSODs: 0x50 PAGE_FAULT_IN_NONPAGED_AREA in nvlddmkm.sys (x5)".
    pub title: String,
    /// Evidence lines (keep each short; the section chapter has the full detail).
    pub details: Vec<String>,
    /// How strongly this points at the cause of the crashes (0 = context only, ~10 = strong).
    pub score: u32,
    /// Filled in by the framework: the section id.
    pub section: String,
}

impl Finding {
    pub fn new(severity: Severity, title: impl Into<String>) -> Finding {
        Finding {
            severity,
            title: title.into(),
            details: Vec::new(),
            score: 0,
            section: String::new(),
        }
    }
    pub fn detail(mut self, line: impl Into<String>) -> Finding {
        self.details.push(line.into());
        self
    }
    pub fn score(mut self, score: u32) -> Finding {
        self.score = score;
        self
    }
}

/// A dated event for the merged timeline.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineEvent {
    pub time: Timestamp,
    pub severity: Severity,
    /// Short source tag, e.g. "BSOD", "Kernel-Power 41", "driver install", "update".
    pub kind: String,
    pub text: String,
    /// Filled in by the framework: the section id.
    pub section: String,
}

impl TimelineEvent {
    pub fn new(
        time: Timestamp,
        severity: Severity,
        kind: impl Into<String>,
        text: impl Into<String>,
    ) -> TimelineEvent {
        TimelineEvent {
            time,
            severity,
            kind: kind.into(),
            text: text.into(),
            section: String::new(),
        }
    }
}

/// What a section returns.
#[derive(Debug, Default, Serialize)]
pub struct SectionReport {
    pub findings: Vec<Finding>,
    pub markdown: String,
    pub timeline: Vec<TimelineEvent>,
    pub data: serde_json::Value,
}

pub trait Section: Send + Sync {
    /// Short id, e.g. "dumps".
    fn id(&self) -> &'static str;
    /// Chapter title, e.g. "Crash dumps".
    fn title(&self) -> &'static str;
    fn run(&self, a: &Archive) -> Result<SectionReport>;
}

/// Read-only view of an unpacked archive. Paths are archive-relative with `/` separators
/// (as in PLAN.md / model.rs), e.g. `events/key_events.jsonl`.
pub struct Archive {
    pub root: PathBuf,
    /// manifest.json, if readable.
    pub manifest: Option<Manifest>,
    files: Vec<String>,
}

/// Default cap for [`Archive::read`] (bigger files: use [`Archive::path`] and stream).
pub const DEFAULT_READ_CAP: u64 = 256 << 20;

impl Archive {
    pub fn open(root: &Path) -> Result<Archive> {
        let meta = fs::metadata(root).with_context(|| format!("opening {}", root.display()))?;
        anyhow::ensure!(meta.is_dir(), "{} is not a directory", root.display());
        let mut files = Vec::new();
        for e in walkdir::WalkDir::new(root)
            .max_depth(12)
            .into_iter()
            .flatten()
        {
            if e.file_type().is_file()
                && let Ok(rel) = e.path().strip_prefix(root)
            {
                files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        files.sort();
        let mut a = Archive {
            root: root.to_path_buf(),
            manifest: None,
            files,
        };
        a.manifest = a.json(crate::model::MANIFEST_JSON);
        Ok(a)
    }

    /// Absolute path of `rel` (may not exist), with the platform's separators.
    pub fn path(&self, rel: &str) -> PathBuf {
        rel.split('/')
            .fold(self.root.clone(), |p, part| p.join(part))
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.files.binary_search_by(|f| f.as_str().cmp(rel)).is_ok()
    }

    /// All files, archive-relative, sorted.
    pub fn all_files(&self) -> &[String] {
        &self.files
    }

    /// Files whose path starts with `prefix` (e.g. `dumps/` or `events/raw/`), sorted.
    pub fn files(&self, prefix: &str) -> Vec<&str> {
        self.files
            .iter()
            .filter(|f| f.starts_with(prefix))
            .map(String::as_str)
            .collect()
    }

    /// File size in bytes.
    pub fn size(&self, rel: &str) -> Option<u64> {
        fs::metadata(self.path(rel)).ok().map(|m| m.len())
    }

    /// Whole file, if it exists and is at most [`DEFAULT_READ_CAP`] bytes.
    pub fn read(&self, rel: &str) -> Option<Vec<u8>> {
        self.read_capped(rel, DEFAULT_READ_CAP)
    }

    pub fn read_capped(&self, rel: &str, cap: u64) -> Option<Vec<u8>> {
        if self.size(rel)? > cap {
            return None;
        }
        fs::read(self.path(rel)).ok()
    }

    /// Text with BOM / UTF-16 / ANSI detection (see `ctx::decode_text`).
    pub fn text(&self, rel: &str) -> Option<String> {
        self.read(rel).map(|b| decode_text(&b))
    }

    pub fn json<T: DeserializeOwned>(&self, rel: &str) -> Option<T> {
        serde_json::from_str(&self.text(rel)?).ok()
    }
}

/// Section output plus bookkeeping.
#[derive(Debug, Serialize)]
pub struct SectionResult {
    pub id: String,
    pub title: String,
    pub duration_ms: u64,
    /// Set when the section failed or panicked.
    pub error: Option<String>,
    pub report: SectionReport,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated: Timestamp,
    pub archive_dir: String,
    pub sections: Vec<SectionResult>,
}

impl Report {
    /// All findings, most severe / highest score first.
    pub fn findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self
            .sections
            .iter()
            .flat_map(|s| &s.report.findings)
            .collect();
        v.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.score.cmp(&a.score)));
        v
    }

    /// The merged timeline, oldest first.
    pub fn timeline(&self) -> Vec<&TimelineEvent> {
        let mut v: Vec<&TimelineEvent> = self
            .sections
            .iter()
            .flat_map(|s| &s.report.timeline)
            .collect();
        v.sort_by_key(|e| e.time);
        v
    }
}

/// Run every section on the unpacked archive at `dir`.
pub fn analyze(dir: &Path) -> Result<Report> {
    let archive = Archive::open(dir)?;
    let sections = sections();
    let results: Vec<SectionResult> = std::thread::scope(|s| {
        let handles: Vec<_> = sections
            .iter()
            .map(|sec| {
                let a = &archive;
                let h = std::thread::Builder::new()
                    .name(format!("report:{}", sec.id()))
                    .stack_size(64 << 20)
                    .spawn_scoped(s, move || run_one(sec.as_ref(), a));
                (sec, h)
            })
            .collect();
        handles
            .into_iter()
            .map(|(sec, h)| match h {
                Ok(h) => h
                    .join()
                    .unwrap_or_else(|_| failed(sec.as_ref(), "panicked", 0)),
                Err(e) => failed(sec.as_ref(), &format!("could not start: {e}"), 0),
            })
            .collect()
    });
    Ok(Report {
        tool: "crashlogs-report".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated: Timestamp::now(),
        archive_dir: dir.display().to_string(),
        sections: results,
    })
}

fn failed(sec: &dyn Section, why: &str, ms: u64) -> SectionResult {
    SectionResult {
        id: sec.id().into(),
        title: sec.title().into(),
        duration_ms: ms,
        error: Some(why.into()),
        report: SectionReport::default(),
    }
}

fn run_one(sec: &dyn Section, a: &Archive) -> SectionResult {
    let t = Instant::now();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sec.run(a)));
    let ms = t.elapsed().as_millis() as u64;
    match res {
        Ok(Ok(mut report)) => {
            for f in &mut report.findings {
                f.section = sec.id().into();
            }
            for e in &mut report.timeline {
                e.section = sec.id().into();
            }
            SectionResult {
                id: sec.id().into(),
                title: sec.title().into(),
                duration_ms: ms,
                error: None,
                report,
            }
        }
        Ok(Err(e)) => failed(sec, &format!("{e:#}"), ms),
        Err(p) => {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            failed(sec, &format!("panicked: {msg}"), ms)
        }
    }
}

/// Max timeline rows in REPORT.md (all of them are in report.json).
const TIMELINE_ROWS: usize = 400;

/// REPORT.md text.
pub fn render_markdown(r: &Report) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "# crashlogs report\n");
    let _ = writeln!(
        s,
        "Generated {} by crashlogs-report {} from `{}`.\n",
        r.generated, r.version, r.archive_dir
    );
    let findings = r.findings();
    let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in &findings {
        *counts.entry(f.severity).or_default() += 1;
    }
    let _ = writeln!(s, "## Findings\n");
    let _ = writeln!(
        s,
        "{} BAD, {} WARN, {} NOTE, {} INFO.\n",
        counts.get(&Severity::Bad).unwrap_or(&0),
        counts.get(&Severity::Warn).unwrap_or(&0),
        counts.get(&Severity::Note).unwrap_or(&0),
        counts.get(&Severity::Info).unwrap_or(&0)
    );
    for f in findings.iter().filter(|f| f.severity >= Severity::Note) {
        let _ = writeln!(
            s,
            "- **[{}]** {} _({}{})_",
            f.severity.label(),
            md_line(&f.title),
            f.section,
            if f.score > 0 {
                format!(", score {}", f.score)
            } else {
                String::new()
            }
        );
        for d in &f.details {
            let _ = writeln!(s, "  - {}", md_line(d));
        }
    }
    let failed: Vec<_> = r.sections.iter().filter(|x| x.error.is_some()).collect();
    if !failed.is_empty() {
        let _ = writeln!(s, "\n**Sections that failed:**\n");
        for x in failed {
            let _ = writeln!(
                s,
                "- {}: {}",
                x.title,
                md_line(x.error.as_deref().unwrap_or(""))
            );
        }
    }
    let tl = r.timeline();
    if !tl.is_empty() {
        let _ = writeln!(s, "\n## Timeline\n");
        let start = tl.len().saturating_sub(TIMELINE_ROWS);
        if start > 0 {
            let _ = writeln!(
                s,
                "Last {TIMELINE_ROWS} of {} events (all in report.json).\n",
                tl.len()
            );
        }
        let _ = writeln!(s, "| time (UTC) | sev | kind | event |\n|---|---|---|---|");
        for e in &tl[start..] {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} |",
                e.time.strftime("%Y-%m-%d %H:%M:%S"),
                e.severity.label(),
                md_cell(&e.kind),
                md_cell(&e.text)
            );
        }
    }
    for x in &r.sections {
        let _ = writeln!(s, "\n## {}\n", x.title);
        if let Some(e) = &x.error {
            let _ = writeln!(s, "_Section failed: {}_\n", md_line(e));
        }
        let info: Vec<_> = x
            .report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .collect();
        for f in info {
            let _ = writeln!(s, "- {}", md_line(&f.title));
            for d in &f.details {
                let _ = writeln!(s, "  - {}", md_line(d));
            }
        }
        s.push_str(x.report.markdown.trim_end());
        s.push('\n');
    }
    s
}

fn md_line(t: &str) -> String {
    t.replace(['\r', '\n'], " ")
}

fn md_cell(t: &str) -> String {
    md_line(t).replace('|', "\\|")
}

/// Write REPORT.md and report.json into `dir`. Returns the REPORT.md path.
pub fn write(r: &Report, dir: &Path) -> Result<PathBuf> {
    let md = dir.join("REPORT.md");
    fs::write(&md, render_markdown(r)).with_context(|| format!("writing {}", md.display()))?;
    let json = dir.join("report.json");
    fs::write(&json, serde_json::to_vec_pretty(r)?)
        .with_context(|| format!("writing {}", json.display()))?;
    Ok(md)
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::path::PathBuf;

    /// A fresh temp dir for an archive fixture; removed when the guard drops.
    pub struct TempArchive(pub PathBuf);

    impl TempArchive {
        pub fn new(name: &str) -> TempArchive {
            let d = std::env::temp_dir().join(format!(
                "crashlogs-test-report-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            TempArchive(d)
        }
        /// Write `rel` (with `/`) relative to the archive root.
        pub fn put(&self, rel: &str, data: impl AsRef<[u8]>) -> &Self {
            let p = rel.split('/').fold(self.0.clone(), |p, part| p.join(part));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, data).unwrap();
            self
        }
        pub fn archive(&self) -> super::Archive {
            super::Archive::open(&self.0).unwrap()
        }
    }

    impl Drop for TempArchive {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_util::TempArchive;
    use super::*;

    struct Boom;
    impl Section for Boom {
        fn id(&self) -> &'static str {
            "boom"
        }
        fn title(&self) -> &'static str {
            "Boom"
        }
        fn run(&self, _a: &Archive) -> Result<SectionReport> {
            panic!("kaboom")
        }
    }

    #[test]
    fn archive_lists_and_reads() {
        let t = TempArchive::new("list");
        t.put("events/key_events.jsonl", "{}\n")
            .put("SUMMARY.txt", "hi");
        let a = t.archive();
        assert!(a.exists("events/key_events.jsonl"));
        assert_eq!(a.files("events/"), vec!["events/key_events.jsonl"]);
        assert_eq!(a.text("SUMMARY.txt").as_deref(), Some("hi"));
        assert!(a.manifest.is_none());
    }

    #[test]
    fn panicking_section_is_contained_and_report_renders() {
        let t = TempArchive::new("boom");
        let a = t.archive();
        let r = run_one(&Boom, &a);
        assert!(r.error.as_deref().unwrap().contains("kaboom"));
        let rep = analyze(&t.0).unwrap();
        let md = render_markdown(&rep);
        assert!(md.starts_with("# crashlogs report"));
        assert!(md.contains("## Overview"));
    }
}
