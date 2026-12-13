//! Built-in section: what the archive is (host, mode, options), how the collection went, and
//! the collector's own SUMMARY verdicts (summary.json) carried over as findings.

use std::fmt::Write as _;

use anyhow::Result;
use serde_json::Value;

use super::{Archive, Finding, Section, SectionReport, Severity};
use crate::model::{SUMMARY_JSON, Status};

pub struct Overview;

impl Section for Overview {
    fn id(&self) -> &'static str {
        "overview"
    }
    fn title(&self) -> &'static str {
        "Overview"
    }

    fn run(&self, a: &Archive) -> Result<SectionReport> {
        let mut r = SectionReport::default();
        let mut md = String::new();
        let _ = writeln!(md, "{} files in the archive.\n", a.all_files().len());
        match &a.manifest {
            None => {
                r.findings.push(Finding::new(
                    Severity::Warn,
                    "manifest.json missing or unreadable: collection details unknown",
                ));
            }
            Some(m) => {
                let _ = writeln!(
                    md,
                    "- Host: `{}`, elevated: {}, crashlogs {}\n- Collected: {} .. {} ({:.0}s)\n- Mode: {} ({})\n- Options: {} days, lite {}\n",
                    m.host,
                    m.elevated,
                    m.version,
                    m.started,
                    m.finished,
                    m.duration_ms as f64 / 1000.0,
                    m.detection.target.describe(),
                    m.detection.reason,
                    m.options.days,
                    m.options.lite,
                );
                if !m.elevated {
                    r.findings.push(
                        Finding::new(
                            Severity::Note,
                            "Collected WITHOUT admin rights: several sources are missing or partial",
                        )
                        .detail("ask for a run with the UAC prompt accepted"),
                    );
                }
                let _ = writeln!(
                    md,
                    "| collector | status | time | notes |\n|---|---|---|---|"
                );
                for c in &m.collectors {
                    let note = c
                        .error
                        .clone()
                        .or_else(|| c.warnings.first().cloned())
                        .unwrap_or_default();
                    let _ = writeln!(
                        md,
                        "| {} | {:?} | {:.1}s | {} |",
                        c.name,
                        c.status,
                        c.duration_ms as f64 / 1000.0,
                        note.replace('|', "\\|").replace('\n', " ")
                    );
                    if matches!(c.status, Status::Fail | Status::Timeout) {
                        r.findings.push(
                            Finding::new(
                                Severity::Note,
                                format!(
                                    "Collector {} {:?}: its data is missing or partial",
                                    c.name, c.status
                                ),
                            )
                            .detail(note),
                        );
                    }
                }
                md.push('\n');
            }
        }
        // The collector-side verdicts (SUMMARY.txt), as findings so they rank with ours.
        if let Some(Value::Object(s)) = a.json::<Value>(SUMMARY_JSON) {
            let checks = s
                .get("sections")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|sec| sec.get("checks").and_then(Value::as_array))
                .flatten();
            for c in checks {
                let status = c.get("status").and_then(Value::as_str).unwrap_or("");
                let sev = match status.to_ascii_lowercase().as_str() {
                    "bad" => Severity::Bad,
                    "warn" => Severity::Warn,
                    _ => continue,
                };
                let title = c.get("title").and_then(Value::as_str).unwrap_or("?");
                let mut f = Finding::new(sev, format!("SUMMARY: {title}"));
                for e in c
                    .get("evidence")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .take(6)
                {
                    f = f.detail(e);
                }
                r.findings.push(f);
            }
            if let Some(ts) = s.get("top_suspects").and_then(Value::as_array) {
                let _ = writeln!(md, "### Collector's top suspects (SUMMARY.txt)\n");
                for t in ts {
                    let _ = writeln!(
                        md,
                        "{}. [{}] {} - {}",
                        t.get("rank").and_then(Value::as_u64).unwrap_or(0),
                        t.get("strength").and_then(Value::as_str).unwrap_or(""),
                        t.get("title").and_then(Value::as_str).unwrap_or(""),
                        t.get("evidence").and_then(Value::as_str).unwrap_or("")
                    );
                }
            }
        } else {
            let _ = writeln!(md, "_summary.json missing: no collector-side verdicts._");
        }
        r.markdown = md;
        Ok(r)
    }
}
