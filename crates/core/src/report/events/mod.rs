//! Report section "Event logs and timeline": every raw .evtx in `events/raw/` (plus
//! `events/key_events.jsonl` for channels without a readable raw log): boot sessions and how
//! each ended, the crash catalogue, hardware/driver signals (WHEA, storage, services, GPU),
//! the change history (updates, drivers, programs, Windows builds), and what happened in the
//! 30 minutes before each crash.
//!
//! - [`load`]: reading (streaming, bounded memory, deadline, parallel big-stack threads).
//! - [`classify`]: what each event is, and the field extractors.
//! - [`sessions`]: boot session reconstruction.
//! - [`analyze`]: crash catalogue, groups, correlation, findings, timeline.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use anyhow::Result;
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

use super::{Archive, Section, SectionReport};

pub mod analyze;
pub mod classify;
pub mod load;
pub mod sessions;
#[cfg(test)]
mod tests;

use analyze::{Analysis, fmt_dur, sorted_groups, ts};
use load::{Loaded, Window};

/// Time budget for reading the logs (the rest of the section is fast).
const READ_BUDGET: Duration = Duration::from_secs(50);
/// Session table rows at most (newest kept).
const MAX_SESSION_ROWS: usize = 250;

pub struct Events;

impl Section for Events {
    fn id(&self) -> &'static str {
        "events"
    }
    fn title(&self) -> &'static str {
        "Event logs and timeline"
    }
    fn run(&self, a: &Archive) -> Result<SectionReport> {
        let (window, collected, days) = window_of(a);
        let t0 = Instant::now();
        let loaded = load::load(a, window, t0 + READ_BUDGET);
        let read_ms = t0.elapsed().as_millis() as u64;
        Ok(report(&loaded, collected, days, read_ms))
    }
}

/// The run window from the manifest: `--days` before the collection (plus a day of slack),
/// up to a day after it. Open if there is no manifest.
fn window_of(a: &Archive) -> (Window, Option<Timestamp>, Option<u32>) {
    let Some(m) = &a.manifest else {
        return (Window::default(), None, None);
    };
    let started = m.started.trim().parse::<Timestamp>().ok();
    let finished = m.finished.trim().parse::<Timestamp>().ok().or(started);
    let days = (m.options.days > 0).then_some(m.options.days);
    let start = match (started, days) {
        (Some(s), Some(d)) => s
            .checked_sub(SignedDuration::from_hours(24 * (i64::from(d) + 1)))
            .ok(),
        _ => None,
    };
    let end = finished.and_then(|f| f.checked_add(SignedDuration::from_hours(24)).ok());
    (Window { start, end }, finished, days)
}

/// Everything after loading (separate for tests).
pub fn report(
    l: &Loaded,
    collected: Option<Timestamp>,
    days: Option<u32>,
    read_ms: u64,
) -> SectionReport {
    let a = analyze::analyze(l, collected);
    let mut findings = analyze::findings(&a, l, days);
    let records: u64 = l.files.iter().map(|f| f.records).sum();
    let mut src = super::Finding::new(
        super::Severity::Info,
        format!(
            "Event logs: {} raw file(s), {records} records{}, {} kept for analysis, read in {:.1}s",
            l.files.len(),
            if l.jsonl_used > 0 {
                format!(" + {} key events from key_events.jsonl", l.jsonl_used)
            } else {
                String::new()
            },
            l.events.len(),
            read_ms as f64 / 1000.0
        ),
    );
    if let (Some(o), Some(n)) = (l.oldest, l.newest) {
        src = src.detail(format!("events from {} to {} (UTC)", ts(o), ts(n)));
    }
    findings.push(src);
    if l.partial {
        findings.push(
            super::Finding::new(
                super::Severity::Warn,
                "Event log reading stopped at the time limit: results are partial",
            )
            .detail("see the sources table in the event chapter"),
        );
    }
    if l.files.is_empty() && l.jsonl_used == 0 {
        findings.push(super::Finding::new(
            super::Severity::Note,
            "No event logs in the archive (events/raw/*.evtx and key_events.jsonl missing)",
        ));
    } else if !l.fallback_channels.is_empty() {
        findings.push(
            super::Finding::new(
                super::Severity::Note,
                format!(
                    "{} channel(s) only from key_events.jsonl (no readable raw .evtx): less detail",
                    l.fallback_channels.len()
                ),
            )
            .detail(l.fallback_channels.join(", ")),
        );
    }
    let bad_files: Vec<&load::FileStat> = l
        .files
        .iter()
        .filter(|f| f.error.is_some() && !f.stopped)
        .collect();
    if !bad_files.is_empty() {
        let mut fi = super::Finding::new(
            super::Severity::Note,
            format!(
                "{} event log file(s) unreadable or damaged",
                bad_files.len()
            ),
        );
        for b in bad_files.iter().take(5) {
            fi = fi.detail(format!("{}: {}", b.file, b.error.as_deref().unwrap_or("")));
        }
        findings.push(fi);
    }
    let timeline = analyze::timeline(&a);
    let markdown = markdown(&a, l, read_ms);
    let data = data_json(&a, l, read_ms);
    SectionReport {
        findings,
        markdown,
        timeline,
        data,
    }
}

fn cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

fn opt_ts(t: Option<Timestamp>) -> String {
    t.map(ts).unwrap_or_else(|| "?".into())
}

fn markdown(a: &Analysis, l: &Loaded, read_ms: u64) -> String {
    let mut s = String::new();
    // ---- sources
    let _ = writeln!(s, "### Sources\n");
    if l.files.is_empty() {
        let _ = writeln!(s, "_No raw .evtx files in events/raw/._\n");
    } else {
        let _ = writeln!(
            s,
            "Read in {:.1}s. Times are UTC.\n\n| file | MB | records | kept | outside window | bad | note |\n|---|---|---|---|---|---|---|",
            read_ms as f64 / 1000.0
        );
        for f in &l.files {
            let _ = writeln!(
                s,
                "| {} | {:.1} | {} | {} | {} | {} | {} |",
                cell(&f.file),
                f.bytes as f64 / 1_048_576.0,
                f.records,
                f.kept,
                f.outside_window,
                f.bad,
                cell(f.error.as_deref().unwrap_or(""))
            );
        }
        s.push('\n');
    }
    if l.jsonl_used > 0 || l.jsonl_bad > 0 {
        let _ = writeln!(
            s,
            "key_events.jsonl: {} events used for channel(s) without a raw log ({}), {} bad lines.\n",
            l.jsonl_used,
            l.fallback_channels.join(", "),
            l.jsonl_bad
        );
    }
    if l.capped > 0 {
        let _ = writeln!(
            s,
            "{} events beyond the per-type cap were counted but not analysed individually.\n",
            l.capped
        );
    }

    // ---- sessions
    let _ = writeln!(s, "### Boot sessions\n");
    if a.sessions.is_empty() {
        let _ = writeln!(s, "_No boot events found._\n");
    } else {
        let start = a.sessions.len().saturating_sub(MAX_SESSION_ROWS);
        if start > 0 {
            let _ = writeln!(
                s,
                "Newest {MAX_SESSION_ROWS} of {} sessions.\n",
                a.sessions.len()
            );
        }
        let _ = writeln!(
            s,
            "| # | boot | build | uptime | ended | end / last sign of life | state | detail |\n|---|---|---|---|---|---|---|---|"
        );
        for (i, x) in a.sessions.iter().enumerate().skip(start) {
            let ended = if x.end_kind.is_crash() {
                format!("**{}**", x.end_kind.label())
            } else {
                x.end_kind.label().to_string()
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                i + 1,
                x.boot.map(ts).unwrap_or_else(|| "(before logs)".into()),
                cell(x.build.as_deref().unwrap_or("")),
                x.uptime().map(fmt_dur).unwrap_or_default(),
                ended,
                opt_ts(x.end),
                x.state_at_end.unwrap_or(""),
                cell(&x.detail)
            );
        }
        s.push('\n');
    }

    // ---- crashes
    let _ = writeln!(s, "### System crashes\n");
    if a.crashes.is_empty() {
        let _ = writeln!(
            s,
            "_No BSOD, Kernel-Power 41 or unexpected shutdown in the logs._\n"
        );
    } else {
        let _ = writeln!(
            s,
            "| time (last sign of life) | kind | stop code | uptime | state | under load? | detail |\n|---|---|---|---|---|---|---|"
        );
        for c in &a.crashes {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} |",
                ts(c.time),
                c.kind.label(),
                c.code.map(classify::code_name).unwrap_or_default(),
                c.uptime_s
                    .map(|u| fmt_dur(SignedDuration::from_secs(u)))
                    .unwrap_or_default(),
                c.state
                    .unwrap_or(if c.after_wake { "after wake" } else { "" }),
                cell(c.under_load.as_deref().unwrap_or("")),
                cell(&c.detail)
            );
        }
        let _ = writeln!(s, "\nCrashes per day (UTC):\n");
        for (d, n) in &a.crashes_per_day {
            let _ = writeln!(s, "- {d}: {n} {}", "#".repeat((*n).min(40) as usize));
        }
        s.push('\n');

        let _ = writeln!(s, "### What happened before each crash (30 minutes)\n");
        for c in &a.crashes {
            let _ = writeln!(
                s,
                "**{} - {}{}**\n",
                ts(c.time),
                c.kind.label(),
                c.code
                    .map(|x| format!(" {}", classify::code_name(x)))
                    .unwrap_or_default()
            );
            if c.before.is_empty() {
                let _ = writeln!(s, "- nothing notable logged\n");
            } else {
                for b in &c.before {
                    let _ = writeln!(s, "- {}", b.replace(['\r', '\n'], " "));
                }
                s.push('\n');
            }
        }
        if let Some(o) = &a.onset {
            let _ = writeln!(s, "### Crash onset\n\n{o}\n");
            for c in &a.onset_changes {
                let _ = writeln!(s, "- {c}");
            }
            s.push('\n');
        }
    }

    // ---- hardware / drivers
    group_table(&mut s, "WHEA hardware errors", &sorted_groups(&a.whea), 30);
    if a.whea_total > 0 {
        let apics: Vec<String> = a
            .whea_apics
            .iter()
            .map(|(k, v)| format!("APIC {k}: {v}"))
            .collect();
        let _ = writeln!(s, "By processor: {}\n", apics.join(", "));
    }
    group_table(
        &mut s,
        "GPU driver resets (TDR) and GPU driver errors",
        &sorted_groups(&a.tdr),
        20,
    );
    group_table(&mut s, "LiveKernelEvents (WER)", &sorted_groups(&a.lke), 20);
    group_table(
        &mut s,
        "Application crashes (app | module, exception codes)",
        &sorted_groups(&a.app_crashes),
        25,
    );
    group_table(
        &mut s,
        "Application hangs",
        &sorted_groups(&a.app_hangs),
        15,
    );
    group_table(
        &mut s,
        ".NET runtime crashes",
        &sorted_groups(&a.dotnet),
        15,
    );
    group_table(
        &mut s,
        "Disk / storage / NTFS",
        &sorted_groups(&a.storage),
        25,
    );
    group_table(
        &mut s,
        "Crash dump configuration (volmgr)",
        &sorted_groups(&a.dump_problems),
        10,
    );
    group_table(
        &mut s,
        "Service failures (Service Control Manager)",
        &sorted_groups(&a.services),
        25,
    );
    group_table(
        &mut s,
        "Driver / device failures (Kernel-PnP)",
        &sorted_groups(&a.pnp_fail),
        15,
    );
    group_table(
        &mut s,
        "Thermal / throttling",
        &sorted_groups(&a.thermal),
        10,
    );
    group_table(&mut s, "Low memory", &sorted_groups(&a.resource), 5);
    group_table(&mut s, "Memory diagnostics", &sorted_groups(&a.memdiag), 5);
    group_table(&mut s, "Chkdsk", &sorted_groups(&a.chkdsk), 10);
    if !a.time_jumps.is_empty() {
        let _ = writeln!(s, "### Clock jumps (> 10 min)\n");
        for (t, r, j) in a.time_jumps.iter().take(30) {
            let _ = writeln!(
                s,
                "- {}: {} {} ({r})",
                ts(*t),
                if *j < 0 { "back" } else { "forward" },
                fmt_dur(SignedDuration::from_secs(j.abs()))
            );
        }
        s.push('\n');
    }

    // ---- changes
    let _ = writeln!(s, "### Change history\n");
    let shown: Vec<&analyze::Change> = a.changes.iter().filter(|c| c.what != "store app").collect();
    if shown.is_empty() {
        let _ = writeln!(
            s,
            "_No driver installs, updates or program installs logged._\n"
        );
    } else {
        let start = shown.len().saturating_sub(200);
        if start > 0 {
            let _ = writeln!(s, "Newest 200 of {}.\n", shown.len());
        }
        let _ = writeln!(s, "| time | what | detail |\n|---|---|---|");
        for c in &shown[start..] {
            let _ = writeln!(s, "| {} | {} | {} |", ts(c.time), c.what, cell(&c.text));
        }
        s.push('\n');
    }
    let _ = writeln!(
        s,
        "Also: {} Store app update(s), {} routine Defender/MSRT update(s) (not listed).\n",
        a.store_updates, a.routine_updates
    );
    if !a.update_failures.is_empty() {
        group_table(
            &mut s,
            "Failed updates (title, error codes)",
            &sorted_groups(&a.update_failures),
            15,
        );
    }
    if !a.servicing_days.is_empty() {
        let days: Vec<String> = a
            .servicing_days
            .iter()
            .map(|(d, n)| format!("{d}: {n}"))
            .collect();
        let _ = writeln!(
            s,
            "Servicing (Setup log) package state changes per day: {}\n",
            days.join(", ")
        );
    }

    // ---- top errors
    let top = analyze::top_errors(l, 30);
    if !top.is_empty() {
        let _ = writeln!(
            s,
            "### Most frequent Critical/Error events (all logs)\n\n| count | provider | id | level | first | last | meaning |\n|---|---|---|---|---|---|---|"
        );
        for t in top {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | {} |",
                t.count,
                cell(&t.provider),
                t.id,
                if t.level == 1 { "Critical" } else { "Error" },
                opt_ts(t.first),
                opt_ts(t.last),
                analyze::meaning(&t.provider, t.id)
            );
        }
        s.push('\n');
    }
    s
}

fn group_table(s: &mut String, title: &str, groups: &[&analyze::Group], max: usize) {
    if groups.is_empty() {
        return;
    }
    let _ = writeln!(
        s,
        "### {title}\n\n| count | what | first | last | extra |\n|---|---|---|---|---|"
    );
    for g in groups.iter().take(max) {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} |",
            g.count,
            cell(&g.key),
            ts(g.first),
            ts(g.last),
            cell(&g.extra.iter().cloned().collect::<Vec<_>>().join(", "))
        );
    }
    if groups.len() > max {
        let _ = writeln!(s, "\n_{} more not shown._", groups.len() - max);
    }
    s.push('\n');
}

fn data_json(a: &Analysis, l: &Loaded, read_ms: u64) -> serde_json::Value {
    let files: Vec<serde_json::Value> = l
        .files
        .iter()
        .map(|f| {
            json!({
                "file": f.file, "channel": f.channel, "bytes": f.bytes, "records": f.records,
                "kept": f.kept, "outside_window": f.outside_window, "bad": f.bad,
                "error": f.error, "stopped": f.stopped, "ms": f.ms,
            })
        })
        .collect();
    let top: Vec<serde_json::Value> = analyze::top_errors(l, 100)
        .into_iter()
        .map(|t| {
            json!({"provider": t.provider, "id": t.id, "level": t.level, "count": t.count,
                   "first": t.first, "last": t.last})
        })
        .collect();
    json!({
        "read_ms": read_ms,
        "partial": l.partial,
        "oldest": l.oldest,
        "newest": l.newest,
        "files": files,
        "key_events_used": l.jsonl_used,
        "fallback_channels": l.fallback_channels,
        "capped": l.capped,
        "analysis": a,
        "top_errors": top,
    })
}
