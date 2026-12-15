//! Stability tests: every `stress/*-stress.txt` (format and parser in `crate::formats::stress`) →
//! result, phases, errors per phase / logical CPU, WHEA during the test, crash during the test.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::json;

use super::Out;
use super::events::Ev;
use super::platform::Platform;
use super::util::{cut, fmt_ts, table};
use crate::model::{STRESS_DIR, STRESS_INDEX_JSON};
use crate::report::{Archive, Finding, Severity, TimelineEvent};

#[derive(Debug, Clone, Default, Serialize)]
pub struct StressRun {
    pub file: String,
    pub started: Option<Timestamp>,
    pub finished: Option<String>,
    /// PASS | FAIL | ABORTED | CANCELLED | UNFINISHED
    pub result: String,
    pub cause: Option<String>,
    pub verdict: Option<String>,
    pub planned: Option<String>,
    pub phases: Vec<String>,
    pub running_phase: Option<String>,
    pub errors_by_phase: BTreeMap<String, usize>,
    pub errors_by_cpu: BTreeMap<String, usize>,
    pub whea_during: Option<String>,
    pub whea_during_total: Option<u64>,
    pub thermal_abort: Option<String>,
    pub throttling: Option<String>,
    pub injected: bool,
    /// Kernel-Power 41 / EventLog 6008 within 2 h after the start of an unfinished run.
    pub crash_after: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct StressFacts {
    pub runs: usize,
    pub memory_errors: usize,
    pub cpu_errors: usize,
    pub crashed: usize,
    pub passed: usize,
    pub whea_during: u64,
}

/// `ERROR memory: thread 3, CPU 7, ...` → (phase, cpu).
fn error_line(l: &str) -> Option<(String, Option<String>)> {
    let rest = l.strip_prefix("ERROR ")?;
    let (phase, tail) = rest.split_once(':')?;
    let cpu = tail.split(',').find_map(|p| {
        p.trim()
            .strip_prefix("CPU ")
            .map(|c| c.trim().to_string())
            .filter(|c| c != "?")
    });
    Some((phase.trim().to_string(), cpu))
}

/// `, failed CPUs: 3 (x2), 5 (x1)` from a `PHASE x END` line.
fn failed_cpus(end: &str) -> Vec<(String, usize)> {
    let Some((_, list)) = end.split_once("failed CPUs:") else {
        return Vec::new();
    };
    list.split("),")
        .filter_map(|p| {
            let p = p.trim().trim_end_matches(')');
            let (cpu, n) = p.split_once("(x")?;
            Some((cpu.trim().to_string(), n.trim().parse().ok()?))
        })
        .collect()
}

pub fn parse_run(file: &str, text: &str, events: &[Ev]) -> StressRun {
    let f = crate::formats::stress::parse(text);
    let mut r = StressRun {
        file: file.to_string(),
        started: f.started_time(),
        finished: f.finished.clone(),
        result: f.result.clone().unwrap_or_else(|| "UNFINISHED".to_string()),
        cause: f.cause.clone(),
        verdict: f.verdict.clone(),
        planned: f.planned.clone(),
        phases: f.phases_ended.clone(),
        running_phase: f.running_phase().map(str::to_string),
        whea_during: f.whea_during.clone(),
        whea_during_total: f
            .whea_during
            .as_deref()
            .and_then(|w| w.split_whitespace().next())
            .and_then(|n| n.parse().ok()),
        thermal_abort: f.thermal_abort.clone(),
        throttling: f.throttling.clone(),
        injected: f.injected,
        ..Default::default()
    };
    for l in text.lines().map(str::trim) {
        if let Some((phase, cpu)) = error_line(l) {
            *r.errors_by_phase.entry(phase).or_default() += 1;
            if let Some(c) = cpu {
                *r.errors_by_cpu.entry(c).or_default() += 1;
            }
        }
    }
    // END lines carry the full counts (ERROR lines stop after the first 100 per phase).
    for end in &f.phases_ended {
        let mut w = end.split_whitespace();
        let phase = w.next().unwrap_or("?").to_string();
        if let Some(n) = end
            .split(',')
            .find_map(|p| p.trim().strip_suffix(" error(s)"))
            .and_then(|p| p.rsplit(' ').next())
            .and_then(|n| n.parse::<usize>().ok())
        {
            let e = r.errors_by_phase.entry(phase).or_default();
            *e = (*e).max(n);
        }
        for (cpu, n) in failed_cpus(end) {
            let e = r.errors_by_cpu.entry(cpu).or_default();
            *e = (*e).max(n);
        }
    }
    r.errors_by_phase.retain(|_, n| *n > 0);
    if r.finished.is_none()
        && let Some(st) = r.started
    {
        r.crash_after = events
            .iter()
            .filter(|e| {
                (e.prov == "kernel-power" && e.id == 41) || (e.prov == "eventlog" && e.id == 6008)
            })
            .filter_map(|e| e.time.map(|t| (t, e)))
            .find(|(t, _)| {
                let d = t.as_second() - st.as_second();
                (0..=7200).contains(&d)
            })
            .map(|(t, e)| {
                format!(
                    "{} at {} (reboot after the crash)",
                    if e.id == 41 {
                        "Kernel-Power 41"
                    } else {
                        "EventLog 6008"
                    },
                    fmt_ts(t)
                )
            });
    }
    r
}

pub fn run(a: &Archive, events: &[Ev], p: &Platform, out: &mut Out) -> (StressFacts, String) {
    let mut md = String::new();
    let mut facts = StressFacts::default();
    let _ = writeln!(md, "### Stability tests (crashlogs stress)\n");
    let mut files: Vec<String> = a
        .files(&format!("{STRESS_DIR}/"))
        .into_iter()
        .filter(|f| f.to_ascii_lowercase().ends_with("-stress.txt"))
        .map(str::to_string)
        .collect();
    files.truncate(50);
    if files.is_empty() {
        let _ = writeln!(
            md,
            "{}\n",
            if a.exists(STRESS_INDEX_JSON) {
                "No earlier stability test files were found on the PC."
            } else {
                "_No stress/ folder in the archive._"
            }
        );
        out.findings.push(
            Finding::new(Severity::Note, "No stability test result in the archive")
                .detail("run `crashlogs stress --minutes 30` (or the post-archive test) to get a CPU/RAM verdict"),
        );
        return (facts, md);
    }
    let mut runs = Vec::new();
    for f in &files {
        let Some(text) = a
            .read_capped(f, 4 << 20)
            .map(|b| crate::text::decode_text(&b))
        else {
            continue;
        };
        let name = f.rsplit('/').next().unwrap_or(f);
        runs.push(parse_run(name, &text, events));
    }
    runs.sort_by_key(|r| r.started);
    facts.runs = runs.len();
    let mut rows = Vec::new();
    for r in &runs {
        let errs: Vec<String> = r
            .errors_by_phase
            .iter()
            .map(|(p, n)| format!("{p}: {n}"))
            .collect();
        let cpus: Vec<String> = r
            .errors_by_cpu
            .iter()
            .take(12)
            .map(|(c, n)| format!("{c} (x{n})"))
            .collect();
        let result = match (&r.result[..], &r.running_phase) {
            ("UNFINISHED", Some(ph)) => format!("UNFINISHED during {ph}"),
            _ => r.result.clone(),
        };
        rows.push(vec![
            r.started.map_or("?".into(), fmt_ts),
            result,
            if r.injected {
                "fault injection (test)".into()
            } else {
                r.cause.clone().unwrap_or("-".into())
            },
            r.phases
                .iter()
                .map(|p| cut(p, 60))
                .collect::<Vec<_>>()
                .join("; "),
            if errs.is_empty() {
                "0".into()
            } else {
                errs.join(", ")
            },
            if cpus.is_empty() {
                "-".into()
            } else {
                cpus.join(", ")
            },
            r.whea_during.clone().unwrap_or("-".into()),
            [
                r.thermal_abort
                    .as_ref()
                    .map(|t| format!("thermal abort {t}")),
                r.throttling.as_ref().map(|t| format!("throttling: {t}")),
                r.crash_after.clone(),
                r.verdict.clone(),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; "),
        ]);
    }
    table(
        &mut md,
        &[
            "started",
            "result",
            "cause",
            "phases",
            "errors",
            "failing logical CPUs",
            "WHEA during",
            "notes",
        ],
        &rows,
    );

    for r in runs.iter().filter(|r| !r.injected) {
        let when = r.started.map_or("?".into(), fmt_ts);
        if let Some(t) = r.started {
            out.timeline.push(TimelineEvent::new(
                t,
                match r.result.as_str() {
                    "PASS" | "CANCELLED" => Severity::Info,
                    "FAIL" | "UNFINISHED" => Severity::Bad,
                    _ => Severity::Warn,
                },
                "stress test",
                format!(
                    "crashlogs stability test: {}{}",
                    r.result,
                    r.running_phase
                        .as_ref()
                        .filter(|_| r.result == "UNFINISHED")
                        .map_or(String::new(), |p| format!(" (stopped during {p})"))
                ),
            ));
        }
        let mem = r.errors_by_phase.get("memory").copied().unwrap_or(0);
        let cpu: usize = r
            .errors_by_phase
            .iter()
            .filter(|(p, _)| p.as_str() != "memory")
            .map(|(_, n)| *n)
            .sum();
        facts.memory_errors += mem;
        facts.cpu_errors += cpu;
        facts.whea_during += r.whea_during_total.unwrap_or(0);
        if r.result == "PASS" {
            facts.passed += 1;
        }
        if mem > 0 {
            let mut f = Finding::new(
                Severity::Bad,
                format!("Stability test {when}: {mem} memory error(s) - RAM/memory controller is unstable"),
            )
            .score(if p.memory_oc { 10 } else { 9 });
            if p.memory_oc {
                f = f.detail(format!(
                    "with the RAM overclocked ({}): disable EXPO/XMP, run the test again; if it passes, keep JEDEC or tune lower",
                    p.ram_line()
                ));
            } else {
                f = f.detail(
                    "RAM at stock speed: test each module alone (memtest86) to find a bad one",
                );
            }
            out.findings.push(f);
        }
        if cpu > 0 {
            let mut f = Finding::new(
                Severity::Bad,
                format!("Stability test {when}: {cpu} CPU calculation error(s)"),
            )
            .score(9);
            if !r.errors_by_cpu.is_empty() && r.errors_by_cpu.len() <= 4 {
                let cpus: Vec<&str> = r.errors_by_cpu.keys().map(String::as_str).collect();
                f = f.detail(format!(
                    "only logical CPU(s) {}: individual cores fail - Curve Optimizer/undervolt too aggressive on those cores, or a degraded core",
                    cpus.join(", ")
                ));
            }
            if p.is_raptor_affected() {
                f = f.detail("Intel 13th/14th gen: compute errors are the typical sign of a degraded CPU - BIOS update + RMA");
            }
            out.findings.push(f.detail(
                "try: reset PBO/CO/undervolt/overclock, then CoreCycler and OCCT CPU tests",
            ));
        }
        if r.result == "UNFINISHED" {
            facts.crashed += 1;
            let ph = r.running_phase.as_deref().unwrap_or("?");
            let mut f = Finding::new(
                Severity::Bad,
                format!("Stability test {when} never finished (stopped during the {ph} phase): the PC most likely crashed under load"),
            )
            .score(if ph == "memory" && p.memory_oc { 9 } else { 8 });
            if let Some(c) = &r.crash_after {
                f = f.detail(c.clone());
            }
            f = f.detail(match ph {
                "memory" => "crash during the memory phase: RAM/memory controller (EXPO/XMP) first suspect",
                "mixed" => "crash under full CPU + memory load: power delivery (PSU/VRM), CPU or RAM; check temperatures/12 V rail",
                "per-core" => "crash while testing single cores at boost clock: Curve Optimizer/undervolt or a weak core",
                _ => "crash under load: hardware instability (RAM, CPU, PSU)",
            });
            out.findings.push(f);
        }
        if let Some(n) = r.whea_during_total.filter(|n| *n > 0) {
            out.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!(
                        "Stability test {when}: {n} WHEA hardware error(s) logged during the test"
                    ),
                )
                .score(8)
                .detail(r.whea_during.clone().unwrap_or_default()),
            );
        }
        if let Some(t) = &r.thermal_abort {
            out.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!("Stability test {when}: aborted, CPU too hot ({t})"),
                )
                .score(6)
                .detail("check the CPU cooler mounting/paste, fan curves, AIO pump"),
            );
        }
        if r.result == "PASS" && r.errors_by_phase.is_empty() {
            out.findings.push(
                Finding::new(Severity::Info, format!("Stability test {when}: PASS"))
                    .detail("a short pass does not clear marginal RAM: memtest86 / TestMem5 for hours, y-cruncher VT3, OCCT"),
            );
        }
    }
    out.data
        .insert("stress".into(), json!({ "runs": runs, "facts": facts }));
    (facts, md)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    const FAILED: &str = "crashlogs stability test\nVERSION 0.1.0\nHOST PC\nARCHIVE none\nSTARTED 2026-12-13T15:40:02Z\nPLANNED 5 min\nPHASE memory START 2026-12-13T15:40:03Z\nERROR memory: thread 3, CPU 7, moving inversions, offset 0x10, expected 0x0, actual 0x8, flipped bits 0x8 (1 bit)\nERROR memory: thread 4, CPU 9, random XOR, offset 0x20, expected 0x0, actual 0x8, flipped bits 0x8 (1 bit)\nPHASE memory END FAIL 135.0s, 140 error(s), 512.3 GiB verified (3.80 GiB/s)\nPHASE mixed START 2026-12-13T15:42:20Z\nPHASE mixed END PASS 75.0s, 0 error(s), 10 checks, 1.0 GiB chained\nPHASE per-core START 2026-12-13T15:43:40Z\nPHASE per-core END FAIL 90.0s, 3 error(s), 20 checks, 1.0 GiB chained, failed CPUs: 5 (x2), 11 (x1)\nWHEA_DURING 2 (17:0 18:0 19:2 47:0)\nCAUSE memory\nVERDICT Memory instability\nFINISHED 2026-12-13T15:45:10Z RESULT: FAIL\n";

    #[test]
    fn parses_counts() {
        let r = parse_run("crashlogs-PC-1-stress.txt", FAILED, &[]);
        assert_eq!(r.result, "FAIL");
        assert_eq!(r.errors_by_phase.get("memory"), Some(&140));
        assert_eq!(r.errors_by_phase.get("per-core"), Some(&3));
        assert!(!r.errors_by_phase.contains_key("mixed"));
        assert_eq!(r.errors_by_cpu.get("5"), Some(&2));
        assert_eq!(r.errors_by_cpu.get("7"), Some(&1));
        assert_eq!(r.whea_during_total, Some(2));
    }

    #[test]
    fn unfinished_and_crash() {
        let t = "STARTED 2026-12-13T15:40:02Z\nPHASE memory START 2026-12-13T15:40:03Z\n";
        let ev = Ev {
            time: "2026-12-13T15:47:00Z".parse().ok(),
            channel: "System".into(),
            prov: "kernel-power".into(),
            id: 41,
            level: "Critical".into(),
            message: String::new(),
            data: vec![],
        };
        let r = parse_run("x-stress.txt", t, &[ev]);
        assert_eq!(r.result, "UNFINISHED");
        assert_eq!(r.running_phase.as_deref(), Some("memory"));
        assert!(r.crash_after.unwrap().contains("Kernel-Power 41"));
    }

    #[test]
    fn section_findings() {
        let t = TempArchive::new("hw-stress");
        t.put("stress/index.json", "[\"crashlogs-PC-1-stress.txt\"]")
            .put("stress/crashlogs-PC-1-stress.txt", FAILED);
        let mut p = super::super::platform::tests_platform("AMD Ryzen 9 9950X");
        p.memory_oc = true;
        let mut out = Out::default();
        let (f, md) = run(&t.archive(), &[], &p, &mut out);
        assert_eq!(f.memory_errors, 140);
        assert!(md.contains("| FAIL |"));
        let mem = out
            .findings
            .iter()
            .find(|f| f.title.contains("memory error"))
            .unwrap();
        assert_eq!(mem.score, 10);
        assert!(out.findings.iter().any(|f| f.title.contains("WHEA")));
        assert_eq!(out.timeline.len(), 1);
    }
}
