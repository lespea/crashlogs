//! Report section "Crash dumps": kernel minidumps / MEMORY.DMP / LiveKernelReports, user-mode
//! crash dumps (profile CrashDumps, WER report dumps) and WER `Report.wer` files.
//!
//! Everything is parsed offline from the dump bytes (no symbols, no network):
//! - [`kernel`]: parses DUMP_HEADER64/32 + TRIAGE_DUMP (driver list, unloaded drivers, saved stack).
//! - [`cause`]: "probably caused by" by mapping bugcheck code addresses and stack values into
//!   driver ranges.
//! - [`bugcheck`]: stop code knowledge table and parameter decoding.
//! - [`user`]: user-mode MDMP (exception, faulting module).
//! - [`wer`]: the Report.wer parser.
//!
//! Files are sniffed by signature, not by folder, so a kernel dump inside a WER report or a
//! user dump with an odd extension are still handled.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use anyhow::Result;
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};

use super::{Archive, Finding, Section, SectionReport, Severity, TimelineEvent};
use crate::model::{
    DUMP_INVENTORY_JSON, FileInventoryEntry, KEY_EVENTS_JSONL, LIVE_KERNEL_REPORTS_DIR, MEMORY_DMP,
    MINIDUMP_DIR, SUMMARY_JSON, WER_CRASHDUMPS_DIR, WER_INVENTORY_JSON,
};

mod bugcheck;
mod bytes;
mod cause;
mod kernel;
mod user;
mod wer;

use bugcheck::{Class, fmt_code, short_code};
use cause::{Attribution, Confidence};

/// Dump files analysed at most (newest copies are what the collector keeps anyway).
const MAX_KERNEL_FILES: usize = 120;
const MAX_USER_FILES: usize = 200;
const MAX_WER_REPORTS: usize = 500;
/// Report.wer files are small; anything bigger is not one.
const WER_REPORT_CAP: u64 = 4 << 20;
/// Two kernel dumps of the same crash (minidump + MEMORY.DMP + WER copy) are this close.
const SAME_CRASH_SECS: i64 = 180;

/// Generic user-mode modules: where many unrelated crashes end up (not a common cause).
const GENERIC_USER_MODULES: &[&str] = &[
    "ntdll.dll",
    "kernelbase.dll",
    "kernel32.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "combase.dll",
    "user32.dll",
    "win32u.dll",
    "coreclr.dll",
    "clr.dll",
    "unknown",
];

pub struct Dumps;

impl Section for Dumps {
    fn id(&self) -> &'static str {
        "dumps"
    }
    fn title(&self) -> &'static str {
        "Crash dumps"
    }
    fn run(&self, a: &Archive) -> Result<SectionReport> {
        Ok(analyze(a))
    }
}

/// Where a dump file came from (by archive path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Minidump,
    MemoryDmp,
    LiveKernelReports,
    CrashDumps,
    WerReport,
    Other,
}

impl Origin {
    fn of(rel: &str) -> Origin {
        let l = rel.to_ascii_lowercase();
        if l.starts_with(&format!("{}/", MINIDUMP_DIR.to_ascii_lowercase())) {
            Origin::Minidump
        } else if l == MEMORY_DMP.to_ascii_lowercase() {
            Origin::MemoryDmp
        } else if l.starts_with(&format!(
            "{}/",
            LIVE_KERNEL_REPORTS_DIR.to_ascii_lowercase()
        )) {
            Origin::LiveKernelReports
        } else if l.starts_with(&format!("{}/", WER_CRASHDUMPS_DIR.to_ascii_lowercase())) {
            Origin::CrashDumps
        } else if l.starts_with("wer/") {
            Origin::WerReport
        } else {
            Origin::Other
        }
    }
}

#[derive(Debug, Serialize)]
struct KCrash {
    file: String,
    origin: Origin,
    bytes: u64,
    /// Crash time (dump header, else file time from the inventory).
    time: Option<Timestamp>,
    code: u32,
    name: &'static str,
    live: bool,
    params_decoded: Vec<String>,
    dump: kernel::KernelDump,
    attribution: Attribution,
    /// Another file of the same crash that was preferred.
    duplicate_of: Option<String>,
}

#[derive(Debug, Serialize)]
struct UCrash {
    file: String,
    origin: Origin,
    time: Option<Timestamp>,
    app: String,
    /// Faulting module, or "unknown".
    module: String,
    code: Option<u32>,
    dump: user::UserDump,
}

#[derive(Debug, Serialize)]
struct BadFile {
    file: String,
    error: String,
}

#[derive(Default)]
struct Collected {
    kernel: Vec<KCrash>,
    user: Vec<UCrash>,
    wer: Vec<wer::WerReport>,
    bad: Vec<BadFile>,
    skipped_files: usize,
}

fn is_dump_name(rel: &str) -> bool {
    let l = rel.to_ascii_lowercase();
    [".dmp", ".mdmp", ".hdmp", ".kdmp"]
        .iter()
        .any(|e| l.ends_with(e))
}

fn analyze(a: &Archive) -> SectionReport {
    let inv_dumps: Option<Vec<FileInventoryEntry>> = a.json(DUMP_INVENTORY_JSON);
    let inv_wer: Option<Vec<FileInventoryEntry>> = a.json(WER_INVENTORY_JSON);
    let mut mtimes: BTreeMap<String, Timestamp> = BTreeMap::new();
    for e in inv_dumps.iter().flatten().chain(inv_wer.iter().flatten()) {
        if let (Some(rel), Ok(t)) = (&e.copied_to, e.modified.parse::<Timestamp>()) {
            mtimes.insert(rel.to_ascii_lowercase(), t);
        }
    }

    let mut c = Collected::default();
    let (mut nk, mut nu) = (0usize, 0usize);
    let mut files: Vec<&str> = a
        .files("dumps/")
        .into_iter()
        .chain(a.files("wer/"))
        .collect();
    files.sort();
    for rel in files {
        if rel.to_ascii_lowercase().ends_with("/report.wer") {
            if c.wer.len() >= MAX_WER_REPORTS {
                c.skipped_files += 1;
                continue;
            }
            if let Some(b) = a.read_capped(rel, WER_REPORT_CAP)
                && let Some(r) = wer::parse(rel, &crate::text::decode_text(&b))
            {
                c.wer.push(r);
            }
            continue;
        }
        if !is_dump_name(rel) {
            continue;
        }
        let Some(mut src) = bytes::FileSrc::open(&a.path(rel)) else {
            c.bad.push(BadFile {
                file: rel.into(),
                error: "cannot open".into(),
            });
            continue;
        };
        let head = src.read_upto(0, 8);
        let origin = Origin::of(rel);
        let ftime = mtimes.get(&rel.to_ascii_lowercase()).copied();
        if kernel::sniff(&head) {
            if nk >= MAX_KERNEL_FILES {
                c.skipped_files += 1;
                continue;
            }
            nk += 1;
            match kernel::parse(&mut src) {
                Ok(d) => {
                    let attribution = cause::attribute(&d);
                    let live = origin == Origin::LiveKernelReports
                        || d.dump_type == 6
                        || bugcheck::class(d.bugcheck) == Class::Live
                        || matches!(d.bugcheck, 0x117 | 0x141);
                    c.kernel.push(KCrash {
                        file: rel.into(),
                        origin,
                        bytes: src.len,
                        time: d.time.or(ftime),
                        code: d.bugcheck,
                        name: bugcheck::name(d.bugcheck),
                        live,
                        params_decoded: bugcheck::decode_params(d.bugcheck, &d.params),
                        dump: d,
                        attribution,
                        duplicate_of: None,
                    });
                }
                Err(e) => c.bad.push(BadFile {
                    file: rel.into(),
                    error: e,
                }),
            }
        } else if user::sniff(&head) {
            if nu >= MAX_USER_FILES {
                c.skipped_files += 1;
                continue;
            }
            nu += 1;
            match user::parse(&mut src) {
                Ok(d) => {
                    let app = d.process.clone().unwrap_or_else(|| app_from_file_name(rel));
                    c.user.push(UCrash {
                        file: rel.into(),
                        origin,
                        time: d.time.or(ftime),
                        module: d.fault_module.clone().unwrap_or_else(|| "unknown".into()),
                        code: d.exception.as_ref().map(|e| e.code),
                        app,
                        dump: d,
                    });
                }
                Err(e) => c.bad.push(BadFile {
                    file: rel.into(),
                    error: e,
                }),
            }
        } else if !head.is_empty() {
            c.bad.push(BadFile {
                file: rel.into(),
                error: "unknown dump format (neither PAGEDU64/PAGEDUMP nor MDMP)".into(),
            });
        } else {
            c.bad.push(BadFile {
                file: rel.into(),
                error: "empty file".into(),
            });
        }
    }
    mark_duplicates(&mut c.kernel);
    c.kernel.sort_by_key(|k| k.time);
    c.user.sort_by_key(|u| u.time);
    c.wer.sort_by_key(|w| w.time);

    let ev = event_evidence(a);
    let mut r = SectionReport::default();
    findings(a, &c, &ev, inv_dumps.as_deref(), &mut r);
    timeline(&c, &mut r);
    r.markdown = markdown(&c, &ev, inv_dumps.as_deref(), inv_wer.as_deref());
    r.data = data(&c, &ev);
    r
}

/// "game.exe.1234.dmp" → "game.exe".
fn app_from_file_name(rel: &str) -> String {
    let name = user::base_name(rel);
    let l = name.to_ascii_lowercase();
    match l.find(".exe") {
        Some(i) => name[..i + 4].to_string(),
        None => name.to_string(),
    }
}

/// Mark kernel dumps of the same crash (same code + parameters, close in time); the one with
/// a triage driver list (a minidump) is kept.
fn mark_duplicates(k: &mut [KCrash]) {
    let mut order: Vec<usize> = (0..k.len()).collect();
    order.sort_by_key(|&i| {
        (
            k[i].dump.triage.is_none(),
            k[i].origin != Origin::Minidump,
            k[i].file.clone(),
        )
    });
    let mut kept: Vec<usize> = Vec::new();
    for i in order {
        let dup = kept.iter().copied().find(|&j| {
            k[j].code == k[i].code
                && k[j].dump.params == k[i].dump.params
                && match (k[j].time, k[i].time) {
                    (Some(a), Some(b)) => (a.as_second() - b.as_second()).abs() <= SAME_CRASH_SECS,
                    _ => true,
                }
        });
        match dup {
            Some(j) => k[i].duplicate_of = Some(k[j].file.clone()),
            None => kept.push(i),
        }
    }
}

/// BSOD evidence from the event log (Kernel-Power 41 with a bugcheck code, WER 1001
/// BugCheck), to explain missing dumps.
#[derive(Debug, Default, Serialize)]
struct EventEvidence {
    available: bool,
    kp41_total: usize,
    kp41_with_bugcheck: usize,
    bugcheck_1001: usize,
    /// Stop codes seen in those events.
    codes: BTreeMap<u32, usize>,
}

fn event_evidence(a: &Archive) -> EventEvidence {
    let mut ev = EventEvidence::default();
    let Some(text) = a.text(KEY_EVENTS_JSONL) else {
        return ev;
    };
    ev.available = true;
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let provider = v.get("provider").and_then(Value::as_str).unwrap_or("");
        let id = v.get("event_id").and_then(Value::as_u64).unwrap_or(0);
        let data = v.get("data");
        let field = |k: &str| {
            data.and_then(|d| d.get(k))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        if provider.eq_ignore_ascii_case("Microsoft-Windows-Kernel-Power") && id == 41 {
            ev.kp41_total += 1;
            let code = parse_num(&field("BugcheckCode")).unwrap_or(0);
            if code != 0 {
                ev.kp41_with_bugcheck += 1;
                if let Ok(c) = u32::try_from(code) {
                    *ev.codes.entry(c).or_default() += 1;
                }
            }
        } else if provider.eq_ignore_ascii_case("Microsoft-Windows-WER-SystemErrorReporting")
            && id == 1001
        {
            ev.bugcheck_1001 += 1;
            if let Some(c) = wer::parse_hex(&field("param1")).filter(|&c| c != 0) {
                *ev.codes.entry(c).or_default() += 1;
            }
        }
    }
    ev
}

/// Decimal or 0x-hex.
fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

fn bsods(c: &Collected) -> Vec<&KCrash> {
    c.kernel
        .iter()
        .filter(|k| !k.live && k.duplicate_of.is_none())
        .collect()
}

fn lives(c: &Collected) -> Vec<&KCrash> {
    c.kernel
        .iter()
        .filter(|k| k.live && k.duplicate_of.is_none())
        .collect()
}

fn span_days(times: impl Iterator<Item = Option<Timestamp>>) -> Option<i64> {
    let t: Vec<Timestamp> = times.flatten().collect();
    let (min, max) = (t.iter().min()?, t.iter().max()?);
    Some(((max.as_second() - min.as_second()) / 86_400).max(0) + 1)
}

fn fmt_time(t: Option<Timestamp>) -> String {
    t.map(|t| t.strftime("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "?".into())
}

fn codes_summary(ks: &[&KCrash]) -> String {
    let mut by: BTreeMap<u32, usize> = BTreeMap::new();
    for k in ks {
        *by.entry(k.code).or_default() += 1;
    }
    let mut v: Vec<(u32, usize)> = by.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.iter()
        .map(|(c, n)| format!("{} {} x{n}", short_code(*c), bugcheck::name(*c)))
        .collect::<Vec<_>>()
        .join(", ")
}

fn findings(
    a: &Archive,
    c: &Collected,
    ev: &EventEvidence,
    inv: Option<&[FileInventoryEntry]>,
    r: &mut SectionReport,
) {
    let b = bsods(c);
    let n = b.len();
    let span = span_days(b.iter().map(|k| k.time));
    let span_txt = span
        .map(|d| format!(" over {d} day(s)"))
        .unwrap_or_default();

    // --- BSODs overall
    if n > 0 {
        let distinct: BTreeSet<u32> = b.iter().map(|k| k.code).collect();
        let mut f = Finding::new(
            if n >= 2 {
                Severity::Bad
            } else {
                Severity::Warn
            },
            format!(
                "{n} BSOD(s) in kernel dumps{span_txt}; {} different stop code(s): {}",
                distinct.len(),
                codes_summary(&b)
            ),
        )
        .score(4);
        for k in b.iter().rev().take(6) {
            f = f.detail(format!(
                "{} {} {}: {}",
                fmt_time(k.time),
                short_code(k.code),
                k.name,
                k.attribution
                    .probable
                    .as_deref()
                    .map(|p| format!("probably {p} ({})", k.attribution.confidence.label()))
                    .unwrap_or_else(|| k.attribution.reason.clone())
            ));
        }
        r.findings.push(f);

        // --- hardware / memory-corruption pattern
        let mem: Vec<&&KCrash> = b
            .iter()
            .filter(|k| matches!(bugcheck::class(k.code), Class::Memory | Class::Hardware))
            .collect();
        let drivers: BTreeSet<String> = b
            .iter()
            .filter_map(|k| k.attribution.probable.clone())
            .map(|d| d.to_ascii_lowercase())
            .collect();
        let windows_only = b
            .iter()
            .filter(|k| k.attribution.probable.is_none())
            .count();
        let random = n >= 3 && distinct.len() >= 3;
        if random || mem.len() >= 2 {
            let strong = random && (drivers.len() != 1 || windows_only * 2 >= n);
            let mut f = Finding::new(
                if strong { Severity::Bad } else { Severity::Warn },
                if random {
                    format!(
                        "Memory-corruption pattern: {n} BSODs with {} different stop codes: points at RAM/EXPO/XMP, CPU (PBO/undervolt) or PSU rather than one driver",
                        distinct.len()
                    )
                } else {
                    format!(
                        "{} of {n} BSODs are memory/hardware-type stop codes ({}): RAM/EXPO/CPU instability is a prime suspect",
                        mem.len(),
                        mem.iter()
                            .map(|k| short_code(k.code))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                },
            )
            .score(if strong { 9 } else { 7 });
            f = f.detail(format!(
                "{} crash(es) with memory/hardware-type codes, {} with only Windows modules implicated, {} different suspect driver(s)",
                mem.len(),
                windows_only,
                drivers.len()
            ));
            if summary_mentions(a, "XMP/EXPO") {
                f = f.detail("the collector found the RAM running above JEDEC (XMP/EXPO): test at JEDEC/stock first");
            } else {
                f = f.detail("test: RAM at JEDEC (EXPO/XMP off), CPU at stock (PBO/Curve Optimizer off), then MemTest86/TestMem5");
            }
            r.findings.push(f);
        }

        // --- WHEA
        let whea: Vec<&&KCrash> = b.iter().filter(|k| k.code == 0x124).collect();
        if !whea.is_empty() {
            let mut f = Finding::new(
                Severity::Bad,
                format!(
                    "{} WHEA_UNCORRECTABLE_ERROR (0x124): the hardware itself reported a fatal error",
                    whea.len()
                ),
            )
            .score(9);
            let srcs: BTreeSet<&str> = whea
                .iter()
                .map(|k| bugcheck::whea_source(k.dump.params[0]))
                .collect();
            for s in srcs {
                f = f.detail(format!("error source: {s}"));
            }
            f = f.detail("MCE: CPU/memory controller (overclock, undervolt, EXPO, voltage); PCIe: GPU/NVMe/riser");
            r.findings.push(f);
        }
        let cw = b.iter().filter(|k| k.code == 0x101).count();
        if cw > 0 {
            r.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!("{cw} CLOCK_WATCHDOG_TIMEOUT (0x101): a CPU core stopped responding"),
                )
                .detail("CPU overclock/undervolt (PBO, Curve Optimizer), BIOS, power delivery")
                .score(7),
            );
        }

        // --- implicated drivers
        let mut per: BTreeMap<String, (String, usize, usize)> = BTreeMap::new();
        for k in &b {
            if let Some(p) = &k.attribution.probable {
                let e = per
                    .entry(p.to_ascii_lowercase())
                    .or_insert((p.clone(), 0, 0));
                e.1 += 1;
                if k.attribution.confidence == Confidence::Direct {
                    e.2 += 1;
                }
            }
        }
        let mut per: Vec<(String, usize, usize)> = per.into_values().collect();
        per.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
        for (name, hits, direct) in per.iter().take(5) {
            let share = *hits * 2 >= n;
            let (sev, score) = if *hits >= 2 && share {
                (
                    if *direct > 0 {
                        Severity::Bad
                    } else {
                        Severity::Warn
                    },
                    if *direct > 0 { 8 } else { 6 },
                )
            } else if *direct > 0 {
                (Severity::Warn, 5)
            } else {
                (Severity::Note, 3)
            };
            let what = cause::describe_driver(name)
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            r.findings.push(
                Finding::new(
                    sev,
                    format!("{name}{what} implicated in {hits} of {n} BSOD(s)"),
                )
                .detail(format!(
                    "{direct} by faulting address, {} by stack scan only",
                    hits - direct
                ))
                .detail("update/roll back or uninstall it; check it is not just a victim of RAM instability")
                .score(score),
            );
        }
    }

    // --- live kernel reports (GPU hangs etc.)
    let l = lives(c);
    if !l.is_empty() {
        let gpu: Vec<&&KCrash> = l
            .iter()
            .filter(|k| {
                bugcheck::class(k.code) == Class::Graphics
                    || k.file.to_ascii_lowercase().contains("watchdog")
            })
            .collect();
        if !gpu.is_empty() {
            let drivers: BTreeSet<String> = gpu
                .iter()
                .filter_map(|k| k.attribution.probable.clone())
                .collect();
            let mut f = Finding::new(
                Severity::Warn,
                format!(
                    "{} GPU hang live dump(s) (LiveKernelReports: {})",
                    gpu.len(),
                    codes_summary(&gpu.iter().map(|k| **k).collect::<Vec<_>>())
                ),
            )
            .detail("the GPU stopped responding and was reset: GPU driver, GPU overclock/undervolt, heat, PSU/power cables")
            .score(5);
            if !drivers.is_empty() {
                f = f.detail(format!(
                    "driver: {}",
                    drivers.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
            r.findings.push(f);
        }
        let other = l.len() - gpu.len();
        if other > 0 {
            r.findings.push(Finding::new(
                Severity::Note,
                format!(
                    "{other} other live kernel dump(s): {}",
                    codes_summary(
                        &l.iter()
                            .filter(|k| !gpu.iter().any(|g| std::ptr::eq(**g, **k)))
                            .copied()
                            .collect::<Vec<_>>()
                    )
                ),
            ));
        }
    }

    // --- missing kernel dumps
    let bsod_events = ev.kp41_with_bugcheck.max(ev.bugcheck_1001);
    let wer_bsod = c.wer.iter().filter(|w| w.is_bluescreen()).count();
    if n == 0 && (bsod_events > 0 || wer_bsod > 0) {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "{} BSOD(s) recorded (event log / WER) but no kernel minidump in the archive",
                bsod_events.max(wer_bsod)
            ),
        )
        .score(3);
        if !ev.codes.is_empty() {
            f = f.detail(format!(
                "stop codes from the event log: {}",
                ev.codes
                    .iter()
                    .map(|(c, n)| format!("{} {} x{n}", short_code(*c), bugcheck::name(*c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for why in missing_dump_reasons(a, inv) {
            f = f.detail(why);
        }
        r.findings.push(f);
    }

    // --- dumps that exist but were not copied
    let not_copied: Vec<&FileInventoryEntry> = inv
        .into_iter()
        .flatten()
        .filter(|e| e.copied_to.is_none())
        .collect();
    if !not_copied.is_empty() {
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "{} kernel dump file(s) exist on the PC but are not in the archive",
                not_copied.len()
            ),
        );
        for e in not_copied.iter().take(4) {
            f = f.detail(format!("{}: {}", user::base_name(&e.source), e.note));
        }
        r.findings.push(f);
    }

    user_findings(c, r);

    // --- summary (info)
    r.findings.push(Finding::new(
        Severity::Info,
        format!(
            "{} kernel dump file(s) ({} BSOD(s), {} live), {} user-mode dump(s), {} WER report(s), {} unreadable",
            c.kernel.len(),
            n,
            l.len(),
            c.user.len(),
            c.wer.len(),
            c.bad.len()
        ),
    ));
}

/// Does summary.json mention `needle` in a non-ok check title?
fn summary_mentions(a: &Archive, needle: &str) -> bool {
    let Some(Value::Object(s)) = a.json::<Value>(SUMMARY_JSON) else {
        return false;
    };
    s.get("sections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|sec| sec.get("checks").and_then(Value::as_array))
        .flatten()
        .any(|c| {
            let st = c.get("status").and_then(Value::as_str).unwrap_or("");
            let t = c.get("title").and_then(Value::as_str).unwrap_or("");
            !st.eq_ignore_ascii_case("ok") && t.contains(needle)
        })
}

/// Collector-side explanations for missing dumps.
fn missing_dump_reasons(a: &Archive, inv: Option<&[FileInventoryEntry]>) -> Vec<String> {
    let mut v = Vec::new();
    if a.manifest.as_ref().is_some_and(|m| !m.elevated) {
        v.push("collected without admin rights: C:\\Windows\\Minidump is not readable then (ask for an elevated run)".into());
    }
    match inv {
        None => v.push("dumps/inventory.json missing: the dump collector did not run".into()),
        Some([]) => {
            v.push("no minidump files existed on the PC: Windows is not writing dumps".into())
        }
        Some(_) => {}
    }
    for needle in ["pagefile", "Crash dumps are failing", "CrashDumpEnabled"] {
        if summary_mentions(a, needle) {
            v.push(format!(
                "see the collector's DUMP READINESS verdicts (\"{needle}\")"
            ));
        }
    }
    v.push("dumps need a pagefile on C: (or a dedicated dump file), CrashDumpEnabled != 0 and free disk space".into());
    v
}

/// Well-known user-mode driver DLLs (lowercase prefix → what).
const KNOWN_USER_MODULES: &[(&str, &str)] = &[
    ("nvwgf2um", "NVIDIA graphics driver, user mode"),
    ("nvd3dum", "NVIDIA graphics driver, user mode"),
    ("nvoglv", "NVIDIA OpenGL driver"),
    ("nvldumd", "NVIDIA graphics driver, user mode"),
    ("nvgpucomp", "NVIDIA shader compiler"),
    ("atiumd", "AMD graphics driver, user mode"),
    ("atidxx", "AMD graphics driver, user mode"),
    ("amdxx", "AMD graphics driver component"),
    ("amdxc", "AMD graphics driver component"),
    ("amdihk", "AMD graphics driver component"),
    ("atio6axx", "AMD OpenGL driver"),
    ("igd10", "Intel graphics driver, user mode"),
    ("igdumd", "Intel graphics driver, user mode"),
    ("igxe", "Intel graphics driver, user mode"),
    ("igc64", "Intel graphics shader compiler"),
    ("gameoverlayrenderer", "Steam overlay"),
    ("discordhook", "Discord overlay"),
    ("rtsshooks", "RivaTuner/MSI Afterburner overlay"),
];

fn describe_user_module(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    KNOWN_USER_MODULES
        .iter()
        .find(|(p, _)| n.starts_with(p))
        .map(|(_, d)| *d)
}

/// Access violation, heap corruption, or a fast-fail that reports corruption.
fn is_memory_error(u: &UCrash) -> bool {
    let sub = u
        .dump
        .exception
        .as_ref()
        .and_then(|e| e.params.first().copied());
    match u.code {
        Some(0xC0000005 | 0xC0000374) => true,
        // Stack cookie, corrupt list entry, balanced tree, heap metadata.
        Some(0xC0000409) => matches!(sub, Some(2 | 3 | 29 | 50)),
        _ => false,
    }
}

fn user_findings(c: &Collected, r: &mut SectionReport) {
    let crashes: Vec<&UCrash> = c.user.iter().filter(|u| u.code.is_some()).collect();
    if crashes.is_empty() {
        return;
    }
    let apps: BTreeSet<String> = crashes.iter().map(|u| u.app.to_ascii_lowercase()).collect();
    // Same non-generic module across several apps.
    let mut by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for u in &crashes {
        let m = u.module.to_ascii_lowercase();
        if !GENERIC_USER_MODULES.contains(&m.as_str()) && m != u.app.to_ascii_lowercase() {
            by_mod
                .entry(m)
                .or_default()
                .insert(u.app.to_ascii_lowercase());
        }
    }
    for (m, a) in &by_mod {
        if a.len() >= 2 {
            let what = describe_user_module(m)
                .map(|d| format!(" ({d})"))
                .unwrap_or_default();
            r.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!(
                        "{m}{what} is the faulting module in {} different programs",
                        a.len()
                    ),
                )
                .detail(format!(
                    "programs: {}",
                    a.iter().cloned().collect::<Vec<_>>().join(", ")
                ))
                .detail("a shared DLL (GPU user-mode driver, overlay, hook, AV) crashing several apps: update/clean-install it")
                .score(5),
            );
        }
    }
    // Memory-error crashes in many programs *and* many different places fit unstable RAM;
    // the same module+offset again and again is a deterministic software bug instead.
    let mem: Vec<&&UCrash> = crashes.iter().filter(|u| is_memory_error(u)).collect();
    let mem_apps: BTreeSet<String> = mem.iter().map(|u| u.app.to_ascii_lowercase()).collect();
    let mem_places: BTreeSet<(String, Option<u64>)> = mem
        .iter()
        .map(|u| (u.module.to_ascii_lowercase(), u.dump.fault_offset))
        .collect();
    let mem_mods: BTreeSet<String> = mem.iter().map(|u| u.module.to_ascii_lowercase()).collect();
    if mem.len() >= 4 && mem_apps.len() >= 3 && mem_mods.len() >= 3 && mem_places.len() >= 4 {
        r.findings.push(
            Finding::new(
                Severity::Warn,
                format!(
                    "{} memory-error app crashes in {} different programs and {} different modules",
                    mem.len(),
                    mem_apps.len(),
                    mem_mods.len()
                ),
            )
            .detail("access violations / heap or list corruption scattered over unrelated programs fit unstable RAM (EXPO/XMP) or CPU as well as buggy software")
            .score(4),
        );
    }
    for (code, what) in [
        (
            0xC000001D,
            "illegal instruction in a normal program: CPU instability (overclock/undervolt)",
        ),
        (
            0xC0000006,
            "in-page error: a page could not be read from disk (storage problem)",
        ),
    ] {
        let k = crashes.iter().filter(|u| u.code == Some(code)).count();
        if k > 0 {
            r.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!("{k} app crash(es) with 0x{code:08X}: {what}"),
                )
                .score(5),
            );
        }
    }
    r.findings.push(
        Finding::new(
            Severity::Note,
            format!(
                "{} app crash dump(s) from {} program(s)",
                crashes.len(),
                apps.len()
            ),
        )
        .details_from(
            groups(c)
                .iter()
                .take(5)
                .map(|g| format!("{} x{}: {} in {}", g.app, g.count, g.code_text(), g.module)),
        ),
    );
}

trait DetailsFrom {
    fn details_from(self, it: impl Iterator<Item = String>) -> Self;
}

impl DetailsFrom for Finding {
    fn details_from(mut self, it: impl Iterator<Item = String>) -> Self {
        self.details.extend(it);
        self
    }
}

#[derive(Debug, Serialize)]
struct Group {
    app: String,
    module: String,
    code: Option<u32>,
    count: usize,
    first: Option<Timestamp>,
    last: Option<Timestamp>,
}

impl Group {
    fn code_text(&self) -> String {
        match self.code {
            Some(c) => {
                let n = bugcheck::exception_name(c);
                if n.is_empty() {
                    format!("0x{c:08X}")
                } else {
                    format!("0x{c:08X} {}", n.split(" (").next().unwrap_or(n))
                }
            }
            None => "no exception (hang/manual dump)".into(),
        }
    }
}

/// User-mode crashes grouped by app + module + code, biggest first.
fn groups(c: &Collected) -> Vec<Group> {
    let mut m: BTreeMap<(String, String, Option<u32>), Group> = BTreeMap::new();
    for u in &c.user {
        let k = (
            u.app.to_ascii_lowercase(),
            u.module.to_ascii_lowercase(),
            u.code,
        );
        let g = m.entry(k).or_insert_with(|| Group {
            app: u.app.clone(),
            module: u.module.clone(),
            code: u.code,
            count: 0,
            first: u.time,
            last: u.time,
        });
        g.count += 1;
        g.first = g.first.min(u.time).or(u.time);
        g.last = g.last.max(u.time);
    }
    let mut v: Vec<Group> = m.into_values().collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
    v
}

fn kernel_line(k: &KCrash) -> String {
    let who = match &k.attribution.probable {
        Some(p) => format!(
            "probably {p} ({})",
            match k.attribution.confidence {
                Confidence::Direct => "faulting address",
                Confidence::Stack => "stack scan",
                Confidence::None => "?",
            }
        ),
        None => "no third-party driver implicated".into(),
    };
    format!("{} {}: {who}", short_code(k.code), k.name)
}

fn timeline(c: &Collected, r: &mut SectionReport) {
    for k in c.kernel.iter().filter(|k| k.duplicate_of.is_none()) {
        let Some(t) = k.time else { continue };
        let (sev, kind) = if k.live {
            (Severity::Warn, "live kernel dump")
        } else {
            (Severity::Bad, "BSOD (dump)")
        };
        r.timeline
            .push(TimelineEvent::new(t, sev, kind, kernel_line(k)));
    }
    for u in &c.user {
        let Some(t) = u.time else { continue };
        let what = match u.code {
            Some(code) => format!("{} crashed: 0x{code:08X} in {}", u.app, u.module),
            None => format!("{} dump without exception (hang or manual dump)", u.app),
        };
        r.timeline.push(TimelineEvent::new(
            t,
            Severity::Note,
            "app crash (dump)",
            what,
        ));
    }
    for w in &c.wer {
        let Some(t) = w.time else { continue };
        let near =
            |a: Option<Timestamp>| a.is_some_and(|a| (a.as_second() - t.as_second()).abs() <= 600);
        if w.is_kernel() {
            if c.kernel
                .iter()
                .any(|k| Some(k.code) == w.bugcheck && near(k.time))
            {
                continue;
            }
            let code = w
                .bugcheck
                .map(|c| format!("{} {}", short_code(c), bugcheck::name(c)));
            r.timeline.push(TimelineEvent::new(
                t,
                if w.is_bluescreen() {
                    Severity::Bad
                } else {
                    Severity::Warn
                },
                format!("WER {}", w.event_type),
                code.unwrap_or_else(|| "kernel event".into()),
            ));
        } else if w.is_crash() {
            let app = w.app.clone().unwrap_or_else(|| "?".into());
            if c.user
                .iter()
                .any(|u| u.app.eq_ignore_ascii_case(&app) && near(u.time))
            {
                continue;
            }
            r.timeline.push(TimelineEvent::new(
                t,
                Severity::Info,
                format!("WER {}", w.event_type),
                format!(
                    "{app}: {} in {}",
                    w.exception_code.as_deref().unwrap_or("?"),
                    w.module.as_deref().unwrap_or("?")
                ),
            ));
        }
    }
}

fn cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

fn params_text(k: &KCrash) -> String {
    let w = if k.dump.is_64() { 16 } else { 8 };
    k.dump
        .params
        .iter()
        .map(|p| format!("{p:0w$X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn markdown(
    c: &Collected,
    ev: &EventEvidence,
    inv_dumps: Option<&[FileInventoryEntry]>,
    inv_wer: Option<&[FileInventoryEntry]>,
) -> String {
    let mut s = String::new();
    let b = bsods(c);
    let l = lives(c);

    // Inventory overview.
    let _ = writeln!(s, "### What was found\n");
    match inv_dumps {
        Some(inv) => {
            let copied = inv.iter().filter(|e| e.copied_to.is_some()).count();
            let _ = writeln!(
                s,
                "- Kernel dumps on the PC (dumps/inventory.json): {} listed, {copied} copied.",
                inv.len()
            );
        }
        None => {
            let _ = writeln!(s, "- dumps/inventory.json: missing.");
        }
    }
    match inv_wer {
        Some(inv) => {
            let copied = inv.iter().filter(|e| e.copied_to.is_some()).count();
            let _ = writeln!(
                s,
                "- WER / CrashDumps dumps on the PC (wer/inventory.json): {} listed, {copied} copied.",
                inv.len()
            );
        }
        None => {
            let _ = writeln!(s, "- wer/inventory.json: missing.");
        }
    }
    let _ = writeln!(
        s,
        "- Parsed: {} kernel dump file(s) ({} BSOD(s) after removing {} duplicate(s), {} live kernel dump(s)), {} user-mode dump(s), {} Report.wer file(s).",
        c.kernel.len(),
        b.len(),
        c.kernel.iter().filter(|k| k.duplicate_of.is_some()).count(),
        l.len(),
        c.user.len(),
        c.wer.len()
    );
    if ev.available {
        let _ = writeln!(
            s,
            "- Event log: {} Kernel-Power 41 (unexpected reboot), {} of them with a stop code; {} BugCheck 1001 event(s).",
            ev.kp41_total, ev.kp41_with_bugcheck, ev.bugcheck_1001
        );
    }
    if c.skipped_files > 0 {
        let _ = writeln!(
            s,
            "- {} file(s) not analysed (per-run caps).",
            c.skipped_files
        );
    }
    s.push('\n');

    // BSOD table.
    if !b.is_empty() {
        let _ = writeln!(s, "### Blue screens (kernel dumps)\n");
        let _ = writeln!(
            s,
            "| time (UTC) | stop code | parameters | probably caused by | confidence | file |\n|---|---|---|---|---|---|"
        );
        for k in &b {
            let _ = writeln!(
                s,
                "| {} | {} {} | `{}` | {} | {} | `{}` |",
                fmt_time(k.time),
                short_code(k.code),
                k.name,
                params_text(k),
                cell(&k.attribution.probable.clone().unwrap_or_else(|| "-".into())),
                k.attribution.confidence.label(),
                cell(&k.file)
            );
        }
        s.push('\n');
        driver_stats(&mut s, &b);
    } else {
        let _ = writeln!(
            s,
            "_No kernel crash dumps (BSOD minidumps) in the archive._\n"
        );
    }

    if !l.is_empty() {
        let _ = writeln!(s, "### Live kernel dumps (system kept running)\n");
        let _ = writeln!(
            s,
            "Windows writes these for GPU resets (0x117/0x141 under `WATCHDOG`), USB/network hangs and similar; the PC did not crash, but they show which driver hung.\n"
        );
        let _ = writeln!(
            s,
            "| time (UTC) | code | probable driver | confidence | file |\n|---|---|---|---|---|"
        );
        for k in &l {
            let _ = writeln!(
                s,
                "| {} | {} {} | {} | {} | `{}` |",
                fmt_time(k.time),
                short_code(k.code),
                k.name,
                cell(&k.attribution.probable.clone().unwrap_or_else(|| "-".into())),
                k.attribution.confidence.label(),
                cell(&k.file)
            );
        }
        s.push('\n');
    }

    // Stop codes explained.
    let codes: BTreeSet<u32> = c
        .kernel
        .iter()
        .map(|k| k.code)
        .chain(ev.codes.keys().copied())
        .chain(c.wer.iter().filter_map(|w| w.bugcheck))
        .collect();
    if !codes.is_empty() {
        let _ = writeln!(s, "### Stop codes explained\n");
        for code in &codes {
            let _ = writeln!(s, "- {}", bugcheck::explain(*code));
        }
        s.push('\n');
    }

    // Per-dump detail.
    let kd: Vec<&KCrash> = c.kernel.iter().collect();
    if !kd.is_empty() {
        let _ = writeln!(s, "### Kernel dump details\n");
        for k in kd {
            kernel_detail(&mut s, k);
        }
    }

    // User-mode.
    if !c.user.is_empty() {
        let _ = writeln!(s, "### Application crash dumps (user mode)\n");
        let _ = writeln!(
            s,
            "| app | faulting module | exception | count | first | last |\n|---|---|---|---|---|---|"
        );
        for g in groups(c) {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} |",
                cell(&g.app),
                cell(&g.module),
                cell(&g.code_text()),
                g.count,
                fmt_time(g.first),
                fmt_time(g.last)
            );
        }
        s.push('\n');
        let _ = writeln!(
            s,
            "| time (UTC) | app | exception | detail | module+offset (version) | uptime of process | file |\n|---|---|---|---|---|---|---|"
        );
        for u in &c.user {
            let d = &u.dump;
            let (exc, detail) = match &d.exception {
                Some(e) => (
                    format!("0x{:08X} {}", e.code, e.name),
                    e.detail.clone().unwrap_or_default(),
                ),
                None => ("-".into(), "no exception stream".into()),
            };
            let at = match (d.fault_offset, &d.exception) {
                (Some(o), _) => format!(
                    "{}+0x{o:X}{}",
                    u.module,
                    d.fault_module_version
                        .as_deref()
                        .map(|v| format!(" ({v})"))
                        .unwrap_or_default()
                ),
                (None, Some(e)) => format!("0x{:X} (no module)", e.address),
                _ => "-".into(),
            };
            let up = match (d.process_start, d.time) {
                (Some(a), Some(b)) if b >= a => human_secs((b.as_second() - a.as_second()) as u64),
                _ => "-".into(),
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {} | `{}` |",
                fmt_time(u.time),
                cell(&u.app),
                cell(&exc),
                cell(&detail),
                cell(&at),
                up,
                cell(&u.file)
            );
        }
        s.push('\n');
    }

    // WER reports.
    if !c.wer.is_empty() {
        let _ = writeln!(s, "### Windows Error Reporting reports (Report.wer)\n");
        let _ = writeln!(
            s,
            "| time (UTC) | event type | app / stop code | module | exception | file |\n|---|---|---|---|---|---|"
        );
        for w in c.wer.iter().rev().take(200) {
            let what = match w.bugcheck {
                Some(code) if w.is_kernel() => {
                    format!("{} {}", short_code(code), bugcheck::name(code))
                }
                _ => w.app.clone().unwrap_or_default(),
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | `{}` |",
                fmt_time(w.time),
                cell(&w.event_type),
                cell(&what),
                cell(w.module.as_deref().unwrap_or("")),
                cell(w.exception_code.as_deref().unwrap_or("")),
                cell(&w.file)
            );
        }
        if c.wer.len() > 200 {
            let _ = writeln!(s, "\n_{} older reports in report.json._", c.wer.len() - 200);
        }
        s.push('\n');
    }

    // Not copied / unreadable.
    let not_copied: Vec<&FileInventoryEntry> = inv_dumps
        .into_iter()
        .flatten()
        .chain(inv_wer.into_iter().flatten())
        .filter(|e| e.copied_to.is_none())
        .collect();
    if !not_copied.is_empty() || !c.bad.is_empty() {
        let _ = writeln!(s, "### Dumps not analysed\n");
        for e in not_copied.iter().take(50) {
            let _ = writeln!(
                s,
                "- `{}` ({} bytes, {}): {}",
                user::base_name(&e.source),
                e.bytes,
                e.modified,
                e.note
            );
        }
        for e in &c.bad {
            let _ = writeln!(s, "- `{}`: {}", e.file, e.error);
        }
        s.push('\n');
    }

    let _ = writeln!(s, "### Digging deeper with WinDbg\n");
    let _ = writeln!(
        s,
        "Open a dump with `windbg -z <file>` (symbols load from the Microsoft symbol server), then:\n\n\
         - `!analyze -v`: the debugger's own verdict (\"MODULE_NAME\", \"IMAGE_NAME\", \"FAILURE_BUCKET_ID\")\n\
         - `.bugcheck`, `kv` (stack), `lmvm <driver>` (version/date of a suspect driver), `lm t n` (all drivers with dates)\n\
         - user-mode dumps: `.ecxr` then `kb`; heap corruption: `!heap -s`\n\
         - per-dump commands are listed in the details above.\n\n\
         The offline attribution here is a heuristic (no symbols): a \"stack scan\" hit means the driver's code addresses were on the crashing thread's stack, not that it is guilty."
    );
    s
}

fn driver_stats(s: &mut String, b: &[&KCrash]) {
    let mut per: BTreeMap<String, (String, usize, usize, usize)> = BTreeMap::new();
    for k in b {
        for c in k.attribution.candidates.iter().filter(|c| !c.windows) {
            let e = per
                .entry(c.module.to_ascii_lowercase())
                .or_insert((c.module.clone(), 0, 0, 0));
            e.1 += 1;
            if !c.direct.is_empty() {
                e.2 += 1;
            }
            if k.attribution
                .probable
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(&c.module))
            {
                e.3 += 1;
            }
        }
    }
    if per.is_empty() {
        return;
    }
    let mut v: Vec<_> = per.into_values().collect();
    v.sort_by(|a, b| b.3.cmp(&a.3).then(b.2.cmp(&a.2)).then(b.1.cmp(&a.1)));
    let _ = writeln!(s, "#### Non-Windows drivers seen in the crashes\n");
    let _ = writeln!(
        s,
        "| driver | what | named as probable cause | faulting address in it | on the stack / implicated in |\n|---|---|---|---|---|"
    );
    for (name, seen, direct, probable) in v.iter().take(20) {
        let _ = writeln!(
            s,
            "| {} | {} | {probable} | {direct} | {seen} of {} crash(es) |",
            cell(name),
            cause::describe_driver(name).unwrap_or(""),
            b.len()
        );
    }
    s.push('\n');
}

fn human_secs(s: u64) -> String {
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, s % 86_400 / 3600)
    } else if s >= 3600 {
        format!("{}h {}m", s / 3600, s % 3600 / 60)
    } else if s >= 60 {
        format!("{}m {}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn kernel_detail(s: &mut String, k: &KCrash) {
    let d = &k.dump;
    let _ = writeln!(s, "#### `{}`\n", k.file);
    let _ = writeln!(
        s,
        "- {} {} at {} UTC{}",
        fmt_code(k.code),
        k.name,
        fmt_time(k.time),
        if k.live { " (live dump)" } else { "" }
    );
    if let Some(o) = &k.duplicate_of {
        let _ = writeln!(s, "- same crash as `{o}` (not counted twice)");
    }
    let _ = writeln!(s, "- parameters: `{}`", params_text(k));
    for p in &k.params_decoded {
        let _ = writeln!(s, "  - {p}");
    }
    let _ = writeln!(
        s,
        "- {}-bit, Windows build {}, {} CPU(s), {} ({} bytes){}",
        d.bits,
        d.build,
        d.processors,
        d.dump_type_name,
        k.bytes,
        d.uptime_secs
            .map(|u| format!(", uptime {}", human_secs(u)))
            .unwrap_or_default()
    );
    if !d.comment.trim().is_empty() {
        let _ = writeln!(s, "- comment: {}", cell(d.comment.trim()));
    }
    if let Some(t) = &d.triage {
        let _ = writeln!(
            s,
            "- triage data: {} drivers, {} unloaded, {} stack bytes, {} saved memory block(s){}",
            t.drivers.len(),
            t.unloaded.len(),
            t.stack_len,
            t.data_block_count,
            if t.valid { "" } else { " (end marker missing)" }
        );
    }
    let a = &k.attribution;
    let _ = writeln!(
        s,
        "- probably caused by: **{}** ({}) - {}",
        a.probable.as_deref().unwrap_or("-"),
        a.confidence.label(),
        a.reason
    );
    for addr in &a.addresses {
        let _ = writeln!(s, "  - {addr}");
    }
    let cands: Vec<String> = a
        .candidates
        .iter()
        .filter(|c| c.stack_hits > 0 || !c.direct.is_empty())
        .take(8)
        .map(|c| {
            format!(
                "{}{} ({} stack hit(s){})",
                c.module,
                if c.windows { " [Windows]" } else { "" },
                c.stack_hits,
                c.first_stack_pos
                    .map(|p| format!(", first at slot {p}"))
                    .unwrap_or_default()
            )
        })
        .collect();
    if !cands.is_empty() {
        let _ = writeln!(s, "- modules on the stack: {}", cands.join(", "));
    }
    if let Some(t) = &d.triage
        && !t.unloaded.is_empty()
    {
        let names: Vec<&str> = t
            .unloaded
            .iter()
            .map(|u| u.name.as_str())
            .take(10)
            .collect();
        let _ = writeln!(s, "- recently unloaded drivers: {}", names.join(", "));
    }
    for w in &d.warnings {
        let _ = writeln!(s, "- parser note: {w}");
    }
    let mut cmds = vec!["!analyze -v".to_string()];
    let p = d.params;
    match k.code {
        0x3B => cmds.push(format!(".cxr 0x{:X}; kb", p[2])),
        0x7E | 0x1000007E => cmds.push(format!(".cxr 0x{:X}; kb", p[3])),
        0x8E | 0x1000008E => cmds.push(format!(".trap 0x{:X}; kb", p[2])),
        0x139 => cmds.push(format!(".trap 0x{:X}; .exr 0x{:X}; kb", p[1], p[2])),
        0x9F if p[0] == 3 => cmds.push(format!("!irp 0x{:X}", p[3])),
        0x124 => cmds.push(format!("!errrec 0x{:X}", p[1])),
        0x133 => cmds.push("!dpcs; !running -it".into()),
        0x1A | 0x4E => cmds.push("!vm; !pfn".into()),
        0xEF | 0xF4 => cmds.push("!process 0 0; !thread".into()),
        _ => {}
    }
    if let Some(m) = &a.probable {
        cmds.push(format!("lmvm {}", m.trim_end_matches(".sys")));
    }
    let _ = writeln!(s, "- WinDbg: `{}`\n", cmds.join("`, `"));
}

fn data(c: &Collected, ev: &EventEvidence) -> Value {
    json!({
        "kernel": c.kernel,
        "user": c.user,
        "user_groups": groups(c),
        "wer_reports": c.wer,
        "unreadable": c.bad,
        "event_log_bsod_evidence": ev,
        "bsod_count": bsods(c).len(),
        "live_dump_count": lives(c).len(),
    })
}

#[cfg(test)]
mod tests {
    use super::kernel::fixture as kf;
    use super::user::fixture as uf;
    use super::*;
    use crate::report::test_util::TempArchive;

    const NT: u64 = 0xFFFF_F800_1000_0000;
    const NV: u64 = 0xFFFF_F800_4000_0000;
    const RT: u64 = 0xFFFF_F800_5000_0000;

    fn ft(unix: u64) -> u64 {
        (unix + 11_644_473_600) * 10_000_000
    }

    fn kdump(code: u32, params: [u64; 4], unix: u64, stack: &[u64]) -> Vec<u8> {
        kf::build64(&kf::Spec {
            code,
            params,
            time: ft(unix),
            build: 26100,
            drivers: &[
                kf::Drv {
                    name: "ntoskrnl.exe",
                    base: NT,
                    size: 0x100_0000,
                    ts: 1,
                },
                kf::Drv {
                    name: "nvlddmkm.sys",
                    base: NV,
                    size: 0x200_0000,
                    ts: 2,
                },
                kf::Drv {
                    name: "rt640x64.sys",
                    base: RT,
                    size: 0x10_0000,
                    ts: 3,
                },
            ],
            stack,
            unloaded: &[],
            dump_type: kernel::DUMP_TYPE_TRIAGE,
        })
    }

    fn run(t: &TempArchive) -> SectionReport {
        Dumps.run(&t.archive()).unwrap()
    }

    #[test]
    fn empty_archive() {
        let t = TempArchive::new("dumps-empty");
        let r = run(&t);
        assert!(r.markdown.contains("No kernel crash dumps"));
        assert!(r.timeline.is_empty());
        assert!(r.findings.iter().all(|f| f.severity <= Severity::Note));
    }

    #[test]
    fn random_codes_point_at_ram() {
        let t = TempArchive::new("dumps-ram");
        let day = 86_400;
        let base = 1_765_000_000;
        t.put(
            "dumps/minidump/a.dmp",
            kdump(0x50, [0x10, 0, NT + 5, 0], base, &[NT + 1]),
        )
        .put(
            "dumps/minidump/b.dmp",
            kdump(0x1A, [0x41790, 0, 0, 0], base + day, &[]),
        )
        .put(
            "dumps/minidump/c.dmp",
            kdump(
                0x124,
                [0, 0xFFFF_A000_0000_0000, 0xBE00_0000, 0x1],
                base + 2 * day,
                &[NV + 3],
            ),
        )
        .put(
            "dumps/minidump/d.dmp",
            kdump(0xD1, [0, 2, 0, NV + 0x40], base + 3 * day, &[]),
        )
        // The same crash as d.dmp, copied by WER: not counted twice.
        .put(
            "wer/ReportArchive/Kernel_d1/d1copy.dmp",
            kdump(0xD1, [0, 2, 0, NV + 0x40], base + 3 * day + 30, &[]),
        )
        .put("dumps/inventory.json", "[]")
        .put("dumps/minidump/junk.dmp", b"garbage!garbage!");
        let r = run(&t);
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.starts_with("4 BSOD(s)")),
            "{titles:#?}"
        );
        let pat = r
            .findings
            .iter()
            .find(|f| f.title.starts_with("Memory-corruption pattern"))
            .expect("pattern finding");
        assert_eq!(pat.severity, Severity::Bad);
        assert!(pat.score >= 9);
        assert!(
            titles
                .iter()
                .any(|t| t.contains("WHEA_UNCORRECTABLE_ERROR"))
        );
        assert!(titles.iter().any(|t| t.starts_with("nvlddmkm.sys (NVIDIA display driver) implicated in 1 of 4")));
        assert_eq!(r.timeline.len(), 4);
        assert!(
            r.markdown
                .contains("| 0xD1 DRIVER_IRQL_NOT_LESS_OR_EQUAL |")
        );
        assert!(r.markdown.contains("same crash as"));
        assert!(r.markdown.contains("unknown dump format"));
        assert!(r.markdown.contains("`!errrec 0xFFFFA00000000000`"));
        assert_eq!(r.data["bsod_count"], 4);
    }

    #[test]
    fn one_driver_repeatedly() {
        let t = TempArchive::new("dumps-drv");
        for i in 0..3u64 {
            t.put(
                &format!("dumps/minidump/{i}.dmp"),
                kdump(
                    0xD1,
                    [0, 2, 0, RT + 0x10 + i],
                    1_765_000_000 + i * 86_400,
                    &[],
                ),
            );
        }
        let r = run(&t);
        let f = r
            .findings
            .iter()
            .find(|f| f.title.starts_with("rt640x64.sys"))
            .unwrap();
        assert_eq!(f.severity, Severity::Bad);
        assert_eq!(f.score, 8);
        assert!(f.title.contains("3 of 3"));
        assert!(
            !r.findings
                .iter()
                .any(|f| f.title.starts_with("Memory-corruption"))
        );
    }

    #[test]
    fn live_kernel_reports_are_gpu_hangs() {
        let t = TempArchive::new("dumps-lkr");
        t.put(
            "dumps/LiveKernelReports/WATCHDOG/WATCHDOG-1.dmp",
            kdump(
                0x141,
                [0xFFFF_C000_0000_0000, NV + 0x500, 0, 0],
                1_765_000_000,
                &[],
            ),
        );
        let r = run(&t);
        let f = r
            .findings
            .iter()
            .find(|f| f.title.contains("GPU hang"))
            .unwrap();
        assert_eq!(f.severity, Severity::Warn);
        assert!(f.details.iter().any(|d| d.contains("nvlddmkm.sys")));
        assert!(
            !r.findings
                .iter()
                .any(|f| f.title.contains("BSOD(s) in kernel dumps"))
        );
        assert_eq!(r.timeline[0].kind, "live kernel dump");
    }

    #[test]
    fn user_dumps_and_wer() {
        let t = TempArchive::new("dumps-user");
        let gpu = r"C:\Windows\System32\DriverStore\nvwgf2umx.dll";
        for (i, app) in ["a.exe", "b.exe", "c.exe", "d.exe"].iter().enumerate() {
            let b = uf::build(&uf::Spec {
                time: 1_765_000_000 + i as u32 * 1000,
                modules: &[
                    (app, 0x1_4000_0000, 0x10_0000),
                    (gpu, 0x7FF7_0000_0000, 0x400_0000),
                ],
                exception: Some((0xC0000005, 0x7FF7_0000_0010, &[0, 0])),
            });
            t.put(&format!("wer/CrashDumps/user/{app}.{i}.dmp"), b);
        }
        let mut wer: Vec<u8> = vec![0xFF, 0xFE];
        for u in "Version=1\r\nEventType=BlueScreen\r\nEventTime=134000000000000000\r\nSig[0].Name=BCCode\r\nSig[0].Value=124\r\n".encode_utf16() {
            wer.extend_from_slice(&u.to_le_bytes());
        }
        t.put("wer/ReportArchive/Kernel_124_x/Report.wer", wer);
        let r = run(&t);
        let f = r
            .findings
            .iter()
            .find(|f| {
                f.title.starts_with(
                    "nvwgf2umx.dll (NVIDIA graphics driver, user mode) is the faulting module in 4",
                )
            })
            .unwrap();
        assert_eq!(f.severity, Severity::Warn);
        // Same module + offset every time: a software bug, not the scattered RAM pattern.
        assert!(
            !r.findings
                .iter()
                .any(|f| f.title.contains("memory-error app crashes"))
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("BSOD(s) recorded"))
        );
        assert!(
            r.markdown
                .contains("| a.exe | nvwgf2umx.dll | 0xC0000005 ACCESS_VIOLATION | 1 |")
        );
        assert!(r.markdown.contains("0x124 WHEA_UNCORRECTABLE_ERROR"));
        assert_eq!(r.data["user"].as_array().unwrap().len(), 4);
        // One per app dump + the WER BlueScreen.
        assert_eq!(r.timeline.len(), 5);
    }

    #[test]
    fn scattered_app_crashes_point_at_ram() {
        let t = TempArchive::new("dumps-scatter");
        let cases: [(&str, &str, u32, &[u64]); 5] = [
            ("a.exe", "x.dll", 0xC0000005, &[0, 0x10]),
            ("b.exe", "y.dll", 0xC0000374, &[]),
            ("c.exe", "z.dll", 0xC0000409, &[3]),
            ("d.exe", "w.dll", 0xC0000005, &[1, 0x20]),
            // abort(): not a memory error
            ("e.exe", "v.dll", 0xC0000409, &[7]),
        ];
        for (i, (app, dll, code, params)) in cases.iter().enumerate() {
            let b = uf::build(&uf::Spec {
                time: 1_765_000_000 + i as u32 * 1000,
                modules: &[
                    (app, 0x1_4000_0000, 0x10_0000),
                    (dll, 0x7FF7_0000_0000, 0x1000),
                ],
                exception: Some((*code, 0x7FF7_0000_0010 + i as u64, params)),
            });
            t.put(&format!("wer/CrashDumps/u/{app}.{i}.dmp"), b);
        }
        let r = run(&t);
        let f = r
            .findings
            .iter()
            .find(|f| f.title.contains("memory-error app crashes"))
            .expect("scattered pattern");
        assert!(
            f.title
                .starts_with("4 memory-error app crashes in 4 different programs")
        );
    }

    #[test]
    fn missing_dumps_explained_from_event_log() {
        let t = TempArchive::new("dumps-missing");
        t.put(
            KEY_EVENTS_JSONL,
            "{\"time\":\"2026-01-01T00:00:00Z\",\"channel\":\"System\",\"provider\":\"Microsoft-Windows-Kernel-Power\",\"event_id\":41,\"level\":\"Critical\",\"record_id\":1,\"computer\":\"x\",\"data\":{\"BugcheckCode\":\"80\"}}\n\
             {\"provider\":\"Microsoft-Windows-WER-SystemErrorReporting\",\"event_id\":1001,\"data\":{\"param1\":\"0x0000001a (0x41790, 0, 0, 0)\"}}\nnot json\n",
        )
        .put("dumps/inventory.json", "[]");
        let r = run(&t);
        let f = r
            .findings
            .iter()
            .find(|f| f.title.contains("no kernel minidump"))
            .unwrap();
        assert!(
            f.details
                .iter()
                .any(|d| d.contains("0x50 PAGE_FAULT_IN_NONPAGED_AREA x1"))
        );
        assert!(
            f.details
                .iter()
                .any(|d| d.contains("0x1A MEMORY_MANAGEMENT x1"))
        );
        assert!(f.details.iter().any(|d| d.contains("not writing dumps")));
    }

    #[test]
    fn garbage_everywhere_never_panics() {
        let t = TempArchive::new("dumps-garbage");
        t.put("dumps/inventory.json", "{not json")
            .put("wer/inventory.json", "[{\"source\":1}]")
            .put("dumps/minidump/empty.dmp", b"")
            .put("dumps/minidump/short.dmp", b"PAGEDU64")
            .put("dumps/MEMORY.DMP", b"PAGEDUMP\x00\x00")
            .put("wer/CrashDumps/x/a.exe.1.dmp", b"MDMP")
            .put("wer/ReportQueue/r/Report.wer", [0xFFu8, 0xFE, 0x41])
            .put(KEY_EVENTS_JSONL, "\u{0}\u{1}garbage");
        let r = run(&t);
        assert!(r.markdown.contains("Dumps not analysed"));
    }
}
