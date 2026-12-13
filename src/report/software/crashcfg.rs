//! Can this PC write crash dumps at all? CrashControl, page file, Driver Verifier, WER and
//! Session Manager settings.

use serde_json::{Map, Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::util::{cell, parse_u64};
use crate::model::{
    ENV_TXT, MEMORY_DMP, MINIDUMP_DIR, REG_CRASH_CONTROL_JSON, REG_MEMORY_MANAGEMENT_JSON,
    VERIFIER_TXT,
};
use crate::report::{Finding, Severity};

const REG_WER_JSON: &str = "registry/WER.json";
const REG_SESSION_MANAGER_JSON: &str = "registry/SessionManager.json";

fn num(m: &Map<String, Value>, k: &str) -> Option<u64> {
    match m.get(k)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_u64(s),
        _ => None,
    }
}

fn string(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// REG_MULTI_SZ (array) or REG_SZ as a list of non-empty strings.
fn strings(m: &Map<String, Value>, k: &str) -> Vec<String> {
    match m.get(k) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

pub fn dump_type_name(t: u64, filter_pages: bool) -> &'static str {
    match t {
        0 => "none (dumps disabled)",
        1 if filter_pages => "active memory dump",
        1 => "complete memory dump",
        2 => "kernel memory dump",
        3 => "small memory dump (minidump)",
        7 => "automatic memory dump",
        _ => "unknown type",
    }
}

/// One `PagingFiles` entry: `C:\pagefile.sys 1024 4096` (MB), `?:\pagefile.sys` (system
/// managed on every drive) or `C:\pagefile.sys` / `... 0 0` (system managed).
#[derive(Debug, PartialEq)]
pub struct PageFile {
    pub path: String,
    pub min_mb: Option<u64>,
    pub max_mb: Option<u64>,
}

pub fn parse_paging_file(s: &str) -> PageFile {
    let mut it = s.split_whitespace();
    let path = it.next().unwrap_or("").to_string();
    let min_mb = it.next().and_then(|x| x.parse().ok());
    let max_mb = it.next().and_then(|x| x.parse().ok());
    PageFile {
        path,
        min_mb,
        max_mb,
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Verifier {
    pub flags: Option<u64>,
    pub drivers: Vec<String>,
}

impl Verifier {
    pub fn active(&self) -> bool {
        self.flags.is_some_and(|f| f != 0) || !self.drivers.is_empty()
    }
}

/// `verifier /querysettings` output.
pub fn parse_verifier(t: &str) -> Verifier {
    let mut v = Verifier::default();
    let mut in_drivers = false;
    for line in t.lines() {
        let l = line.trim();
        if v.flags.is_none()
            && let Some((_, rest)) = l.split_once(':')
            && let Some(hex) = rest.trim().strip_prefix("0x")
            && hex.len() == 8
        {
            v.flags = u64::from_str_radix(hex, 16).ok();
            continue;
        }
        if l.to_ascii_lowercase().starts_with("verified drivers") {
            in_drivers = true;
            continue;
        }
        if in_drivers {
            for tok in l.split([' ', ',', '\t']) {
                let tok = tok.trim_start_matches("Name:").trim();
                if tok.to_ascii_lowercase().ends_with(".sys") && v.drivers.len() < 100 {
                    v.drivers.push(tok.to_string());
                }
            }
        }
    }
    v
}

pub fn run(inp: &Inputs, out: &mut Out) {
    let a = inp.a;
    out.h3("Crash dump configuration");
    let cc: Option<Map<String, Value>> = a.json(REG_CRASH_CONTROL_JSON);
    let mm: Option<Map<String, Value>> = a.json(REG_MEMORY_MANAGEMENT_JSON);
    let mut data = Map::new();
    let mut rows: Vec<Vec<String>> = Vec::new();

    let minidumps = a
        .files(&format!("{MINIDUMP_DIR}/"))
        .iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(".dmp"))
        .count();
    let memory_dmp = a.exists(MEMORY_DMP);

    let system_drive = text(a, ENV_TXT)
        .and_then(|t| {
            t.lines().find_map(|l| {
                let (k, v) = l.split_once('=')?;
                k.eq_ignore_ascii_case("SystemDrive")
                    .then(|| v.trim().to_ascii_uppercase())
            })
        })
        .unwrap_or_else(|| "C:".into());

    let dump_type = cc.as_ref().and_then(|m| num(m, "CrashDumpEnabled"));
    let filter_pages = cc
        .as_ref()
        .and_then(|m| num(m, "FilterPages"))
        .is_some_and(|x| x == 1);
    let dedicated = cc.as_ref().and_then(|m| string(m, "DedicatedDumpFile"));

    match &cc {
        None => out.line("_registry/CrashControl.json missing: dump settings unknown._\n"),
        Some(m) => {
            let t = dump_type.unwrap_or(7);
            rows.push(vec![
                "CrashDumpEnabled".into(),
                dump_type
                    .map(|x| x.to_string())
                    .unwrap_or("(missing)".into()),
                dump_type_name(t, filter_pages).into(),
            ]);
            let auto = num(m, "AutoReboot");
            rows.push(vec![
                "AutoReboot".into(),
                auto.map(|x| x.to_string()).unwrap_or_default(),
                match auto {
                    Some(0) => "stays on the blue screen (stop code readable)".into(),
                    _ => "reboots right after the BSOD".into(),
                },
            ]);
            for k in [
                "DumpFile",
                "MinidumpDir",
                "MinidumpsCount",
                "Overwrite",
                "DedicatedDumpFile",
                "DumpFileSize",
                "IgnorePagefileSize",
                "AlwaysKeepMemoryDump",
                "DisableEmoticon",
            ] {
                if let Some(v) = m.get(k) {
                    let v = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    rows.push(vec![k.into(), cell(&v, 80), String::new()]);
                }
            }
            if t == 0 {
                out.finding(
                    Finding::new(
                        Severity::Warn,
                        "Crash dumps are disabled (CrashDumpEnabled = 0): BSODs leave no dump to analyse",
                    )
                    .detail("Settings > System > About > Advanced system settings > Startup and Recovery: set 'Automatic memory dump'")
                    .score(2),
                );
            }
            data.insert(
                "crash_control".into(),
                json!({"dump_type": dump_type, "dump_type_name": dump_type_name(t, filter_pages),
                       "auto_reboot": auto, "dedicated_dump_file": dedicated}),
            );
        }
    }

    // Page file.
    let paging: Vec<PageFile> = mm
        .as_ref()
        .map(|m| strings(m, "PagingFiles"))
        .unwrap_or_default()
        .iter()
        .map(|s| parse_paging_file(s))
        .collect();
    let existing = mm
        .as_ref()
        .map(|m| strings(m, "ExistingPageFiles"))
        .unwrap_or_default();
    let cim_rows = inp.cim("Win32_PageFileUsage");
    let cim_known = a.exists("system/cim/Win32_PageFileUsage.json");
    let cim_names: Vec<String> = cim_rows
        .iter()
        .filter_map(|r| r.get("Name").and_then(Value::as_str).map(str::to_string))
        .collect();
    for p in &paging {
        rows.push(vec![
            "PagingFiles".into(),
            cell(&p.path, 60),
            match (p.min_mb, p.max_mb) {
                (Some(0), Some(0)) | (None, None) => "system managed".into(),
                (Some(a), Some(b)) => format!("fixed {a}..{b} MB"),
                _ => String::new(),
            },
        ]);
    }
    for n in &cim_names {
        rows.push(vec!["page file in use".into(), cell(n, 60), String::new()]);
    }
    if mm.is_some() && paging.is_empty() {
        rows.push(vec![
            "PagingFiles".into(),
            "(empty)".into(),
            "no page file configured".into(),
        ]);
    }
    out.table(&["setting", "value", "meaning"], &rows);

    let any_pagefile = !paging.is_empty() || !existing.is_empty() || !cim_names.is_empty();
    let pagefile_known = mm.is_some() || cim_known;
    let sd = system_drive.to_ascii_lowercase();
    let on_boot = paging.iter().any(|p| {
        let l = p.path.to_ascii_lowercase();
        l.starts_with("?:") || l.starts_with(&sd)
    }) || cim_names
        .iter()
        .chain(existing.iter())
        .any(|n| n.to_ascii_lowercase().contains(&format!("{sd}\\")));
    let dumps_wanted = dump_type.is_none_or(|t| t != 0);
    let evidence = format!(
        "dumps in the archive: {minidumps} minidump(s){}",
        if memory_dmp { " + MEMORY.DMP" } else { "" }
    );
    if dumps_wanted && dedicated.is_none() && pagefile_known && !any_pagefile {
        out.finding(
            Finding::new(
                Severity::Warn,
                "No page file: Windows cannot write a crash dump, so BSODs leave no minidump",
            )
            .detail("MemoryManagement\\PagingFiles is empty and no page file is in use")
            .detail(evidence.clone())
            .detail(format!(
                "fix: System Properties > Performance > Virtual memory: 'System managed size' on {system_drive}"
            ))
            .score(2),
        );
    } else if dumps_wanted && dedicated.is_none() && any_pagefile && !on_boot && !paging.is_empty()
    {
        out.finding(
            Finding::new(
                Severity::Warn,
                format!(
                    "Page file is not on the system drive ({system_drive}): crash dumps cannot be written"
                ),
            )
            .detail(format!(
                "PagingFiles: {}",
                paging
                    .iter()
                    .map(|p| p.path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .detail(evidence.clone())
            .score(2),
        );
    } else if let Some(t) = dump_type
        && matches!(t, 1 | 2 | 7)
        && let Some(max) = paging
            .iter()
            .filter(|p| p.path.to_ascii_lowercase().starts_with(&sd))
            .filter_map(|p| p.max_mb)
            .filter(|&m| m > 0)
            .max()
        && max < 800
    {
        out.finding(
            Finding::new(
                Severity::Note,
                format!(
                    "Page file limited to {max} MB: possibly too small for a {}",
                    dump_type_name(t, filter_pages)
                ),
            )
            .detail(evidence.clone()),
        );
    }
    data.insert(
        "page_files".into(),
        json!({"configured": paging.iter().map(|p| &p.path).collect::<Vec<_>>(),
               "in_use": cim_names, "on_system_drive": on_boot}),
    );
    out.line(format!("{evidence}.\n"));

    // Driver Verifier.
    match text(a, VERIFIER_TXT) {
        None => out.line("Driver Verifier: `verifier.txt` missing (not collected).\n"),
        Some(t) => {
            let v = parse_verifier(&t);
            if v.active() {
                let mut f = Finding::new(
                    Severity::Warn,
                    "Driver Verifier is ACTIVE: it deliberately BSODs on driver bugs (the driver it names is the suspect)",
                )
                .detail(format!(
                    "flags 0x{:08X}; verified drivers: {}",
                    v.flags.unwrap_or(0),
                    if v.drivers.is_empty() {
                        "(none listed)".to_string()
                    } else {
                        v.drivers.join(", ")
                    }
                ))
                .detail("turn it off after testing: `verifier /reset` (admin) and reboot")
                .score(3);
                if v.drivers.len() > 20 {
                    f = f.detail("many drivers verified: expect slow boot and frequent crashes");
                }
                out.finding(f);
                out.line(format!(
                    "Driver Verifier: **active**, flags 0x{:08X}, {} driver(s).\n",
                    v.flags.unwrap_or(0),
                    v.drivers.len()
                ));
            } else {
                out.line("Driver Verifier: not active.\n");
            }
            data.insert(
                "verifier".into(),
                json!({"active": v.active(), "flags": v.flags, "drivers": v.drivers}),
            );
        }
    }

    // WER and Session Manager oddities.
    if let Some(Value::Object(wer)) = a.json::<Value>(REG_WER_JSON) {
        let key = wer
            .iter()
            .find(|(k, _)| {
                k.to_ascii_lowercase()
                    .ends_with("\\windows error reporting")
            })
            .and_then(|(_, v)| v.as_object());
        if let Some(k) = key
            && num(k, "Disabled") == Some(1)
        {
            out.finding(
                Finding::new(
                    Severity::Note,
                    "Windows Error Reporting is disabled: fewer app-crash reports and LiveKernelReports to look at",
                )
                .detail("HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting\\Disabled = 1 (kernel crash dumps are not affected)"),
            );
            out.line("Windows Error Reporting: **disabled** (`Disabled = 1`).\n");
        }
    }
    if let Some(sm) = a.json::<Map<String, Value>>(REG_SESSION_MANAGER_JSON) {
        let gf = num(&sm, "GlobalFlag").unwrap_or(0);
        if gf != 0 {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!(
                        "Session Manager GlobalFlag = 0x{gf:X} (debugging flags set system-wide)"
                    ),
                )
                .detail("set by gflags / debugging tools; can change heap/pool behaviour"),
            );
        }
        let be = strings(&sm, "BootExecute");
        let extra: Vec<&String> = be
            .iter()
            .filter(|s| !s.to_ascii_lowercase().starts_with("autocheck autochk"))
            .collect();
        if !extra.is_empty() {
            out.finding(
                Finding::new(
                    Severity::Note,
                    "Extra boot-time programs in Session Manager BootExecute",
                )
                .detail(
                    extra
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                )
                .detail("usually antivirus/defrag/cleanup tools running before Windows starts"),
            );
        }
        let pending = strings(&sm, "PendingFileRenameOperations").len();
        if pending > 0 {
            out.line(format!(
                "Session Manager: {pending} pending file rename operation(s) (a reboot is pending).\n"
            ));
        }
    }
    out.data.insert("crash_config".into(), Value::Object(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;
    use crate::report::{Section, Severity};

    #[test]
    fn verifier_parse() {
        let off = "Verifier Flags: 0x00000000\n\n  Standard Flags:\n    [ ] 0x00000001 Special pool.\n    [X] Indicates flag is enabled.\n\n  Verified Drivers:\n\n    None\n";
        assert!(!parse_verifier(off).active());
        let on = "Verifier Flags: 0x0002093b\n\n  Verified Drivers:\n\n    Name: exdrv.sys, loads: 1, unloads: 0\n    Name: other.sys, loads: 1, unloads: 0\n";
        let v = parse_verifier(on);
        assert!(v.active());
        assert_eq!(v.drivers, vec!["exdrv.sys", "other.sys"]);
    }

    #[test]
    fn paging_entries() {
        assert_eq!(
            parse_paging_file(r"C:\pagefile.sys 1024 4096"),
            PageFile {
                path: r"C:\pagefile.sys".into(),
                min_mb: Some(1024),
                max_mb: Some(4096)
            }
        );
        assert_eq!(parse_paging_file(r"?:\pagefile.sys").min_mb, None);
    }

    #[test]
    fn no_pagefile_means_no_dumps() {
        let t = TempArchive::new("software-crashcfg");
        t.put(
            REG_CRASH_CONTROL_JSON,
            r#"{"AutoReboot":1,"CrashDumpEnabled":3,"MinidumpDir":"%SystemRoot%\\Minidump"}"#,
        )
        .put(REG_MEMORY_MANAGEMENT_JSON, r#"{"PagingFiles":[]}"#)
        .put("system/cim/Win32_PageFileUsage.json", "[\n\n]")
        .put(
            VERIFIER_TXT,
            "Verifier Flags: 0x00000000\n  Verified Drivers:\n    None\n",
        )
        .put(
            REG_WER_JSON,
            r#"{"HKLM\\SOFTWARE\\Microsoft\\Windows\\Windows Error Reporting":{"Disabled":1}}"#,
        );
        let r = super::super::Software.run(&t.archive()).unwrap();
        let f = r
            .findings
            .iter()
            .find(|f| f.title.starts_with("No page file"))
            .expect("no-pagefile finding");
        assert_eq!(f.severity, Severity::Warn);
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("Error Reporting is disabled"))
        );
        assert!(!r.findings.iter().any(|f| f.title.contains("Verifier")));
        assert!(r.markdown.contains("small memory dump"));
    }

    #[test]
    fn dumps_disabled_and_verifier_on() {
        let t = TempArchive::new("software-crashcfg2");
        t.put(REG_CRASH_CONTROL_JSON, r#"{"CrashDumpEnabled":0}"#)
            .put(
                REG_MEMORY_MANAGEMENT_JSON,
                r#"{"PagingFiles":["?:\\pagefile.sys"]}"#,
            )
            .put(
                VERIFIER_TXT,
                "Verifier Flags: 0x00000009\n  Verified Drivers:\n    Name: exdrv.sys, loads: 1\n",
            );
        let r = super::super::Software.run(&t.archive()).unwrap();
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("dumps are disabled"))
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("Verifier is ACTIVE"))
        );
        assert!(
            !r.findings
                .iter()
                .any(|f| f.title.starts_with("No page file"))
        );
    }
}
