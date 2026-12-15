//! OS integrity and servicing: CBS.log / dism.log (corruption, failed packages, error
//! codes), installed updates (hotfixes.json) and Windows setup/upgrade logs (Panther).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::util::{Civil, cell, days_between, parse_date, parse_datetime};
use crate::model::{CBS_LOG, DISM_LOG, HOTFIXES_JSON, PANTHER_DIR};
use crate::report::{Finding, Severity, TimelineEvent};

/// Servicing / setup error codes worth naming.
pub fn known_code(code: &str) -> Option<&'static str> {
    let c = code.to_ascii_lowercase();
    let c = c.trim_start_matches("0x");
    Some(match c {
        "800f081f" => "CBS_E_SOURCE_MISSING: repair source files not found",
        "80073712" => "ERROR_SXS_COMPONENT_STORE_CORRUPT: component store is corrupted",
        "800f0831" => "CBS_E_STORE_CORRUPTION: a package manifest is missing (store corruption)",
        "800f0922" => {
            "CBS_E_INSTALLERS_FAILED: update install failed (often System Reserved/EFI partition too small or VPN)"
        }
        "800f0988" => "PSFX_E_INVALID_DELTA_COMBINATION: component store needs cleanup",
        "80070002" => "file not found",
        "80070003" => "path not found",
        "80070005" => "access denied",
        "80070070" => "not enough disk space",
        "8007000d" => "data is invalid (corrupted download/metadata)",
        "80070570" => "file or directory is corrupted and unreadable (disk/RAM problem!)",
        "8007045d" => "I/O device error (disk/RAM problem!)",
        "80070017" => "CRC error (disk/RAM problem!)",
        "c1900101" => {
            "upgrade rolled back because of a driver (driver crashed or incompatible during setup)"
        }
        "c1900200" | "c1900202" => "PC does not meet the upgrade requirements",
        "c1900204" => "upgrade option not available",
        "c1900208" => "an incompatible app blocks the upgrade",
        "c1900107" => "a previous upgrade still needs cleanup (reboot)",
        "c1900223" => "download/update service problem",
        "c1800118" => "WSUS decryption problem",
        "8007042b" => "setup process terminated unexpectedly",
        "8007001f" => {
            "a device attached to the system is not functioning (driver problem during upgrade)"
        }
        _ => return None,
    })
}

/// Generic codes that show up in healthy logs (missing optional files, access checks).
fn routine_code(code: &str) -> bool {
    matches!(
        code.to_ascii_lowercase().trim_start_matches("0x"),
        "80070002" | "80070003" | "80070005"
    )
}

/// Codes that point at hardware/RAM/disk corruption rather than servicing state.
fn hardware_hint(code: &str) -> bool {
    matches!(
        code.to_ascii_lowercase().trim_start_matches("0x"),
        "80070570" | "8007045d" | "80070017"
    )
}

/// 8-hex-digit HRESULT-like codes in a line (`0x800f081f`, `hr:0x...`, `HRESULT = 0x...`).
fn codes_in(line: &str) -> Vec<String> {
    let mut v = Vec::new();
    let lower = line.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("0x") {
        let s = pos + i + 2;
        let hex: String = lower[s..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if hex.len() == 8 && (hex.starts_with('8') || hex.starts_with('c')) {
            v.push(format!("0x{hex}"));
        }
        pos = s;
    }
    v
}

#[derive(Debug, Default)]
pub struct CbsScan {
    pub lines: usize,
    pub first: Option<Civil>,
    pub last: Option<Civil>,
    /// SFC could not repair these (path or text).
    pub cannot_repair: Vec<String>,
    pub repaired: usize,
    pub corruption: Vec<String>,
    pub errors: usize,
    /// error message (without time) → (count, last time)
    pub error_msgs: BTreeMap<String, (usize, Option<Civil>)>,
    pub codes: BTreeMap<String, usize>,
}

/// Noise that is logged as Error on healthy systems.
const NOISE: &[&str] = &[
    "time_internaltopublic",
    "failed to get the dismcore",
    "failed to query the target",
    "israngerequestsupported",
    "watsonhelper",
    "aeinv:",
    "appraiser:",
    "sdbpgetmatchinginfoblocks",
    "failed to get session id",
];

/// CBS.log / dism.log style: `2026-12-13 12:59:12, Error    CBS    message`.
pub fn scan_cbs(t: &str) -> CbsScan {
    let mut s = CbsScan::default();
    for line in t.lines() {
        s.lines += 1;
        let time = line.get(..19).and_then(parse_datetime);
        if time.is_some() {
            if s.first.is_none() {
                s.first = time;
            }
            s.last = time;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("cannot repair member file")
            || lower.contains("could not reproject corrupted file")
        {
            if s.cannot_repair.len() < 20 {
                s.cannot_repair
                    .push(cell(line.get(21..).unwrap_or(line), 220));
            }
            continue;
        }
        if lower.contains("repairing corrupted file") || lower.contains("repaired file") {
            s.repaired += 1;
        }
        let corrupt = (lower.contains("corrupt")
            && !lower.contains("no component store corruption")
            && !lower.contains("corruption: 0")
            && !lower.contains("corrupt: 0")
            && !lower.contains("checking for corruption"))
            || lower.contains("hashes for file member")
            || lower.contains("store corruption")
            || lower.contains("manifest hash");
        if corrupt && s.corruption.len() < 30 {
            s.corruption.push(cell(line.get(21..).unwrap_or(line), 220));
        }
        let is_error = line
            .get(19..40)
            .is_some_and(|x| x.trim_start_matches(',').trim_start().starts_with("Error"));
        if is_error && !NOISE.iter().any(|n| lower.contains(n)) {
            s.errors += 1;
            for c in codes_in(line) {
                *s.codes.entry(c).or_default() += 1;
            }
            let msg = line.get(19..).unwrap_or("").trim_start_matches(',').trim();
            let msg = msg.trim_start_matches("Error").trim();
            // Drop PID/TID noise so identical messages group.
            let key: String = cell(msg, 160)
                .split_whitespace()
                .filter(|w| !w.starts_with("PID=") && !w.starts_with("TID="))
                .collect::<Vec<_>>()
                .join(" ");
            if s.error_msgs.len() < 2000 || s.error_msgs.contains_key(&key) {
                let e = s.error_msgs.entry(key).or_insert((0, None));
                e.0 += 1;
                e.1 = time.or(e.1);
            }
        }
    }
    s
}

fn report_log(inp: &Inputs, out: &mut Out, rel: &str, label: &str, data: &mut Map<String, Value>) {
    let Some(t) = text(inp.a, rel) else {
        out.line(format!("{label}: _missing_.\n"));
        return;
    };
    let s = scan_cbs(&t);
    out.line(format!(
        "{label}: {} lines{}, {} error lines (known noise excluded), {} corruption mentions, {} unrepairable, {} repaired.\n",
        s.lines,
        match (s.first, s.last) {
            (Some(a), Some(b)) => format!(" ({} .. {})", a.ymd(), b.ymd()),
            _ => String::new(),
        },
        s.errors,
        s.corruption.len(),
        s.cannot_repair.len(),
        s.repaired
    ));
    if !s.cannot_repair.is_empty() {
        let mut f = Finding::new(
            Severity::Warn,
            format!("{label}: system file check found corruption it could NOT repair ({} file(s))", s.cannot_repair.len()),
        )
        .detail("run `DISM /Online /Cleanup-Image /RestoreHealth` then `sfc /scannow` (admin); repeated corruption can come from unstable RAM or a failing disk")
        .score(3);
        for l in s.cannot_repair.iter().take(5) {
            f = f.detail(l.clone());
        }
        out.finding(f);
    } else if !s.corruption.is_empty() {
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "{label}: {} line(s) mention component/file corruption",
                s.corruption.len()
            ),
        )
        .detail("check with `DISM /Online /Cleanup-Image /ScanHealth` (admin)")
        .score(if s.repaired > 0 { 1 } else { 2 });
        for l in s.corruption.iter().take(4) {
            f = f.detail(l.clone());
        }
        out.finding(f);
    }
    let named: Vec<(&String, &usize)> = s
        .codes
        .iter()
        .filter(|(c, _)| known_code(c).is_some() && !routine_code(c))
        .collect();
    if !named.is_empty() {
        let hw = named.iter().any(|(c, _)| hardware_hint(c));
        let mut f = Finding::new(
            if hw { Severity::Warn } else { Severity::Note },
            format!(
                "{label}: servicing errors {}",
                named
                    .iter()
                    .map(|(c, n)| format!("{c} (x{n})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )
        .score(if hw { 2 } else { 1 });
        for (c, _) in &named {
            f = f.detail(format!("{c}: {}", known_code(c).unwrap_or("")));
        }
        out.finding(f);
    }
    let mut top: Vec<(&String, &(usize, Option<Civil>))> = s.error_msgs.iter().collect();
    top.sort_by_key(|a| std::cmp::Reverse(a.1.1));
    let rows: Vec<Vec<String>> = top
        .iter()
        .take(12)
        .map(|(m, (n, t))| {
            vec![
                t.map(|c| c.ymd()).unwrap_or_default(),
                n.to_string(),
                cell(m, 200),
            ]
        })
        .collect();
    if !rows.is_empty() {
        out.line(format!("Most recent distinct {label} errors:\n"));
        out.table(&["last seen (local)", "count", "message"], &rows);
    }
    data.insert(
        label.to_string(),
        json!({"lines": s.lines, "errors": s.errors, "corruption": s.corruption.len(),
               "cannot_repair": s.cannot_repair, "repaired": s.repaired, "codes": s.codes}),
    );
}

fn panther(inp: &Inputs, out: &mut Out, data: &mut Map<String, Value>) {
    let files: Vec<&str> = inp.a.files(&format!("{PANTHER_DIR}/"));
    let errs: Vec<&&str> = files
        .iter()
        .filter(|f| {
            let n = super::util::file_name(f).to_ascii_lowercase();
            n == "setuperr.log" || n == "setupact.log"
        })
        .collect();
    if errs.is_empty() {
        out.line("Windows setup logs (Panther): _none in the archive_.\n");
        return;
    }
    let mut codes: BTreeMap<String, (usize, Option<Civil>)> = BTreeMap::new();
    let mut rollback: Option<Civil> = None;
    let mut range: (Option<Civil>, Option<Civil>) = (None, None);
    for rel in errs {
        let Some(t) = text(inp.a, rel) else { continue };
        for line in t.lines() {
            let time = line.get(..19).and_then(parse_datetime);
            if let Some(c) = time {
                range.0 = Some(range.0.map_or(c, |x: Civil| x.min(c)));
                range.1 = Some(range.1.map_or(c, |x: Civil| x.max(c)));
            }
            let lower = line.to_ascii_lowercase();
            if lower.contains("rollback")
                && (lower.contains("error") || lower.contains("initiating"))
            {
                rollback = time.or(rollback);
            }
            for c in codes_in(line) {
                if c.starts_with("0xc19")
                    || c.starts_with("0xc18")
                    || c == "0x8007001f"
                    || c == "0x8007042b"
                {
                    let e = codes.entry(c).or_insert((0, None));
                    e.0 += 1;
                    e.1 = time.or(e.1);
                }
            }
        }
    }
    out.line(format!(
        "Windows setup logs (Panther): entries {} .. {}{}.\n",
        range.0.map(|c| c.ymd()).unwrap_or("?".into()),
        range.1.map(|c| c.ymd()).unwrap_or("?".into()),
        if codes.is_empty() {
            ", no upgrade failure codes".to_string()
        } else {
            format!(
                ", setup codes: {}",
                codes
                    .iter()
                    .map(|(c, (n, _))| format!("{c} x{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    ));
    let serious: Vec<(&String, &(usize, Option<Civil>))> = codes
        .iter()
        .filter(|(c, _)| known_code(c).is_some() && c.as_str() != "0xc1900107")
        .collect();
    if !serious.is_empty() || rollback.is_some() {
        let driver = codes.contains_key("0xc1900101") || codes.contains_key("0x8007001f");
        let mut f = Finding::new(
            if driver {
                Severity::Warn
            } else {
                Severity::Note
            },
            if driver {
                "A Windows feature upgrade failed/rolled back because of a driver (0xC1900101)"
                    .to_string()
            } else {
                "Windows setup/upgrade problems in the Panther logs".to_string()
            },
        )
        .score(if driver { 2 } else { 1 });
        for (c, (n, t)) in &serious {
            f = f.detail(format!(
                "{c} x{n}, last {}: {}",
                t.map(|c| c.ymd()).unwrap_or_default(),
                known_code(c).unwrap_or("")
            ));
        }
        if let Some(r) = rollback {
            f = f.detail(format!("rollback logged on {}", r.ymd()));
        }
        out.finding(f);
    }
    data.insert(
        "panther".into(),
        json!({"codes": codes.iter().map(|(c, (n, _))| (c.clone(), *n)).collect::<BTreeMap<_, _>>(),
               "rollback": rollback.map(|c| c.ymd())}),
    );
}

fn hotfixes(inp: &Inputs, out: &mut Out, data: &mut Map<String, Value>) {
    let Some(Value::Array(rows)) = inp.a.json::<Value>(HOTFIXES_JSON) else {
        out.line("Installed updates: _hotfixes.json missing_.\n");
        return;
    };
    let mut dated: Vec<(Civil, String, String)> = Vec::new();
    for r in rows.iter().take(5000) {
        let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let id = s("HotFixID");
        let desc = s("Description");
        if let Some(d) = parse_date(&s("InstalledOn")) {
            dated.push((d, id, desc));
        }
    }
    dated.sort_by_key(|a| std::cmp::Reverse(a.0));
    let newest = dated.first().map(|x| x.0);
    out.line(format!(
        "Installed updates: {} (newest {}).\n",
        rows.len(),
        newest.map(|c| c.ymd()).unwrap_or("unknown".into())
    ));
    if let Some(n) = newest
        && let Some(t) = n.to_ts(0)
    {
        let days = days_between(t, inp.now);
        if days > 60 {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!(
                        "No Windows update installed for {days} days (newest: {})",
                        n.ymd()
                    ),
                )
                .detail("install pending Windows updates: they include driver/stability fixes")
                .score(1),
            );
        }
    }
    let lines: Vec<String> = dated
        .iter()
        .take(10)
        .map(|(d, id, desc)| format!("{} {id} {desc}", d.ymd()))
        .collect();
    if !lines.is_empty() {
        out.line(format!("Newest updates: {}.\n", lines.join("; ")));
    }
    for (d, id, desc) in dated.iter().take(100) {
        if let Some(t) = d.to_ts(0) {
            out.timeline.push(TimelineEvent::new(
                t,
                Severity::Info,
                "update",
                format!("{id} {desc} installed (date only)")
                    .trim()
                    .to_string(),
            ));
        }
    }
    data.insert(
        "updates".into(),
        json!({"count": rows.len(), "newest": newest.map(|c| c.ymd()),
               "newest_list": lines}),
    );
}

pub fn run(inp: &Inputs, out: &mut Out) {
    out.h3("OS integrity and servicing");
    let mut data = Map::new();
    report_log(inp, out, CBS_LOG, "CBS.log", &mut data);
    report_log(inp, out, DISM_LOG, "dism.log", &mut data);
    hotfixes(inp, out, &mut data);
    panther(inp, out, &mut data);
    out.data.insert("servicing".into(), Value::Object(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    const CBS: &str = "2026-12-01 10:00:00, Info                  CBS    Starting TrustedInstaller initialization.\n\
2026-12-01 10:05:00, Info                  CSI    00000010 [SR] Cannot repair member file [l:10]'example.dll' of Example-Component, version 10.0.1.1\n\
2026-12-01 10:05:01, Info                  CSI    00000011 Hashes for file member [l:10]'example.dll' do not match.\n\
2026-12-01 10:06:00, Error                 CBS    Failed to repair store. [HRESULT = 0x800f081f - CBS_E_SOURCE_MISSING]\n\
2026-12-01 10:06:01, Error                 CBS    Failed to repair store. [HRESULT = 0x800f081f - CBS_E_SOURCE_MISSING]\n\
2026-12-01 10:07:00, Error                 DISM   API: PID=1 TID=2 Time_InternalToPublic failed - Time_InternalToPublic(hr:0x80070057)\n";

    #[test]
    fn cbs_scan() {
        let s = scan_cbs(CBS);
        assert_eq!(s.cannot_repair.len(), 1);
        assert!(!s.corruption.is_empty());
        assert_eq!(s.errors, 2, "noise excluded");
        assert_eq!(s.codes.get("0x800f081f"), Some(&2));
        assert_eq!(s.error_msgs.len(), 1);
        assert_eq!(s.first.unwrap().ymd(), "2026-12-01");
        assert_eq!(
            codes_in("x 0xC1900101 y 0x1 hr:0x80070057"),
            vec!["0xc1900101", "0x80070057"]
        );
    }

    #[test]
    fn servicing_findings() {
        let t = TempArchive::new("software-servicing");
        t.put(CBS_LOG, CBS)
            .put(
                "logs/Panther/setuperr.log",
                "2026-11-01 09:00:00, Error                 MOUPG  CSetupManager::Execute(345): Result = 0xC1900101\n",
            )
            .put(
                HOTFIXES_JSON,
                r#"[{"HotFixID":"KB5000001","Description":"Update","InstalledOn":"2020-01-02"},{"HotFixID":"KB5000002","Description":"Security Update","InstalledOn":null}]"#,
            );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.contains("could NOT repair")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("0x800f081f")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("0xC1900101")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("No Windows update installed")),
            "{titles:?}"
        );
        assert!(r.timeline.iter().any(|e| e.kind == "update"));
    }
}
