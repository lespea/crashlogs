//! Boot log (ntbtlog.txt: drivers that did not load), Startup Repair (SrtTrail), BCD options
//! and WinRE state.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::util::{Civil, cell, file_name};
use crate::collectors::boot::SrtTrail;
use crate::model::{
    BCDEDIT_ENUM_ALL_TXT, NTBTLOG_TXT, REAGENT_XML, REAGENTC_INFO_TXT, SRT_SESSIONS_JSON,
};
use crate::report::{Finding, Severity, TimelineEvent};

#[derive(Debug, Default)]
pub struct BootLog {
    pub sessions: usize,
    pub last_start: Option<Civil>,
    /// Driver file names (lowercase) loaded / not loaded in the last session.
    pub loaded: BTreeSet<String>,
    pub not_loaded: BTreeSet<String>,
}

/// `M D YYYY HH:MM:SS.mmm` session header.
fn session_header(l: &str) -> Option<Civil> {
    let p: Vec<&str> = l.split_whitespace().collect();
    if p.len() != 4 || p[2].len() != 4 {
        return None;
    }
    let (m, d, y) = (p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?);
    let t: Vec<&str> = p[3].split(['.', ':']).collect();
    if t.len() < 3 {
        return None;
    }
    Civil::new(
        y,
        m,
        d,
        t[0].parse().ok()?,
        t[1].parse().ok()?,
        t[2].parse().ok()?,
    )
}

pub fn parse_ntbtlog(t: &str) -> BootLog {
    let mut b = BootLog::default();
    for line in t.lines() {
        let l = line.trim();
        if let Some(c) = session_header(l) {
            b.sessions += 1;
            b.last_start = Some(c);
            b.loaded.clear();
            b.not_loaded.clear();
            continue;
        }
        let (loaded, rest) = if let Some(r) = l.strip_prefix("BOOTLOG_NOT_LOADED") {
            (false, r)
        } else if let Some(r) = l.strip_prefix("BOOTLOG_LOADED") {
            (true, r)
        } else if let Some(r) = l.strip_prefix("Did not load driver") {
            (false, r)
        } else if let Some(r) = l.strip_prefix("Loaded driver") {
            (true, r)
        } else {
            continue;
        };
        let rest = rest.trim();
        // "@oem24.inf,%desc%;Device name" entries are devices, not driver files.
        if rest.starts_with('@') || !rest.to_ascii_lowercase().ends_with(".sys") {
            continue;
        }
        let name = file_name(rest).to_ascii_lowercase();
        let set = if loaded {
            &mut b.loaded
        } else {
            &mut b.not_loaded
        };
        if set.len() < 5000 {
            set.insert(name);
        }
    }
    if b.sessions == 0 && !(b.loaded.is_empty() && b.not_loaded.is_empty()) {
        b.sessions = 1;
    }
    b
}

/// Non-default BCD options worth mentioning: (element, value, why).
pub fn bcd_oddities(t: &str) -> Vec<(String, String, &'static str)> {
    let mut v = Vec::new();
    for line in t.lines() {
        let mut it = line.split_whitespace();
        let (Some(k), Some(val)) = (it.next(), it.next()) else {
            continue;
        };
        let k = k.to_ascii_lowercase();
        let vl = val.to_ascii_lowercase();
        let why = match (k.as_str(), vl.as_str()) {
            ("testsigning", "yes") => "test-signed drivers allowed",
            ("nointegritychecks", "yes") => "driver signature checks disabled",
            ("recoveryenabled", "no") => "automatic recovery (WinRE) disabled for this entry",
            ("bootstatuspolicy", "ignoreallfailures") => {
                "boot failures ignored (no automatic repair)"
            }
            ("truncatememory" | "removememory", _) => "part of the RAM is hidden from Windows",
            ("numproc" | "maxproc", _) => "CPU count limited",
            ("useplatformclock", "yes") => "forced HPET timer (latency 'tweak')",
            ("useplatformtick", "yes") => "platform tick forced (latency 'tweak')",
            ("disabledynamictick", "yes") => "dynamic tick disabled (latency 'tweak')",
            ("tscsyncpolicy", _) => "TSC sync policy changed (latency 'tweak')",
            ("safeboot", _) => "Safe Mode boot is set",
            ("debug" | "bootdebug", "yes") => "kernel debugging enabled",
            ("nx", "alwaysoff") => "DEP disabled",
            ("hypervisorlaunchtype", "off") => "Hyper-V/VBS hypervisor disabled",
            ("increaseuserva", _) => "user address space changed",
            ("groupsize" | "groupaware", _) => "processor group testing option",
            _ => continue,
        };
        if v.len() < 50 {
            v.push((k, val.to_string(), why));
        }
    }
    v
}

pub fn run(inp: &Inputs, out: &mut Out) {
    let a = inp.a;
    out.h3("Boot log, Startup Repair, BCD, WinRE");
    let mut data = Map::new();

    // ntbtlog.txt
    match text(a, NTBTLOG_TXT) {
        None => out.line("Boot logging: no ntbtlog.txt (boot logging off: normal).\n"),
        Some(t) => {
            let b = parse_ntbtlog(&t);
            let by_file: BTreeMap<String, &crate::model::ServiceEntry> = inp
                .services
                .iter()
                .filter_map(|s| {
                    let bin = s.binary.as_deref().unwrap_or(&s.image_path);
                    let f = file_name(bin).to_ascii_lowercase();
                    (!f.is_empty()).then_some((f, s))
                })
                .collect();
            let missing: Vec<&String> = b.not_loaded.difference(&b.loaded).collect();
            let third: Vec<String> = missing
                .iter()
                .filter_map(|f| {
                    let s = by_file.get(f.as_str())?;
                    let c = s.company.to_ascii_lowercase();
                    (!c.is_empty() && !c.contains("microsoft"))
                        .then(|| format!("{f} ({}, start {})", s.company, s.start))
                })
                .collect();
            let when = b
                .last_start
                .map(|c| format!("{} {:02}:{:02} local", c.ymd(), c.h, c.mi))
                .unwrap_or("?".into());
            out.line(format!(
                "Boot logging is on: {} boot session(s) in ntbtlog.txt, last {when}: {} drivers loaded, {} logged as not loaded ({} of them third-party). Most \"did not load\" entries are normal (drivers without hardware or loaded later).\n",
                b.sessions,
                b.loaded.len(),
                missing.len(),
                third.len()
            ));
            if !third.is_empty() {
                let mut f = Finding::new(
                    Severity::Note,
                    format!(
                        "{} third-party driver(s) did not load in the last logged boot ({when})",
                        third.len()
                    ),
                )
                .score(1);
                for x in third.iter().take(10) {
                    f = f.detail(x.clone());
                }
                out.finding(f);
            }
            if !missing.is_empty() {
                out.line(format!(
                    "Not loaded in the last logged boot: {}.\n",
                    missing
                        .iter()
                        .take(80)
                        .map(|s| format!("`{s}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if let Some(c) = b.last_start
                && let Some(ts) = inp.local(c)
            {
                out.timeline.push(TimelineEvent::new(
                    ts,
                    Severity::Info,
                    "boot log",
                    format!(
                        "last boot recorded in ntbtlog.txt ({} drivers not loaded)",
                        missing.len()
                    ),
                ));
            }
            data.insert(
                "ntbtlog".into(),
                json!({"sessions": b.sessions, "last": b.last_start.map(|c| c.ymd()),
                       "not_loaded": missing, "third_party_not_loaded": third}),
            );
        }
    }

    // Startup Repair.
    match a.json::<SrtTrail>(SRT_SESSIONS_JSON) {
        Some(s) => {
            out.line(format!(
                "Startup Repair (SrtTrail): {} session(s), repair attempts {}, last successful boot {}.\n",
                s.sessions.len(),
                s.repair_attempts.map(|n| n.to_string()).unwrap_or("?".into()),
                s.last_successful_boot.as_deref().unwrap_or("?")
            ));
            if let Some(last) = s.sessions.last() {
                let failed: Vec<String> = last
                    .tests
                    .iter()
                    .filter(|t| !t.succeeded())
                    .map(|t| {
                        format!(
                            "{}: {} {}",
                            t.name,
                            t.result,
                            t.error_code.as_deref().unwrap_or("")
                        )
                    })
                    .collect();
                let rows: Vec<Vec<String>> = last
                    .tests
                    .iter()
                    .chain(last.repair_actions.iter())
                    .take(60)
                    .map(|t| {
                        vec![
                            cell(&t.name, 60),
                            cell(&t.result, 30),
                            t.error_code.clone().unwrap_or_default(),
                        ]
                    })
                    .collect();
                out.table(&["test / repair", "result", "error code"], &rows);
                if !last.root_causes.is_empty() {
                    let mut f = Finding::new(
                        Severity::Warn,
                        format!(
                            "Startup Repair found a root cause: {}",
                            cell(&last.root_causes[0], 160)
                        ),
                    )
                    .score(3);
                    for r in last.root_causes.iter().skip(1).take(4) {
                        f = f.detail(cell(r, 200));
                    }
                    for x in failed.iter().take(5) {
                        f = f.detail(x.clone());
                    }
                    out.finding(f);
                } else if !failed.is_empty() {
                    let mut f = Finding::new(
                        Severity::Note,
                        format!(
                            "Startup Repair ran: {} test(s) did not complete successfully",
                            failed.len()
                        ),
                    )
                    .score(1);
                    for x in failed.iter().take(6) {
                        f = f.detail(x.clone());
                    }
                    out.finding(f);
                }
            }
            data.insert(
                "startup_repair".into(),
                serde_json::to_value(&s).unwrap_or(Value::Null),
            );
        }
        None => {
            if a.files("logs/srt/").is_empty() {
                out.line(
                    "Startup Repair: no SrtTrail log (it never ran, or WinRE is not set up).\n",
                );
            } else {
                out.line("Startup Repair: SrtTrail files present but not parsed (non-English?); see `logs/srt/`.\n");
            }
        }
    }

    // BCD.
    match text(a, BCDEDIT_ENUM_ALL_TXT) {
        None => out.line("BCD: `bcdedit_enum_all.txt` missing.\n"),
        Some(t) => {
            let lower = t.to_ascii_lowercase();
            if !lower.contains("identifier")
                && (lower.contains("access is denied") || lower.contains("could not be opened"))
            {
                out.line("BCD: not readable (collected without admin rights).\n");
            } else {
                let odd = bcd_oddities(&t);
                if odd.is_empty() {
                    out.line("BCD: no unusual boot options.\n");
                } else {
                    let rows: Vec<Vec<String>> = odd
                        .iter()
                        .map(|(k, v, w)| vec![format!("`{k}`"), cell(v, 40), w.to_string()])
                        .collect();
                    out.line("BCD options that are not default:\n");
                    out.table(&["element", "value", "meaning"], &rows);
                    let serious = odd.iter().any(|(k, _, _)| {
                        matches!(
                            k.as_str(),
                            "truncatememory"
                                | "removememory"
                                | "nointegritychecks"
                                | "safeboot"
                                | "numproc"
                        )
                    });
                    let mut f = Finding::new(
                        Severity::Note,
                        format!(
                            "Non-default boot (BCD) options: {}",
                            odd.iter()
                                .map(|(k, v, _)| format!("{k} {v}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    )
                    .score(if serious { 2 } else { 1 });
                    for (_, _, w) in odd.iter().take(6) {
                        f = f.detail(*w);
                    }
                    out.finding(f);
                }
                data.insert(
                    "bcd_oddities".into(),
                    Value::Array(
                        odd.iter()
                            .map(|(k, v, _)| json!({"element": k, "value": v}))
                            .collect(),
                    ),
                );
            }
        }
    }

    // WinRE.
    let reagentc = text(a, REAGENTC_INFO_TXT).and_then(|t| {
        t.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("Windows RE status")
                .then(|| v.trim().to_string())
        })
    });
    let xml_state = text(a, REAGENT_XML).and_then(|t| {
        let i = t.find("<InstallState")?;
        let rest = &t[i..];
        let j = rest.find("state=\"")? + 7;
        rest[j..].split('"').next().map(str::to_string)
    });
    let disabled = match (&reagentc, &xml_state) {
        (Some(s), _) => s.eq_ignore_ascii_case("Disabled"),
        (None, Some(x)) => x == "0",
        (None, None) => false,
    };
    out.line(format!(
        "WinRE: reagentc says {}, ReAgent.xml InstallState {}.\n",
        reagentc.as_deref().unwrap_or("(not available)"),
        xml_state.as_deref().unwrap_or("?")
    ));
    if disabled {
        out.finding(
            Finding::new(
                Severity::Note,
                "Windows Recovery Environment (WinRE) is disabled: no automatic Startup Repair / recovery menu after failed boots",
            )
            .detail(format!(
                "source: {}",
                if reagentc.is_some() {
                    "reagentc /info"
                } else {
                    "ReAgent.xml InstallState 0 (confirm with `reagentc /info` as admin)"
                }
            ))
            .detail("enable with `reagentc /enable` (admin)"),
        );
    }
    data.insert(
        "winre".into(),
        json!({"reagentc": reagentc, "reagent_xml_install_state": xml_state, "disabled": disabled}),
    );
    out.data.insert("boot".into(), Value::Object(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    #[test]
    fn ntbtlog_last_session() {
        let t = "12 29 2024 03:56:31.500\nBOOTLOG_LOADED \\SystemRoot\\system32\\drivers\\old.sys\nBOOTLOG_NOT_LOADED \\SystemRoot\\system32\\drivers\\gone.sys\n10 13 2026 19:23:14.500\nBOOTLOG_LOADED \\SystemRoot\\system32\\drivers\\a.sys\nBOOTLOG_NOT_LOADED \\SystemRoot\\system32\\drivers\\a.sys\nBOOTLOG_NOT_LOADED \\SystemRoot\\system32\\drivers\\exfan.sys\nBOOTLOG_NOT_LOADED @oem24.inf,%x%;Some GPU\n";
        let b = parse_ntbtlog(t);
        assert_eq!(b.sessions, 2);
        assert_eq!(b.last_start.unwrap().ymd(), "2026-10-13");
        let missing: Vec<&String> = b.not_loaded.difference(&b.loaded).collect();
        assert_eq!(missing, vec!["exfan.sys"]);
    }

    #[test]
    fn bcd_and_winre() {
        let t = TempArchive::new("software-boot");
        t.put(
            BCDEDIT_ENUM_ALL_TXT,
            "Windows Boot Loader\n-------------------\nidentifier              {current}\nrecoveryenabled         No\nuseplatformclock        Yes\nnx                      OptIn\n",
        )
        .put(REAGENT_XML, "<?xml version='1.0' encoding='utf-8'?>\n<WindowsRE version=\"2.0\">\n  <InstallState state=\"0\"/>\n</WindowsRE>\n")
        .put(
            SRT_SESSIONS_JSON,
            r#"{"last_successful_boot":"1/2/2026","repair_attempts":1,"sessions":[{"tests":[{"name":"Check for updates","result":"Completed successfully","error_code":"0x0"},{"name":"System disk test","result":"Failed","error_code":"0x2"}],"root_causes":["Boot critical file c:\\windows\\system32\\drivers\\exfan.sys is corrupt."],"repair_actions":[]}]}"#,
        );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.starts_with(
                "Non-default boot (BCD) options: recoveryenabled No, useplatformclock Yes"
            )),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("Windows Recovery Environment (WinRE) is disabled")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("Startup Repair found a root cause: Boot critical file")),
            "{titles:?}"
        );
    }
}
