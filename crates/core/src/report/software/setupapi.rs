//! Driver install history from `setupapi.dev.log`: one record per `>>>  [...]` section with
//! its start time, selected driver (INF, version, class) and exit status.

use serde_json::{Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::util::{Civil, cell, days_between, file_name, parse_datetime, parse_u64};
use crate::model::SETUPAPI_DEV_LOG;
use crate::report::{Finding, Severity, TimelineEvent};

const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
/// Exit codes that are not real failures (0x103 = "no better driver found").
const BENIGN: &[u64] = &[0x103];

#[derive(Debug, Clone, Default)]
pub struct SetupSection {
    pub title: String,
    pub target: String,
    pub start: Option<Civil>,
    pub status: String,
    pub inf: String,
    pub version: String,
    pub class: String,
    pub description: String,
    pub errors: Vec<String>,
}

impl SetupSection {
    /// `Some(code)` for `FAILURE(0x...)`.
    pub fn failure_code(&self) -> Option<u64> {
        let s = self.status.trim();
        let rest = s.strip_prefix("FAILURE")?;
        let code = rest.trim_matches(|c| c == '(' || c == ')' || c == ' ');
        Some(parse_u64(code).unwrap_or(u64::MAX))
    }
    pub fn failed(&self) -> bool {
        let t = self.title.to_ascii_lowercase();
        // 0x2 (file not found) is routine for these: optional INFs, store self-checks.
        let routine_2 = t.contains("setupcopyoeminf") || t.contains("verify driver store");
        self.failure_code()
            .is_some_and(|c| !BENIGN.contains(&c) && !(routine_2 && c == 2))
    }
    fn target_is_inf(&self) -> bool {
        self.target.to_ascii_lowercase().ends_with(".inf")
    }
    pub fn is_install(&self) -> bool {
        let t = self.title.to_ascii_lowercase();
        t.contains("device install")
            || t.contains("driver install")
            || t.contains("diinstalldriver")
            || t.contains("import driver package")
            || t.contains("driver uninstall")
            || t.contains("uninstalloeminf")
            || t.contains("delete driver package")
    }
    pub fn short_target(&self) -> String {
        let t = self.target.trim();
        if t.to_ascii_lowercase().ends_with(".inf") {
            file_name(t).to_string()
        } else {
            t.to_string()
        }
    }
}

fn kv(line: &str) -> Option<(&str, &str)> {
    // "     utl:           Driver INF     - oem183.inf (C:\...)"
    // "     inf:                Driver Version = 11/18/2026,32.0.1.1"
    let after = line.split_once(':').map(|(_, r)| r)?;
    let (k, v) = after
        .split_once(" - ")
        .or_else(|| after.split_once(" = "))?;
    Some((
        k.trim(),
        v.trim().trim_start_matches('[').trim_end_matches(']'),
    ))
}

pub fn parse_setupapi(t: &str) -> Vec<SetupSection> {
    let mut out: Vec<SetupSection> = Vec::new();
    let mut cur: Option<SetupSection> = None;
    let mut selected = false;
    for line in t.lines() {
        if let Some(rest) = line.strip_prefix(">>>  [") {
            if let Some(s) = cur.take()
                && out.len() < 100_000
            {
                out.push(s);
            }
            let inner = rest.rsplit_once(']').map(|(a, _)| a).unwrap_or(rest);
            let (title, target) = inner.split_once(" - ").unwrap_or((inner, ""));
            cur = Some(SetupSection {
                title: title.trim().to_string(),
                target: target.trim().to_string(),
                ..Default::default()
            });
            selected = false;
            continue;
        }
        let Some(s) = cur.as_mut() else { continue };
        if let Some(rest) = line.strip_prefix(">>>  Section start ") {
            s.start = parse_datetime(rest);
            continue;
        }
        if let Some(rest) = line.strip_prefix("<<<  [Exit status: ") {
            s.status = rest.trim_end().trim_end_matches(']').to_string();
            continue;
        }
        if line.starts_with("!!!") {
            if s.errors.len() < 5 {
                s.errors
                    .push(line.trim_start_matches('!').trim().to_string());
            }
            continue;
        }
        let Some((k, v)) = kv(line) else { continue };
        match k {
            // Device sections: the first driver node fills the fields, the "Selected" node
            // overrides them. INF-path sections install one package and may then update
            // several devices: the first values (the package's own) win there.
            "Status" => selected = v.contains("Selected") && !s.target_is_inf(),
            // INF-path sections: only the line about the target package itself
            // ("U0001.INF (oem12.inf)"), not bundled sub-packages.
            "Driver INF" | "InfFile" | "Inf Name" if s.target_is_inf() => {
                let target = file_name(&s.target).to_ascii_lowercase();
                if s.inf.is_empty() && v.to_ascii_lowercase().starts_with(&target) {
                    s.inf = match v.split_once(" (") {
                        Some((_, published)) => published.trim_end_matches(')').to_string(),
                        None => v.to_string(),
                    };
                }
            }
            "Driver INF" | "InfFile" | "Inf Name" if s.inf.is_empty() || selected => {
                s.inf = v.split(" (").next().unwrap_or(v).to_string();
            }
            "Driver Version" | "DrvVersion" if s.version.is_empty() || selected => {
                s.version = v.to_string();
            }
            "Class GUID" if s.class.is_empty() || selected => s.class = v.to_ascii_lowercase(),
            "Description" | "Device Description" if s.description.is_empty() => {
                s.description = v.to_string();
            }
            // Last line of a driver node: later nodes must not overwrite the selection.
            "Driver Rank" => selected = false,
            _ => {}
        }
    }
    if let Some(s) = cur.take() {
        out.push(s);
    }
    out
}

pub fn run(inp: &Inputs, out: &mut Out) {
    out.h3("Driver install history (setupapi.dev.log)");
    let Some(t) = text(inp.a, SETUPAPI_DEV_LOG) else {
        out.line("_setupapi.dev.log missing._\n");
        return;
    };
    let all = parse_setupapi(&t);
    let installs: Vec<(&SetupSection, jiff::Timestamp)> = all
        .iter()
        .filter(|s| s.is_install() || s.failed())
        .filter_map(|s| s.start.and_then(|c| inp.local(c)).map(|t| (s, t)))
        .collect();
    out.line(format!(
        "{} sections in the log, {} driver install/uninstall operations; {}.\n",
        all.len(),
        installs.len(),
        inp.tz_note()
    ));
    let first = installs.first().map(|(_, t)| *t);
    if let Some(f) = first {
        out.line(format!("The log covers {} .. now.\n", super::util::ymd(f)));
    }

    // Timeline (newest 400).
    let start = installs.len().saturating_sub(400);
    for (s, t) in &installs[start..] {
        let sev = if s.failed() {
            Severity::Note
        } else {
            Severity::Info
        };
        out.timeline
            .push(TimelineEvent::new(*t, sev, "driver install", describe(s)));
    }

    // Recent GPU driver changes and failures.
    let recent = |t: &jiff::Timestamp, days: i64| days_between(*t, inp.now) <= days;
    let gpu: Vec<&(&SetupSection, jiff::Timestamp)> = installs
        .iter()
        .filter(|(s, t)| s.class == DISPLAY_CLASS && !s.failed() && recent(t, 60))
        .filter(|(s, _)| !s.title.to_ascii_lowercase().contains("uninstall"))
        .collect();
    if let Some((s, t)) = gpu.last() {
        out.finding(
            Finding::new(
                Severity::Note,
                format!(
                    "GPU driver installed/updated recently: {} ({} {})",
                    super::util::ymd(*t),
                    s.inf,
                    s.version
                ),
            )
            .detail(format!("{} display driver operation(s) in the last 60 days: compare with when the crashes started", gpu.len()))
            .score(1),
        );
    }
    let failures: Vec<&(&SetupSection, jiff::Timestamp)> = installs
        .iter()
        .filter(|(s, t)| s.failed() && recent(t, 90))
        .collect();
    if !failures.is_empty() {
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "{} failed driver install operation(s) in the last 90 days",
                failures.len()
            ),
        )
        .score(1);
        for (s, t) in failures.iter().rev().take(8) {
            f = f.detail(format!("{} {}", super::util::ymd(*t), describe(s)));
        }
        out.finding(f);
    }
    let last30 = installs.iter().filter(|(_, t)| recent(t, 30)).count();
    if last30 > 0 {
        let mut f = Finding::new(
            Severity::Info,
            format!("{last30} driver install operation(s) in the last 30 days"),
        );
        for (s, t) in installs
            .iter()
            .rev()
            .filter(|(s, _)| {
                !s.inf.is_empty() && !s.title.to_ascii_lowercase().contains("uninstall")
            })
            .take(6)
        {
            f = f.detail(format!("{} {}", super::util::ymd(*t), describe(s)));
        }
        out.finding(f);
    }

    let rows: Vec<Vec<String>> = installs
        .iter()
        .rev()
        .take(60)
        .map(|(s, t)| {
            vec![
                t.strftime("%Y-%m-%d %H:%M").to_string(),
                cell(&s.title, 40),
                cell(&s.short_target(), 70),
                cell(&format!("{} {}", s.inf, s.version), 60),
                cell(&s.status, 24),
            ]
        })
        .collect();
    if !rows.is_empty() {
        out.line("Newest 60 operations (UTC):\n");
        out.table(&["time", "operation", "target", "driver", "result"], &rows);
    }
    out.data.insert(
        "driver_installs".into(),
        Value::Array(
            installs
                .iter()
                .rev()
                .take(500)
                .map(|(s, t)| {
                    json!({"time": t.to_string(), "operation": s.title, "target": s.target,
                           "inf": s.inf, "version": s.version, "class": s.class,
                           "status": s.status, "errors": s.errors})
                })
                .collect(),
        ),
    );
}

fn describe(s: &SetupSection) -> String {
    let mut t = format!("{}: {}", s.title, s.short_target());
    if !s.inf.is_empty() {
        t.push_str(&format!(" -> {} {}", s.inf, s.version));
    }
    if !s.status.is_empty() && s.status != "SUCCESS" {
        t.push_str(&format!(" [{}]", s.status));
    }
    if let Some(e) = s.errors.first() {
        t.push_str(&format!(" ({e})"));
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    const LOG: &str = "[Device Install Log]\n     OS Version = 10.0.26100\n\n[BeginLog]\n\n[Boot Session: 2026/11/05 19:30:30.500]\n\n>>>  [Device Install (Hardware initiated) - PCI\\VEN_10DE&DEV_2206&SUBSYS_00000000&REV_A1\\4&1&0&0008]\n>>>  Section start 2026/12/01 10:00:00.123\n     utl: {Select Drivers - PCI\\VEN_10DE} 10:00:00.200\n     utl:      Driver Node:\n     utl:           Status         - Selected\n     utl:           Driver INF     - oem42.inf (C:\\WINDOWS\\System32\\DriverStore\\FileRepository\\nv_dispi.inf_amd64_x\\nv_dispi.inf)\n     utl:           Class GUID     - {4d36e968-e325-11ce-bfc1-08002be10318}\n     utl:           Driver Version - 11/20/2026,32.0.15.6094\n     utl:           Driver Rank    - 00FF0000\n     utl:      Driver Node:\n     utl:           Status         - Outranked\n     utl:           Driver INF     - oem7.inf (C:\\old\\nv_dispi.inf)\n     utl:           Class GUID     - {4d36e968-e325-11ce-bfc1-08002be10318}\n     utl:           Driver Version - 01/01/2024,31.0.15.1111\n     utl:           Driver Rank    - 00FF2000\n<<<  Section end 2026/12/01 10:00:05.000\n<<<  [Exit status: SUCCESS]\n\n\n>>>  [Device Install (DiInstallDriver) - C:\\Drivers\\example.inf]\n>>>  Section start 2026/12/02 11:00:00.000\n!!!  dvi: Failed to install driver: hash mismatch\n<<<  Section end 2026/12/02 11:00:01.000\n<<<  [Exit status: FAILURE(0xe0000242)]\n\n>>>  [Driver Install (DrvSetupInstallDriver) - C:\\Drivers\\none.inf]\n>>>  Section start 2026/12/02 12:00:00.000\n<<<  [Exit status: FAILURE(0x00000103)]\n\n>>>  [Delete Device - SWD\\MMDEVAPI\\X]\n>>>  Section start 2026/12/02 12:30:00.000\n<<<  [Exit status: SUCCESS]\n";

    #[test]
    fn parse_sections() {
        let s = parse_setupapi(LOG);
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].inf, "oem42.inf");
        assert_eq!(s[0].version, "11/20/2026,32.0.15.6094");
        assert_eq!(s[0].class, DISPLAY_CLASS);
        assert_eq!(s[0].start.unwrap().h, 10);
        assert!(s[1].failed());
        assert_eq!(s[1].errors.len(), 1);
        assert!(!s[2].failed(), "0x103 is benign");
        assert!(!s[3].is_install());
    }

    #[test]
    fn inf_target_ignores_bundled_packages() {
        let log = ">>>  [Device Install (DiInstallDriver) - C:\\Drv\\Display\\U0001.INF]\n>>>  Section start 2026/12/13 12:06:51.274\n     inf:                Class GUID     = {4d36e968-e325-11ce-bfc1-08002be10318}\n     inf:                Driver Version = 11/18/2026,32.0.1.1\n     sto:                     Importing CopyINF driver package '.\\sub\\sub.inf'.\n     inf:                     Class GUID     = {4d36e97d-e325-11ce-bfc1-08002be10318}\n     inf:                     Driver Version = 10/27/2026,26.20.0.3\n     dvs:                Driver INF     - sub.inf (oem184.inf)\n     dvs:                Driver INF     - U0001.INF (oem183.inf)\n<<<  [Exit status: SUCCESS]\n>>>  [SetupCopyOEMInf - C:\\x\\opt.inf]\n>>>  Section start 2026/12/13 12:07:00.000\n<<<  [Exit status: FAILURE(0x00000002)]\n";
        let s = parse_setupapi(log);
        assert_eq!(s[0].inf, "oem183.inf");
        assert_eq!(s[0].version, "11/18/2026,32.0.1.1");
        assert_eq!(s[0].class, DISPLAY_CLASS);
        assert!(!s[1].failed(), "routine SetupCopyOEMInf 0x2");
    }

    #[test]
    fn findings_and_timeline() {
        let t = TempArchive::new("software-setupapi");
        t.put(SETUPAPI_DEV_LOG, LOG);
        t.put(
            "system/cim/Win32_OperatingSystem.json",
            r#"[{"CurrentTimeZone":-360}]"#,
        );
        t.put(
            crate::model::MANIFEST_JSON,
            "{}", // unparsable: now = real now; use dates relative to that below
        );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let ev: Vec<_> = r
            .timeline
            .iter()
            .filter(|e| e.kind == "driver install")
            .collect();
        assert_eq!(ev.len(), 3);
        // 10:00 local at UTC-6 = 16:00 UTC
        assert_eq!(ev[0].time.to_string(), "2026-12-01T16:00:00Z");
        assert!(ev[1].text.contains("0xe0000242"));
        assert!(r.markdown.contains("oem42.inf"));
    }
}
