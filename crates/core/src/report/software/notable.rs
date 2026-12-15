//! Software of note: known problem drivers + programs (installed, startup, services, running
//! processes) aggregated per product, multiple antivirus products, startup entries and
//! third-party auto-start services.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::Out;
use super::drivers;
use super::inputs::{Inputs, text};
use super::knowledge::{self, Category};
use super::nfo;
use super::util::{cell, file_name, file_stem, parse_date};
use crate::model::{INSTALLED_PROGRAMS_JSON, InstalledProgram, TASKLIST_TXT};
use crate::report::{Finding, Severity, TimelineEvent};

const REG_RUN_JSON: &str = "registry/Run.json";

#[derive(Debug)]
struct Agg {
    category: Category,
    severity: Severity,
    score: u32,
    reason: &'static str,
    vulnerable: bool,
    sources: BTreeSet<String>,
}

#[derive(Default)]
struct Aggregator {
    by_product: BTreeMap<&'static str, Agg>,
}

impl Aggregator {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        product: &'static str,
        category: Category,
        severity: Severity,
        score: u32,
        reason: &'static str,
        vulnerable: bool,
        source: String,
    ) {
        let e = self.by_product.entry(product).or_insert(Agg {
            category,
            severity,
            score,
            reason,
            vulnerable,
            sources: BTreeSet::new(),
        });
        if (severity, score) > (e.severity, e.score) {
            e.severity = severity;
            e.score = score;
            e.reason = reason;
        }
        e.vulnerable |= vulnerable;
        if e.sources.len() < 12 {
            e.sources.insert(source);
        }
    }

    fn software(&mut self, text: &str, source: impl Fn() -> String) {
        for k in knowledge::match_software(text) {
            self.add(
                k.product,
                k.category,
                k.severity,
                k.score,
                k.reason,
                false,
                source(),
            );
        }
    }
}

/// Image names of `tasklist` output (fixed-width columns under a `====` line).
pub fn parse_tasklist(t: &str) -> Vec<String> {
    let mut width = None;
    let mut out = Vec::new();
    for line in t.lines() {
        if width.is_none() {
            if line.starts_with('=') {
                width = Some(line.split(' ').next().unwrap_or("").chars().count());
            }
            continue;
        }
        let w = width.unwrap_or(25);
        let name: String = line.chars().take(w).collect();
        let name = name.trim();
        if !name.is_empty() && out.len() < 5000 {
            out.push(name.to_string());
        }
    }
    out
}

/// `(name, command, location)` startup entries from registry/Run.json and msinfo32.
fn startup_entries(inp: &Inputs) -> Vec<(String, String, String)> {
    let mut v: Vec<(String, String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(Value::Object(keys)) = inp.a.json::<Value>(REG_RUN_JSON) {
        for (key, vals) in keys.iter().take(200) {
            let Some(vals) = vals.as_object() else {
                continue;
            };
            for (name, cmd) in vals.iter().take(200) {
                let cmd = cmd.as_str().unwrap_or("").to_string();
                if seen.insert((name.to_ascii_lowercase(), cmd.to_ascii_lowercase())) {
                    v.push((name.clone(), cmd, short_key(key)));
                }
            }
        }
    }
    if let Some(n) = &inp.nfo {
        for r in n.rows("Startup Programs").iter().take(500) {
            let name = nfo::get(r, "Program").to_string();
            let cmd = nfo::get(r, "Command").to_string();
            if name.is_empty() {
                continue;
            }
            let dup = v
                .iter()
                .any(|(n2, c2, _)| n2.eq_ignore_ascii_case(&name) && c2.eq_ignore_ascii_case(&cmd));
            if !dup && seen.insert((name.to_ascii_lowercase(), cmd.to_ascii_lowercase())) {
                v.push((name, cmd, short_key(nfo::get(r, "Location"))));
            }
        }
    }
    v
}

fn short_key(k: &str) -> String {
    let k = k.replace(
        "\\Software\\Microsoft\\Windows\\CurrentVersion\\",
        "\\...\\",
    );
    k.replace(
        "\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\",
        "\\...\\",
    )
}

/// Executable named in a command line (`"C:\x\y.exe" -a` → `y.exe`).
fn command_exe(cmd: &str) -> String {
    let c = cmd.trim();
    let path = if let Some(rest) = c.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        let lower = c.to_ascii_lowercase();
        match lower.find(".exe") {
            Some(i) => &c[..i + 4],
            None => c.split(' ').next().unwrap_or(""),
        }
    };
    file_name(path).to_string()
}

pub fn run(inp: &Inputs, out: &mut Out) {
    let a = inp.a;
    out.h3("Software of note");
    let mut agg = Aggregator::default();

    // Drivers from the known list.
    for r in drivers::collect(inp) {
        let Some(k) = r.known else { continue };
        let loaded = r.loaded();
        // Inbox storage/audio drivers are registered on every PC; only loaded ones matter.
        if !loaded && matches!(k.category, Category::Storage | Category::Audio) {
            continue;
        }
        let (sev, score) = if loaded {
            (k.severity, k.score)
        } else {
            (Severity::Note.min(k.severity), k.score.saturating_sub(1))
        };
        agg.add(
            k.product,
            k.category,
            sev,
            score,
            k.reason,
            k.vulnerable,
            format!("driver `{}` ({})", r.name, r.status()),
        );
    }

    // Installed programs.
    let programs: Vec<InstalledProgram> = a.json(INSTALLED_PROGRAMS_JSON).unwrap_or_default();
    for p in programs.iter().take(20_000) {
        let src = || {
            format!(
                "installed: {}{}",
                p.name,
                if p.version.is_empty() {
                    String::new()
                } else {
                    format!(" {}", p.version)
                }
            )
        };
        let hits = knowledge::match_software(&p.name);
        for k in &hits {
            agg.add(
                k.product,
                k.category,
                k.severity,
                k.score,
                k.reason,
                false,
                src(),
            );
            if let Some(d) = parse_date(&p.install_date)
                && let Some(t) = inp.local(d)
            {
                out.timeline.push(TimelineEvent::new(
                    t,
                    Severity::Info,
                    "program install",
                    format!("{} installed ({}; date only)", p.name, k.category.label()),
                ));
            }
        }
    }

    // Startup entries.
    let startup = startup_entries(inp);
    for (name, cmd, loc) in &startup {
        let exe = command_exe(cmd);
        let src = || format!("startup: {name} ({loc})");
        agg.software(name, src);
        agg.software(&exe, src);
    }

    // Services (user-mode) and running processes.
    let mut third_services = Vec::new();
    for s in &inp.services {
        if s.kind.contains("driver") {
            continue;
        }
        let bin = s.binary.clone().unwrap_or_else(|| s.image_path.clone());
        let src = || {
            format!(
                "service `{}` ({}, {})",
                s.name,
                s.start,
                s.state.as_deref().unwrap_or("state unknown")
            )
        };
        agg.software(&s.name, src);
        agg.software(&s.display_name, src);
        agg.software(file_stem(&bin), src);
        let ms = s.company.to_ascii_lowercase().contains("microsoft");
        if !ms
            && !bin.trim().is_empty()
            && matches!(s.start.as_str(), "auto" | "boot" | "system")
            && !bin
                .to_ascii_lowercase()
                .contains("\\windows\\system32\\svchost.exe")
        {
            third_services.push(s);
        }
    }
    let processes = text(a, TASKLIST_TXT)
        .map(|t| parse_tasklist(&t))
        .unwrap_or_default();
    let mut seen_proc = BTreeSet::new();
    for p in &processes {
        if seen_proc.insert(p.to_ascii_lowercase()) {
            agg.software(p, || format!("running: {p}"));
        }
    }

    // Antivirus: aggregated, not per product.
    let av: Vec<&str> = agg
        .by_product
        .iter()
        .filter(|(_, g)| g.category == Category::Antivirus)
        .map(|(p, _)| *p)
        .collect();
    let defender = inp.cim("MSFT_MpComputerStatus").into_iter().next();
    let defender_active = defender.as_ref().is_some_and(|d| {
        d.get("AMRunningMode").and_then(Value::as_str) == Some("Normal")
            && d.get("RealTimeProtectionEnabled").and_then(Value::as_bool) == Some(true)
    });
    if av.len() >= 2 {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "{} antivirus products installed at once: {}",
                av.len(),
                av.join(", ")
            ),
        )
        .detail("several real-time scanners hook the same file system/network paths: a classic BSOD and hang source; keep one")
        .score(3);
        for p in &av {
            if let Some(g) = agg.by_product.get(p) {
                f = f.detail(format!(
                    "{p}: {}",
                    g.sources
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                ));
            }
        }
        out.finding(f);
    } else if let Some(p) = av.first() {
        let g = &agg.by_product[p];
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "Third-party antivirus: {p}{}",
                if defender_active {
                    " (and Microsoft Defender real-time protection is also on)"
                } else {
                    ""
                }
            ),
        )
        .score(if defender_active { 2 } else { 1 });
        for s in g.sources.iter().take(4) {
            f = f.detail(s.clone());
        }
        out.finding(f);
    }

    // Per-product findings.
    let mut rows = Vec::new();
    let mut data = Vec::new();
    for (product, g) in &agg.by_product {
        let sources: Vec<String> = g.sources.iter().cloned().collect();
        rows.push(vec![
            format!("**{}**", cell(product, 60)),
            g.category.label().to_string(),
            g.severity.label().to_string(),
            cell(&sources.join("; "), 200),
            cell(g.reason, 200),
        ]);
        data.push(
            json!({"product": product, "category": g.category, "severity": g.severity,
                         "score": g.score, "vulnerable_driver": g.vulnerable, "seen_as": sources,
                         "reason": g.reason}),
        );
        if g.category == Category::Antivirus {
            continue;
        }
        let sev = if g.score == 0 {
            Severity::Info
        } else {
            g.severity
        };
        let mut f = Finding::new(
            sev,
            format!("{product} ({}): {}", g.category.label(), g.reason),
        )
        .score(g.score);
        for s in sources.iter().take(6) {
            f = f.detail(s.clone());
        }
        if g.vulnerable {
            f = f.detail("its driver is on known-vulnerable driver lists (LOLDrivers / Microsoft blocklist) for at least some versions");
        }
        out.finding(f);
    }
    if rows.is_empty() {
        out.line("Nothing from the known-problem list (anti-cheat, overclocking, RGB/monitoring, AV, VPN, optimizers, emulators) was found.\n");
    } else {
        out.table(
            &[
                "product",
                "category",
                "severity",
                "seen as",
                "why it matters",
            ],
            &rows,
        );
    }

    // Startup entries.
    out.h3("Startup programs");
    if startup.is_empty() {
        out.line("_No startup entries (registry/Run.json and msinfo32 missing)._\n");
    } else {
        let rows: Vec<Vec<String>> = startup
            .iter()
            .take(150)
            .map(|(n, c, l)| {
                vec![
                    cell(n, 50),
                    format!("`{}`", cell(&command_exe(c), 50)),
                    cell(c, 100),
                    cell(l, 60),
                ]
            })
            .collect();
        out.table(&["name", "exe", "command", "location"], &rows);
    }
    if !third_services.is_empty() {
        out.line("Non-Microsoft auto-start services:\n");
        let rows: Vec<Vec<String>> = third_services
            .iter()
            .take(150)
            .map(|s| {
                vec![
                    format!("`{}`", cell(&s.name, 40)),
                    cell(&s.display_name, 50),
                    cell(&s.company, 40),
                    cell(s.state.as_deref().unwrap_or("?"), 12),
                    cell(s.binary.as_deref().unwrap_or(&s.image_path), 90),
                ]
            })
            .collect();
        out.table(
            &["service", "display name", "publisher", "state", "binary"],
            &rows,
        );
    }
    out.line(format!(
        "{} installed programs, {} running processes in the archive.\n",
        programs.len(),
        processes.len()
    ));
    let mut m = Map::new();
    m.insert("of_note".into(), Value::Array(data));
    m.insert(
        "startup".into(),
        Value::Array(
            startup
                .iter()
                .map(|(n, c, l)| json!({"name": n, "command": c, "location": l}))
                .collect(),
        ),
    );
    out.data.insert("software".into(), Value::Object(m));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    #[test]
    fn tasklist_columns() {
        let t = "\nImage Name                     PID Session Name\n========================= ======== ================\nSystem Idle Process              0 Services\nMSIAfterburner.exe            1234 Console\n";
        assert_eq!(
            parse_tasklist(t),
            vec!["System Idle Process", "MSIAfterburner.exe"]
        );
    }

    #[test]
    fn command_exes() {
        assert_eq!(command_exe(r#""C:\Program Files\X\x.exe" --a"#), "x.exe");
        assert_eq!(
            command_exe(r"C:\Windows\system32\cmd.exe /q /c del"),
            "cmd.exe"
        );
        assert_eq!(command_exe(""), "");
    }

    #[test]
    fn aggregates_products_and_multiple_av() {
        let t = TempArchive::new("software-notable");
        t.put(
            INSTALLED_PROGRAMS_JSON,
            r#"[{"name":"AMD Ryzen Master","version":"2.14","publisher":"AMD","install_date":"20260101","scope":"HKLM64"},
                {"name":"Kaspersky Plus","version":"21","publisher":"K","install_date":"","scope":"HKLM64"},
                {"name":"Norton 360","version":"22","publisher":"N","install_date":"","scope":"HKLM64"},
                {"name":"7-Zip","version":"1","publisher":"x","install_date":"","scope":"HKLM64"}]"#,
        )
        .put(
            REG_RUN_JSON,
            r#"{"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run":{"PBO2":"\"C:\\Tools\\PBO2 tuner.exe\" -1 -2"}}"#,
        )
        .put(
            crate::model::SERVICES_JSON,
            r#"[{"name":"AMDRyzenMasterDriverV22","display_name":"x","kind":"kernel_driver","start":"auto","state":"running",
                 "image_path":"x","binary":"C:\\Program Files\\AMD\\RyzenMaster\\bin\\AMDRyzenMasterDriver.sys",
                 "company":"Advanced Micro Devices","file_version":"2.2","file_modified":"2025-01-01T00:00:00Z"}]"#,
        );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let rm: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.title.starts_with("AMD Ryzen Master"))
            .collect();
        assert_eq!(rm.len(), 1, "one finding per product");
        assert!(rm[0].details.iter().any(|d| d.starts_with("driver")));
        assert!(rm[0].details.iter().any(|d| d.starts_with("installed")));
        assert!(r.findings.iter().any(|f| f.title.starts_with("PBO2 Tuner")));
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("2 antivirus products") && f.severity == Severity::Warn)
        );
        assert!(r.timeline.iter().any(|e| e.kind == "program install"));
        assert!(r.markdown.contains("PBO2 tuner.exe"));
    }
}
