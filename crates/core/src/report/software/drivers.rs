//! Third-party kernel driver inventory: services.json (+ driverquery link dates, pnputil
//! package provider/signer/date). Known problem drivers are matched here and turned into
//! findings by `notable` (together with the matching programs).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::{Value, json};

use super::Out;
use super::inputs::Inputs;
use super::knowledge::{self, KnownDriver};
use super::util::{Civil, age_text, cell, days_between, file_stem, parse_date};
use crate::report::{Finding, Severity};

/// Drivers older than this are flagged (days).
const OLD_DRIVER_DAYS: i64 = 5 * 365;
/// Chipset drivers older than this are flagged (days).
const OLD_CHIPSET_DAYS: i64 = 3 * 365;

#[derive(Debug, Clone)]
pub struct DriverRow {
    pub name: String,
    pub display: String,
    pub company: String,
    pub version: String,
    pub date: Option<Civil>,
    /// `link` (PE link date), `package` (INF DriverVer) or `file` (file time).
    pub date_src: &'static str,
    pub start: String,
    pub state: Option<String>,
    pub binary: String,
    pub signer: String,
    pub microsoft: bool,
    pub known: Option<&'static KnownDriver>,
}

impl DriverRow {
    pub fn loaded(&self) -> bool {
        match &self.state {
            Some(s) => s.eq_ignore_ascii_case("running"),
            None => matches!(self.start.as_str(), "boot" | "system" | "auto"),
        }
    }
    pub fn status(&self) -> String {
        match &self.state {
            Some(s) => format!("{}, {}", self.start, s),
            None => format!("{} (state unknown)", self.start),
        }
    }
    pub fn age_days(&self, now: Timestamp) -> Option<i64> {
        self.date
            .and_then(|c| c.to_ts(0))
            .map(|t| days_between(t, now))
    }
}

fn plausible(c: Option<Civil>, now: Timestamp) -> Option<Civil> {
    let c = c?;
    let t = c.to_ts(0)?;
    (c.y >= 1995 && days_between(now, t) <= 366).then_some(c)
}

/// Every kernel/file-system driver known to services.json (driverquery as fallback).
pub fn collect(inp: &Inputs) -> Vec<DriverRow> {
    let mut rows = Vec::new();
    for s in &inp.services {
        if !s.kind.contains("driver") {
            continue;
        }
        let binary = s.binary.clone().unwrap_or_else(|| s.image_path.clone());
        let dq = inp.driverquery.get(&s.name.to_ascii_lowercase());
        let pkg = inp.package_for_binary(&binary);
        let mut company = s.company.trim().to_string();
        if company.is_empty()
            && let Some(p) = pkg
        {
            company = p.provider.clone();
        }
        let (date, date_src) = if let Some(c) = plausible(dq.and_then(|d| d.link_date), inp.now) {
            (Some(c), "link")
        } else if let Some(c) = plausible(pkg.and_then(|p| p.date), inp.now) {
            (Some(c), "package")
        } else if let Some(c) = plausible(parse_date(&s.file_modified), inp.now) {
            (Some(c), "file")
        } else {
            (None, "")
        };
        let version = if s.file_version.is_empty() {
            pkg.map(|p| p.version.clone()).unwrap_or_default()
        } else {
            s.file_version.clone()
        };
        let stem = file_stem(&binary).to_string();
        let microsoft = company.to_ascii_lowercase().contains("microsoft");
        let known = if microsoft {
            None
        } else {
            knowledge::match_driver(&s.name, &stem, &company)
        };
        rows.push(DriverRow {
            name: s.name.clone(),
            display: s.display_name.clone(),
            company,
            version,
            date,
            date_src,
            start: s.start.clone(),
            state: s.state.clone(),
            binary,
            signer: pkg.map(|p| p.signer.clone()).unwrap_or_default(),
            microsoft,
            known,
        });
        if rows.len() >= 20_000 {
            break;
        }
    }
    if rows.is_empty() {
        for d in inp.driverquery.values() {
            let stem = file_stem(&d.path).to_string();
            rows.push(DriverRow {
                name: d.module.clone(),
                display: d.display.clone(),
                company: String::new(),
                version: String::new(),
                date: plausible(d.link_date, inp.now),
                date_src: "link",
                start: d.start.to_ascii_lowercase(),
                state: Some(d.state.to_ascii_lowercase()),
                binary: d.path.clone(),
                signer: String::new(),
                microsoft: false,
                known: knowledge::match_driver(&d.module, &stem, ""),
            });
        }
        rows.sort_by_key(|a| a.name.to_ascii_lowercase());
    }
    rows
}

/// Driver services that belong to the chipset driver package.
fn is_chipset(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    const AMD: &[&str] = &[
        "amdpsp",
        "amdgpio2",
        "amdgpio3",
        "amdi2c",
        "amdppkg",
        "amdpcidev",
        "amdsfh",
        "amdsfhkmdf",
        "amdpmf",
        "amdmicropep",
        "amd3dvcache",
        "amdappcompat",
        "amdsafd",
    ];
    const INTEL: &[&str] = &["meix64", "heci", "iaLPSS2_gpio2", "iaLPSS2_i2c", "intelpmt"];
    if AMD.contains(&n.as_str()) {
        Some("AMD")
    } else if INTEL.iter().any(|i| i.eq_ignore_ascii_case(&n)) {
        Some("Intel")
    } else {
        None
    }
}

pub fn run(inp: &Inputs, out: &mut Out) {
    out.h3("Kernel drivers");
    let rows = collect(inp);
    if rows.is_empty() {
        out.line("_No driver list (services.json / driverquery.csv missing)._");
        return;
    }
    let total = rows.len();
    let third: Vec<&DriverRow> = rows
        .iter()
        .filter(|r| !r.microsoft && (r.loaded() || r.known.is_some()))
        .collect();
    let loaded_third = third.iter().filter(|r| r.loaded()).count();
    let unknown_pub: Vec<&&DriverRow> = third
        .iter()
        .filter(|r| r.company.is_empty() && r.loaded())
        .collect();
    out.line(format!(
        "{total} kernel/file-system drivers registered; {loaded_third} non-Microsoft drivers loaded{}. \
         Dates: PE link date, else driver package date, else file time.\n",
        if unknown_pub.is_empty() {
            String::new()
        } else {
            format!(" ({} without a publisher)", unknown_pub.len())
        }
    ));

    // Old drivers.
    let old: Vec<(&DriverRow, i64)> = third
        .iter()
        .filter(|r| r.loaded())
        .filter_map(|r| r.age_days(inp.now).map(|d| (*r, d)))
        .filter(|(_, d)| *d > OLD_DRIVER_DAYS)
        .collect();
    if !old.is_empty() {
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "{} loaded third-party driver(s) older than 5 years",
                old.len()
            ),
        )
        .score(2);
        for (r, d) in old.iter().take(12) {
            f = f.detail(format!(
                "{} ({}), {} [{}], {} old",
                r.name,
                if r.company.is_empty() {
                    "unknown publisher"
                } else {
                    &r.company
                },
                r.date.map(|c| c.ymd()).unwrap_or_default(),
                r.date_src,
                age_text(*d)
            ));
        }
        out.finding(f.detail("old drivers are written for older Windows builds: update or uninstall the software they belong to"));
    }

    // Chipset driver age.
    let mut chipset: BTreeMap<&str, Vec<&DriverRow>> = BTreeMap::new();
    for r in rows.iter().filter(|r| r.loaded() && !r.microsoft) {
        if let Some(v) = is_chipset(&r.name) {
            chipset.entry(v).or_default().push(r);
        }
    }
    for (vendor, list) in &chipset {
        let newest = list.iter().filter_map(|r| r.date).max();
        let Some(newest) = newest else { continue };
        let Some(days) = newest.to_ts(0).map(|t| days_between(t, inp.now)) else {
            continue;
        };
        let names: Vec<&str> = list.iter().map(|r| r.name.as_str()).collect();
        out.line(format!(
            "{vendor} chipset drivers ({}): newest dated {} ({} old).\n",
            names.join(", "),
            newest.ymd(),
            age_text(days)
        ));
        if days > OLD_CHIPSET_DAYS {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!(
                        "{vendor} chipset drivers are old: newest component dated {} ({})",
                        newest.ymd(),
                        age_text(days)
                    ),
                )
                .detail(format!("components: {}", names.join(", ")))
                .detail(format!(
                    "install the current chipset package from {vendor} or the board vendor"
                ))
                .score(1),
            );
        }
    }

    // Driver packages not signed by Microsoft (WHQL/attestation).
    let odd_signers: Vec<_> = inp
        .packages
        .iter()
        .filter(|p| !p.signer.is_empty() && !p.signer.to_ascii_lowercase().contains("microsoft"))
        .collect();
    if !odd_signers.is_empty() {
        let mut f = Finding::new(
            Severity::Note,
            format!(
                "{} driver package(s) not signed by Microsoft (not WHQL/attested)",
                odd_signers.len()
            ),
        )
        .score(1);
        for p in odd_signers.iter().take(10) {
            f = f.detail(format!(
                "{} ({}), provider {}, class {}, signer {}",
                p.published, p.original, p.provider, p.class, p.signer
            ));
        }
        out.finding(f);
    }

    // Inventory table.
    let mut table: Vec<&DriverRow> = third.clone();
    table.sort_by_key(|r| (r.known.is_none(), !r.loaded(), r.name.to_ascii_lowercase()));
    let rows_md: Vec<Vec<String>> = table
        .iter()
        .take(250)
        .map(|r| {
            let mut notes = Vec::new();
            if let Some(k) = r.known {
                notes.push(format!(
                    "**{}** ({}{})",
                    k.product,
                    k.category.label(),
                    if k.vulnerable { ", vulnerable" } else { "" }
                ));
            }
            if r.loaded()
                && let Some(d) = r.age_days(inp.now)
                && d > OLD_DRIVER_DAYS
            {
                notes.push(format!("old ({})", age_text(d)));
            }
            if r.company.is_empty() {
                notes.push("no publisher".into());
            }
            vec![
                format!("`{}`", cell(&r.name, 40)),
                cell(&r.company, 40),
                cell(&r.version, 24),
                r.date
                    .map(|c| format!("{} ({})", c.ymd(), r.date_src))
                    .unwrap_or_default(),
                cell(&r.status(), 24),
                cell(&r.signer, 40),
                notes.join("; "),
                cell(&r.binary, 90),
            ]
        })
        .collect();
    out.line("Non-Microsoft drivers that are loaded (or match the known-problem list):\n");
    out.table(
        &[
            "driver",
            "publisher",
            "version",
            "date",
            "start, state",
            "package signer",
            "notes",
            "binary",
        ],
        &rows_md,
    );
    if table.len() > 250 {
        out.line(format!("_{} more not shown._\n", table.len() - 250));
    }
    out.data.insert(
        "drivers".into(),
        Value::Array(
            table
                .iter()
                .map(|r| {
                    json!({"name": r.name, "display_name": r.display, "publisher": r.company, "version": r.version,
                           "date": r.date.map(|c| c.ymd()), "date_source": r.date_src,
                           "start": r.start, "state": r.state, "loaded": r.loaded(),
                           "binary": r.binary, "signer": r.signer,
                           "known": r.known.map(|k| k.product),
                           "vulnerable": r.known.is_some_and(|k| k.vulnerable)})
                })
                .collect(),
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::super::Software;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    const SERVICES: &str = r#"[
 {"name":"exold","display_name":"Old Port IO","kind":"kernel_driver","start":"auto","state":"running",
  "image_path":"system32\\drivers\\exold.sys","binary":"C:\\Windows\\System32\\drivers\\exold.sys",
  "company":"Example Hardware","file_version":"1.0.0.0","file_modified":"2024-03-15T21:44:52Z"},
 {"name":"vgk","display_name":"vgk","kind":"kernel_driver","start":"system","state":"running",
  "image_path":"x","binary":"C:\\Program Files\\Riot Vanguard\\vgk.sys","company":"Riot Games, Inc.",
  "file_version":"1.17.0.0","file_modified":"2026-01-01T00:00:00Z"},
 {"name":"amdpsp","display_name":"AMD PSP","kind":"kernel_driver","start":"boot","state":"running",
  "image_path":"x","binary":"C:\\Windows\\System32\\drivers\\amdpsp.sys","company":"Advanced Micro Devices, Inc.",
  "file_version":"5.0.0.0","file_modified":"2021-01-01T00:00:00Z"},
 {"name":"msdrv","display_name":"MS","kind":"kernel_driver","start":"boot","state":"running",
  "image_path":"x","binary":"C:\\Windows\\System32\\drivers\\msdrv.sys","company":"Microsoft Corporation",
  "file_version":"10.0","file_modified":"2001-01-01T00:00:00Z"},
 {"name":"inboxraid","display_name":"Inbox","kind":"kernel_driver","start":"boot","state":"stopped",
  "image_path":"x","binary":"C:\\Windows\\System32\\drivers\\inboxraid.sys","company":"Some Vendor",
  "file_version":"1.0","file_modified":"2015-01-01T00:00:00Z"},
 {"name":"Spooler","display_name":"Print Spooler","kind":"own_process","start":"auto","state":"running",
  "image_path":"x","company":"Microsoft Corporation"}
]"#;

    const DRIVERQUERY: &str = "\"Module Name\",\"Display Name\",\"Description\",\"Driver Type\",\"Start Mode\",\"State\",\"Status\",\"Accept Stop\",\"Accept Pause\",\"Paged Pool(bytes)\",\"Code(bytes)\",\"BSS(bytes)\",\"Link Date\",\"Path\",\"Init(bytes)\"\n\"exold\",\"Old Port IO\",\"Old Port IO\",\"Kernel \",\"Auto\",\"Running\",\"OK\",\"TRUE\",\"FALSE\",\"0\",\"0\",\"0\",\"2008-10-17 18:01:16\",\"C:\\Windows\\system32\\drivers\\exold.sys\",\"0\"\n";

    #[test]
    fn inventory_and_findings() {
        let t = TempArchive::new("software-drivers");
        t.put(crate::model::SERVICES_JSON, SERVICES)
            .put(crate::model::DRIVERQUERY_CSV, DRIVERQUERY)
            .put(
                crate::model::MANIFEST_JSON,
                "not a manifest", // falls back to now
            );
        let r = Software.run(&t.archive()).unwrap();
        let old = r
            .findings
            .iter()
            .find(|f| f.title.contains("older than 5 years"))
            .expect("old driver finding");
        assert!(
            old.details
                .iter()
                .any(|d| d.contains("exold") && d.contains("2008-10-17"))
        );
        assert!(!old.details.iter().any(|d| d.contains("msdrv")));
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("AMD chipset drivers are old"))
        );
        let vg = r
            .findings
            .iter()
            .find(|f| f.title.contains("Riot Vanguard"))
            .expect("vanguard finding");
        assert_eq!(vg.severity, crate::report::Severity::Warn);
        assert!(r.markdown.contains("`vgk`"));
        assert!(
            !r.markdown.contains("`inboxraid`"),
            "stopped inbox driver listed"
        );
        assert!(!r.markdown.contains("`msdrv`"));
    }
}
