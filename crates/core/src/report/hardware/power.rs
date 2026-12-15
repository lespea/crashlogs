//! Power: Kernel-Power 41 (hard resets vs bugchecks), EventLog 6008, thermal events,
//! Kernel-Processor-Power 37 firmware throttling, `powercfg /a`, last wake / wake-armed
//! devices, the energy report's errors/warnings, sleep study, battery report (wear).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;
use serde_json::json;

use super::Out;
use super::events::{Ev, scan_kpp37};
use super::platform::Platform;
use super::util::{Block, cut, fmt_ts, hex_or_dec, html_blocks, table};
use crate::model::POWERCFG_A_TXT;
use crate::report::{Archive, Finding, Severity, TimelineEvent};

const LASTWAKE: &str = "system/powercfg_lastwake.txt";
const WAKE_ARMED: &str = "system/powercfg_wake_armed.txt";
const ENERGY: &str = "system/powercfg_energy.html";
const SLEEPSTUDY: &str = "system/powercfg_sleepstudy.html";
const BATTERY: &str = "system/powercfg_batteryreport.html";

#[derive(Debug, Default, Clone, Serialize)]
pub struct PowerFacts {
    pub kp41: usize,
    /// Kernel-Power 41 with BugcheckCode 0: no bugcheck was recorded (power loss, hard hang,
    /// instant reset).
    pub hard_resets: usize,
    pub power_button: usize,
    pub during_sleep: usize,
    pub unexpected_6008: usize,
    pub thermal_critical: usize,
    pub firmware_throttle: usize,
}

fn kp41(events: &[Ev], p: &Platform, facts: &mut PowerFacts, out: &mut Out, md: &mut String) {
    let k: Vec<&Ev> = events
        .iter()
        .filter(|e| e.prov == "kernel-power" && e.id == 41)
        .collect();
    facts.kp41 = k.len();
    facts.unexpected_6008 = events
        .iter()
        .filter(|e| e.prov == "eventlog" && e.id == 6008)
        .count();
    if k.is_empty() {
        let _ = writeln!(
            md,
            "No Kernel-Power 41 (unexpected restart) events in the collected window.\n"
        );
        return;
    }
    let nonzero = |key: &str, e: &Ev| e.get(key).and_then(hex_or_dec).is_some_and(|v| v != 0);
    let mut rows = Vec::new();
    for e in &k {
        let code = e.get("BugcheckCode").and_then(hex_or_dec).unwrap_or(0);
        let button = nonzero("PowerButtonTimestamp", e);
        let sleep = nonzero("SleepInProgress", e);
        if code == 0 {
            facts.hard_resets += 1;
        }
        if button {
            facts.power_button += 1;
        }
        if sleep {
            facts.during_sleep += 1;
        }
        let what = match (code, button, sleep) {
            (0, true, _) => "power button held (PC was frozen?)".to_string(),
            (0, false, true) => "lost power/reset during a sleep transition".to_string(),
            (0, false, false) => "hard reset / power loss: no bugcheck recorded".to_string(),
            (c, _, _) => format!("after bugcheck 0x{c:X} (BSOD)"),
        };
        if let Some(t) = e.time {
            out.timeline.push(TimelineEvent::new(
                t,
                if code == 0 {
                    Severity::Warn
                } else {
                    Severity::Bad
                },
                "Kernel-Power 41",
                what.clone(),
            ));
        }
        if rows.len() < 50 {
            rows.push(vec![
                e.time.map_or("?".into(), fmt_ts),
                format!("0x{code:X}"),
                if button { "yes".into() } else { "-".into() },
                if sleep { "yes".into() } else { "-".into() },
                what,
            ]);
        }
    }
    let _ = writeln!(
        md,
        "**Kernel-Power 41:** {} unexpected restart(s): {} without a bugcheck (hard reset/power loss), {} with the power button held, {} during sleep. EventLog 6008 (unexpected shutdown): {}.\n",
        facts.kp41,
        facts.hard_resets,
        facts.power_button,
        facts.during_sleep,
        facts.unexpected_6008
    );
    table(
        md,
        &["time", "bugcheck", "power button", "sleep", "meaning"],
        &rows,
    );
    let silent = facts.hard_resets.saturating_sub(facts.power_button);
    if silent > 0 {
        let mut f = Finding::new(
            if silent >= 3 { Severity::Warn } else { Severity::Note },
            format!(
                "{silent} hard reset(s) without a bugcheck (Kernel-Power 41, BugcheckCode 0, power button not held)"
            ),
        )
        .score(if silent >= 3 { 6 } else { 3 })
        .detail("the PC lost power or reset instantly: PSU (overload, aging, cabling), power cuts, motherboard VRM, or an overclock so unstable that no BSOD could be written")
        .detail("also happens when Windows can't write the dump (no page file): check the dump settings");
        if p.memory_oc {
            f = f.detail(format!(
                "RAM is overclocked ({}): rule that out first",
                p.ram_line()
            ));
        }
        out.findings.push(f);
    }
    if facts.power_button > 0 {
        out.findings.push(
            Finding::new(
                Severity::Note,
                format!("{} restart(s) after the power button was held: the PC froze", facts.power_button),
            )
            .score(3)
            .detail("hard freezes (no BSOD) point at RAM/CPU instability, GPU/driver hangs, or storage that stopped responding"),
        );
    }
}

fn thermal(events: &[Ev], facts: &mut PowerFacts, out: &mut Out, md: &mut String) {
    let t: Vec<&Ev> = events
        .iter()
        .filter(|e| {
            e.prov == "kernel-power"
                && (matches!(e.id, 86 | 125 | 137)
                    || e.channel.to_ascii_lowercase().contains("thermal"))
        })
        .collect();
    if t.is_empty() {
        return;
    }
    let mut by: BTreeMap<u32, usize> = BTreeMap::new();
    let mut critical = Vec::new();
    for e in &t {
        *by.entry(e.id).or_default() += 1;
        let l = e.text_lower();
        let crit = e.id == 86
            || l.contains("shut")
            || l.contains("critical")
            || l.contains("throttl")
            || l.contains("passive cooling");
        if crit && e.id != 125 {
            critical.push(*e);
            if let Some(tm) = e.time {
                out.timeline.push(TimelineEvent::new(
                    tm,
                    Severity::Warn,
                    "thermal",
                    format!(
                        "Kernel-Power {}: {}",
                        e.id,
                        cut(
                            if e.message.is_empty() {
                                "thermal event"
                            } else {
                                &e.message
                            },
                            160
                        )
                    ),
                ));
            }
        }
    }
    facts.thermal_critical = critical.len();
    let list: Vec<String> = by.iter().map(|(i, n)| format!("{i} x{n}")).collect();
    let _ = writeln!(
        md,
        "**Thermal events (Kernel-Power):** {} (125 = thermal zone enumerated at boot, informational).\n",
        list.join(", ")
    );
    if !critical.is_empty() {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "{} thermal event(s) mentioning shutdown/critical/throttling",
                critical.len()
            ),
        )
        .score(5);
        for e in critical.iter().take(4) {
            f = f.detail(format!(
                "{} Kernel-Power {}: {}",
                e.time.map_or("?".into(), fmt_ts),
                e.id,
                cut(&e.message, 140)
            ));
        }
        out.findings.push(f.detail(
            "check cooling: CPU cooler contact, dust, fans, case airflow; laptops: vents, pad",
        ));
    }
}

fn firmware_throttle(a: &Archive, facts: &mut PowerFacts, out: &mut Out, md: &mut String) {
    let k = scan_kpp37(a, Duration::from_secs(30));
    if !k.scanned {
        if let Some(n) = &k.note {
            let _ = writeln!(
                md,
                "_Kernel-Processor-Power 37 (firmware throttling) not checked: {n}._\n"
            );
        }
        return;
    }
    facts.firmware_throttle = k.events.len();
    if k.events.is_empty() {
        let _ = writeln!(
            md,
            "No Kernel-Processor-Power 37 (firmware limited the CPU speed) events in System.evtx.\n"
        );
        return;
    }
    let _ = writeln!(
        md,
        "**Kernel-Processor-Power 37:** {} event(s): the firmware limited the CPU speed (thermal/power/VRM protection or PROCHOT){}.\n",
        k.events.len(),
        k.note
            .as_deref()
            .map_or(String::new(), |n| format!("; {n}"))
    );
    let mut f = Finding::new(
        Severity::Warn,
        format!("{} firmware CPU-speed limit event(s) (Kernel-Processor-Power 37)", k.events.len()),
    )
    .score(4)
    .detail("the BIOS/EC throttled the CPU: overheating, VRM limits, a failing/undersized power adapter (laptops) or PROCHOT from another sensor");
    for (t, w) in k.events.iter().take(4) {
        f = f.detail(format!("{} {w}", t.map_or("?".into(), fmt_ts)));
    }
    out.findings.push(f);
    // Timeline: one entry per day at most.
    let mut days = std::collections::BTreeSet::new();
    for (t, w) in &k.events {
        if let Some(t) = t
            && days.insert(t.as_second() / 86_400)
            && days.len() <= 60
        {
            out.timeline.push(TimelineEvent::new(
                *t,
                Severity::Note,
                "firmware throttle",
                w.clone(),
            ));
        }
    }
}

/// `powercfg /a`: (available, not available) states.
pub fn sleep_states(t: &str) -> (Vec<String>, Vec<String>) {
    let mut avail = Vec::new();
    let mut not = Vec::new();
    let mut mode = 0;
    for l in t.lines() {
        let low = l.to_ascii_lowercase();
        if low.contains("are not available") {
            mode = 2;
            continue;
        }
        if low.contains("are available") {
            mode = 1;
            continue;
        }
        // State names are indented by 4 spaces; explanations by a tab or more.
        let is_state = l.starts_with("    ") && !l.starts_with("     ") && !l.trim().is_empty();
        if !is_state {
            continue;
        }
        match mode {
            1 => avail.push(l.trim().to_string()),
            2 => not.push(l.trim().to_string()),
            _ => {}
        }
    }
    (avail, not)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnergyItem {
    /// error | warning
    pub level: String,
    pub title: String,
    pub detail: String,
}

/// powercfg /energy report: entries titled `Category:Problem` in the Errors / Warnings
/// sections (by section heading, or by an `err`/`warn` CSS class on the title cell).
pub fn energy_items(blocks: &[Block]) -> Vec<EnergyItem> {
    let mut v = Vec::new();
    let mut section = "";
    let looks_title = |t: &str| {
        let Some((cat, rest)) = t.split_once(':') else {
            return false;
        };
        t.len() < 200
            && (2..=50).contains(&cat.trim().len())
            && !rest.trim().is_empty()
            && cat
                .chars()
                .all(|c| c.is_alphanumeric() || " -_/().&".contains(c))
            && !cat.trim().chars().all(|c| c.is_ascii_digit())
    };
    let mut i = 0;
    while i < blocks.len() {
        let b = &blocks[i];
        let t = b.text.trim();
        let tl = t.to_ascii_lowercase();
        let cls = b.class.to_ascii_lowercase();
        if matches!(tl.as_str(), "errors" | "error") {
            section = "error";
        } else if matches!(tl.as_str(), "warnings" | "warning") {
            section = "warning";
        } else if matches!(tl.as_str(), "information" | "informational") {
            section = "info";
        }
        let by_class = if cls.contains("err") {
            Some("error")
        } else if cls.contains("warn") {
            Some("warning")
        } else if cls.contains("info") || cls.contains("inf") {
            Some("info")
        } else {
            None
        };
        let level = by_class.unwrap_or(section);
        if (level == "error" || level == "warning") && looks_title(t) {
            let detail = blocks
                .get(i + 1)
                .map(|n| n.text.clone())
                .filter(|d| !looks_title(d))
                .unwrap_or_default();
            if !v.iter().any(|x: &EnergyItem| x.title == t) {
                v.push(EnergyItem {
                    level: level.into(),
                    title: t.to_string(),
                    detail: cut(&detail, 200),
                });
            }
            if v.len() >= 200 {
                break;
            }
        }
        i += 1;
    }
    v
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Battery {
    pub platform_role: Option<String>,
    pub connected_standby: Option<String>,
    pub batteries: Vec<(Option<u64>, Option<u64>, Option<u64>)>,
}

fn mwh(s: &str) -> Option<u64> {
    let d: String = s.chars().filter(char::is_ascii_digit).collect();
    d.parse().ok()
}

/// Battery report: platform role, connected standby, and per battery (design mWh, full
/// charge mWh, cycle count).
pub fn battery(blocks: &[Block]) -> Battery {
    let mut b = Battery::default();
    let mut cur: Option<(Option<u64>, Option<u64>, Option<u64>)> = None;
    for (i, x) in blocks.iter().enumerate() {
        let t = x.text.trim().to_ascii_uppercase();
        let next = blocks.get(i + 1).map(|n| n.text.trim().to_string());
        match t.as_str() {
            "PLATFORM ROLE" if b.platform_role.is_none() => b.platform_role = next,
            "CONNECTED STANDBY" if b.connected_standby.is_none() => b.connected_standby = next,
            "DESIGN CAPACITY" => {
                if let Some(c) = cur.take()
                    && c.0.is_some()
                {
                    b.batteries.push(c);
                }
                cur = Some((next.as_deref().and_then(mwh), None, None));
            }
            "FULL CHARGE CAPACITY" => {
                if let Some(c) = cur.as_mut()
                    && c.1.is_none()
                {
                    c.1 = next.as_deref().and_then(mwh);
                }
            }
            "CYCLE COUNT" => {
                if let Some(c) = cur.as_mut()
                    && c.2.is_none()
                {
                    c.2 = next.as_deref().and_then(mwh);
                }
            }
            _ => {}
        }
        // Battery capacity history table repeats the labels; only take the first battery
        // section's values (the "Installed batteries" block comes first).
        if t == "BATTERY CAPACITY HISTORY" || t == "RECENT USAGE" {
            if let Some(c) = cur.take()
                && c.0.is_some()
            {
                b.batteries.push(c);
            }
            if t == "BATTERY CAPACITY HISTORY" {
                break;
            }
        }
    }
    if let Some(c) = cur.take()
        && c.0.is_some()
    {
        b.batteries.push(c);
    }
    b
}

fn files(a: &Archive, out: &mut Out, md: &mut String) {
    let mut lines: Vec<String> = Vec::new();
    if let Some(t) = a.text(POWERCFG_A_TXT) {
        let (av, not) = sleep_states(&t);
        lines.push(format!(
            "Sleep states available: {}; not available: {}",
            if av.is_empty() {
                "?".into()
            } else {
                av.join(", ")
            },
            if not.is_empty() {
                "-".into()
            } else {
                not.join(", ")
            }
        ));
        out.data.insert(
            "sleep_states".into(),
            json!({ "available": av, "not_available": not }),
        );
    }
    if let Some(t) = a.text(LASTWAKE) {
        let compact: Vec<&str> = t
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(8)
            .collect();
        lines.push(format!("Last wake: {}", cut(&compact.join("; "), 300)));
    }
    if let Some(t) = a.text(WAKE_ARMED) {
        let devs: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        lines.push(format!(
            "Devices allowed to wake the PC ({}): {}",
            devs.len(),
            cut(&devs.join(", "), 400)
        ));
    }
    if let Some(h) = a
        .read_capped(BATTERY, 32 << 20)
        .map(|b| crate::text::decode_text(&b))
    {
        let b = battery(&html_blocks(&h));
        lines.push(format!(
            "Battery report: platform role {}, connected standby {}, {} battery(ies)",
            b.platform_role.as_deref().unwrap_or("?"),
            b.connected_standby.as_deref().unwrap_or("?"),
            b.batteries.len()
        ));
        for (i, (design, full, cycles)) in b.batteries.iter().enumerate() {
            let wear = match (design, full) {
                (Some(d), Some(f)) if *d > 0 => Some(100.0 - *f as f64 * 100.0 / *d as f64),
                _ => None,
            };
            lines.push(format!(
                "Battery {}: design {} mWh, full charge {} mWh{}, {} cycles",
                i + 1,
                design.map_or("?".into(), |v| v.to_string()),
                full.map_or("?".into(), |v| v.to_string()),
                wear.map_or(String::new(), |w| format!(" (wear {w:.0}%)")),
                cycles.map_or("?".into(), |v| v.to_string())
            ));
            if let Some(w) = wear.filter(|w| *w >= 40.0) {
                out.findings.push(
                    Finding::new(Severity::Warn, format!("Battery {} worn: {w:.0}% capacity lost", i + 1))
                        .score(3)
                        .detail("a worn battery can make laptops shut off/throttle under load (voltage drops)"),
                );
            }
        }
        out.data.insert("battery".into(), json!(b));
    }
    if let Some(h) = a
        .read_capped(ENERGY, 32 << 20)
        .map(|b| crate::text::decode_text(&b))
    {
        let items = energy_items(&html_blocks(&h));
        let errs = items.iter().filter(|i| i.level == "error").count();
        lines.push(format!(
            "Energy report: {errs} error(s), {} warning(s)",
            items.len() - errs
        ));
        if !items.is_empty() {
            let rows: Vec<Vec<String>> = items
                .iter()
                .take(40)
                .map(|i| vec![i.level.clone(), i.title.clone(), i.detail.clone()])
                .collect();
            let mut t = String::new();
            table(&mut t, &["level", "item", "detail"], &rows);
            lines.push(format!("\n{t}"));
            let interesting: Vec<&EnergyItem> = items
                .iter()
                .filter(|i| {
                    let l = i.title.to_ascii_lowercase();
                    i.level == "error"
                        || l.contains("cpu")
                        || l.contains("processor")
                        || l.contains("thermal")
                        || l.contains("battery")
                })
                .collect();
            if !interesting.is_empty() {
                let mut f = Finding::new(
                    Severity::Note,
                    format!(
                        "powercfg /energy: {errs} error(s), {} warning(s)",
                        items.len() - errs
                    ),
                )
                .score(1);
                for i in interesting.iter().take(5) {
                    f = f.detail(format!("[{}] {}", i.level, i.title));
                }
                out.findings.push(f);
            }
        }
        out.data.insert("energy_report".into(), json!(items));
    }
    if let Some(h) = a
        .read_capped(SLEEPSTUDY, 64 << 20)
        .map(|b| crate::text::decode_text(&b))
    {
        let blocks = html_blocks(&h);
        let text_l: String = blocks
            .iter()
            .take(400)
            .map(|b| b.text.to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");
        let unsupported = text_l.contains("not supported") || text_l.contains("does not support");
        let sessions = blocks
            .iter()
            .filter(|b| {
                let t = b.text.to_ascii_lowercase();
                t == "sleep" || t == "screen off" || t == "standby"
            })
            .count();
        lines.push(format!(
            "Sleep study: {}",
            if unsupported && sessions == 0 {
                "the report says Modern Standby is not supported (S3 sleep system)".to_string()
            } else {
                format!("{sessions} sleep/screen-off session row(s) found (open the HTML for drain details)")
            }
        ));
    }
    if lines.is_empty() {
        let _ = writeln!(
            md,
            "_No powercfg output in the archive (offline mode or --lite)._\n"
        );
        return;
    }
    for l in lines {
        if l.starts_with('\n') {
            md.push_str(&l);
        } else {
            let _ = writeln!(md, "- {l}");
        }
    }
    md.push('\n');
}

pub fn run(
    a: &Archive,
    events: &[Ev],
    present: bool,
    p: &Platform,
    out: &mut Out,
) -> (PowerFacts, String) {
    let mut md = String::new();
    let mut facts = PowerFacts::default();
    let _ = writeln!(md, "### Power\n");
    if present {
        kp41(events, p, &mut facts, out, &mut md);
        thermal(events, &mut facts, out, &mut md);
    } else {
        let _ = writeln!(
            md,
            "_events/key_events.jsonl missing: Kernel-Power/thermal events unknown._\n"
        );
    }
    firmware_throttle(a, &mut facts, out, &mut md);
    files(a, out, &mut md);
    out.data.insert("power".into(), json!(facts));
    (facts, md)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powercfg_a() {
        let t = "The following sleep states are available on this system:\n    Standby (S3)\n    Hibernate\n\nThe following sleep states are not available on this system:\n    Standby (S1)\n\tThe system firmware does not support this standby state.\n\n    Standby (S0 Low Power Idle)\n\tThe system firmware does not support this standby state.\n";
        let (a, n) = sleep_states(t);
        assert_eq!(a, vec!["Standby (S3)", "Hibernate"]);
        assert_eq!(n, vec!["Standby (S1)", "Standby (S0 Low Power Idle)"]);
    }

    #[test]
    fn energy_report_by_heading_and_class() {
        let h = "<h2>Analysis Results</h2><h3>Errors</h3><table><tr><td>USB Suspend:USB Device not Entering Suspend</td></tr><tr><td>The USB device did not enter selective suspend.</td></tr></table><h3>Warnings</h3><table><tr><td>Platform Power Management Capabilities:PCI Express ASPM Disabled</td></tr><tr><td>ASPM was disabled.</td></tr></table><h3>Information</h3><table><tr><td>Platform Information:Computer Details</td></tr></table>";
        let v = energy_items(&html_blocks(h));
        assert_eq!(v.len(), 2, "{v:?}");
        assert_eq!(v[0].level, "error");
        assert_eq!(v[0].title, "USB Suspend:USB Device not Entering Suspend");
        assert!(v[0].detail.contains("selective suspend"));
        assert_eq!(v[1].level, "warning");
        let h2 = "<table><tr><td class=\"log_entry_title err\">Power Policy:Display timeout disabled</td></tr><tr><td class=\"log_entry_title warn\">Processor Power Management:Minimum processor state is 100%</td></tr></table>";
        let v = energy_items(&html_blocks(h2));
        assert_eq!(
            v.iter().map(|x| x.level.as_str()).collect::<Vec<_>>(),
            vec!["error", "warning"]
        );
    }

    #[test]
    fn battery_report() {
        let h = "<table><tr><td class=\"label\"> PLATFORM ROLE </td><td>Mobile</td></tr><tr><td class=\"label\">CONNECTED STANDBY</td><td>Supported</td></tr></table><h2>Installed batteries</h2><table><tr><td><span class=\"label\">DESIGN CAPACITY</span></td><td>57,000 mWh</td></tr><tr><td><span class=\"label\">FULL CHARGE CAPACITY</span></td><td>30,000 mWh</td></tr><tr><td><span class=\"label\">CYCLE COUNT</span></td><td>412</td></tr></table><h2>Recent usage</h2>";
        let b = battery(&html_blocks(h));
        assert_eq!(b.platform_role.as_deref(), Some("Mobile"));
        assert_eq!(b.batteries, vec![(Some(57000), Some(30000), Some(412))]);
        let none = battery(&html_blocks(
            "<span class=\"nobatts\">No batteries are currently installed</span>",
        ));
        assert!(none.batteries.is_empty());
    }

    #[test]
    fn kp41_counts() {
        let mk = |code: &str, button: &str| Ev {
            time: "2026-12-01T10:00:00Z".parse().ok(),
            channel: "System".into(),
            prov: "kernel-power".into(),
            id: 41,
            level: "Critical".into(),
            message: String::new(),
            data: vec![
                ("BugcheckCode".into(), code.into()),
                ("PowerButtonTimestamp".into(), button.into()),
                ("SleepInProgress".into(), "0".into()),
            ],
        };
        let evs = vec![
            mk("0", "0"),
            mk("0", "0"),
            mk("0", "0"),
            mk("0", "133000000000"),
            mk("80", "0"),
        ];
        let mut p = super::super::platform::tests_platform("AMD Ryzen 9 9950X");
        p.memory_oc = true;
        let mut out = Out::default();
        let mut md = String::new();
        let mut f = PowerFacts::default();
        kp41(&evs, &p, &mut f, &mut out, &mut md);
        assert_eq!((f.kp41, f.hard_resets, f.power_button), (5, 4, 1));
        let hr = out
            .findings
            .iter()
            .find(|x| x.title.contains("hard reset"))
            .unwrap();
        assert!(hr.title.starts_with("3 hard"));
        assert_eq!(hr.severity, Severity::Warn);
        assert!(md.contains("0x50"));
        assert_eq!(out.timeline.len(), 5);
    }
}
