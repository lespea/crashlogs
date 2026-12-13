//! Everything derived from the loaded events: crash catalogue, hardware/driver signals,
//! change history, correlation, findings and timeline.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;

use super::classify::{self, Kind};
use super::load::Loaded;
use super::sessions::{self, EndKind, Session, add, sub};
use crate::report::{Finding, Severity, TimelineEvent};

/// Look-back for "what happened before the crash".
pub const BEFORE_CRASH: SignedDuration = SignedDuration::from_secs(30 * 60);
/// Look-back for "under load" evidence (app crash / TDR right before the crash).
const LOAD_WINDOW: SignedDuration = SignedDuration::from_secs(10 * 60);
/// Look-back for "right after wake".
const WAKE_WINDOW: SignedDuration = SignedDuration::from_secs(5 * 60);
/// Changes this long before the first crash are considered for "first crash after X".
const ONSET_LOOKBACK_DAYS: i64 = 7;
/// Timeline rows at most from this section.
pub const MAX_TIMELINE: usize = 350;
/// Correlation lines per crash.
const MAX_BEFORE_LINES: usize = 14;

/// One system crash (dirty session end, or a BSOD that could not be tied to a session).
#[derive(Debug, Clone, Serialize)]
pub struct SysCrash {
    /// Last sign of life before the reboot (or the event time if no session).
    pub time: Timestamp,
    pub kind: EndKind,
    pub code: Option<u32>,
    pub detail: String,
    pub dump: Option<String>,
    pub uptime_s: Option<i64>,
    pub state: Option<&'static str>,
    pub boot: Option<Timestamp>,
    pub next_boot: Option<Timestamp>,
    /// Notable events in the [`BEFORE_CRASH`] before it.
    pub before: Vec<String>,
    pub under_load: Option<String>,
    pub after_wake: bool,
}

/// A notable event (correlation + timeline input).
#[derive(Debug, Clone)]
pub struct Notable {
    pub time: Timestamp,
    pub severity: Severity,
    /// Short tag, e.g. "WHEA", "driver install".
    pub tag: &'static str,
    /// Aggregation key within the tag (e.g. service name).
    pub key: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub key: String,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    pub extra: BTreeSet<String>,
}

fn bump(map: &mut BTreeMap<String, Group>, key: String, t: Timestamp, extra: Option<String>) {
    let g = map.entry(key.clone()).or_insert_with(|| Group {
        key,
        count: 0,
        first: t,
        last: t,
        extra: BTreeSet::new(),
    });
    g.count += 1;
    g.first = g.first.min(t);
    g.last = g.last.max(t);
    if let Some(x) = extra.filter(|x| !x.is_empty())
        && g.extra.len() < 8
    {
        g.extra.insert(x);
    }
}

pub fn sorted_groups(m: &BTreeMap<String, Group>) -> Vec<&Group> {
    let mut v: Vec<&Group> = m.values().collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(b.last.cmp(&a.last)));
    v
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub time: Timestamp,
    /// "driver", "update", "program", "program removed", "windows build", "update failed".
    pub what: &'static str,
    pub text: String,
}

/// All results.
#[derive(Debug, Default, Serialize)]
pub struct Analysis {
    pub sessions: Vec<Session>,
    pub crashes: Vec<SysCrash>,
    /// BSODs that could not be tied to a session end.
    pub whea: BTreeMap<String, Group>,
    pub whea_total: u64,
    pub whea_fatal: u64,
    pub whea_by_id: BTreeMap<u32, u64>,
    pub whea_apics: BTreeMap<String, u64>,
    pub whea_classes: BTreeMap<String, u64>,
    pub tdr: BTreeMap<String, Group>,
    pub lke: BTreeMap<String, Group>,
    pub app_crashes: BTreeMap<String, Group>,
    pub app_hangs: BTreeMap<String, Group>,
    pub dotnet: BTreeMap<String, Group>,
    pub storage: BTreeMap<String, Group>,
    pub services: BTreeMap<String, Group>,
    pub pnp_fail: BTreeMap<String, Group>,
    pub dump_problems: BTreeMap<String, Group>,
    pub thermal: BTreeMap<String, Group>,
    pub resource: BTreeMap<String, Group>,
    pub memdiag: BTreeMap<String, Group>,
    pub chkdsk: BTreeMap<String, Group>,
    pub time_jumps: Vec<(Timestamp, String, i64)>,
    pub changes: Vec<Change>,
    pub routine_updates: u64,
    pub store_updates: u64,
    pub update_failures: BTreeMap<String, Group>,
    pub servicing_days: BTreeMap<String, u64>,
    pub crashes_per_day: BTreeMap<String, u64>,
    #[serde(skip)]
    pub notables: Vec<Notable>,
    pub onset: Option<String>,
    pub onset_changes: Vec<String>,
}

pub fn day(t: Timestamp) -> String {
    t.strftime("%Y-%m-%d").to_string()
}

pub fn ts(t: Timestamp) -> String {
    t.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn fmt_dur(d: SignedDuration) -> String {
    let s = d.as_secs();
    if s < 0 {
        return "?".into();
    }
    let (dd, h, m) = (s / 86400, (s % 86400) / 3600, (s % 3600) / 60);
    if dd > 0 {
        format!("{dd}d {h}h")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else {
        format!("{m}m {:02}s", s % 60)
    }
}

pub fn analyze(l: &Loaded, collected: Option<Timestamp>) -> Analysis {
    let ev = &l.events;
    let mut a = Analysis {
        sessions: sessions::sessions(ev, &l.times, collected),
        ..Default::default()
    };

    // ---- per-event groups and notables -------------------------------------------------
    let has_app_error = ev.iter().any(|e| e.kind == Some(Kind::AppError));
    for e in ev {
        let Some(k) = e.kind else { continue };
        let t = e.time;
        match k {
            Kind::Whea => {
                let w = classify::whea(e);
                a.whea_total += 1;
                if w.fatal {
                    a.whea_fatal += 1;
                }
                *a.whea_by_id.entry(e.id).or_default() += 1;
                if let Some(ap) = &w.apic {
                    *a.whea_apics.entry(ap.clone()).or_default() += 1;
                }
                if !w.error_type.is_empty() {
                    *a.whea_classes.entry(w.error_type.clone()).or_default() += 1;
                }
                let mut key = format!("{} {}", e.id, classify::whea_id_meaning(e.id));
                if !w.source.is_empty() {
                    key.push_str(&format!(" | {}", w.source));
                }
                if !w.error_type.is_empty() {
                    key.push_str(&format!(" | {}", w.error_type));
                }
                if let Some(ap) = &w.apic {
                    key.push_str(&format!(" | APIC {ap}"));
                }
                if let Some(b) = &w.bank {
                    key.push_str(&format!(" | bank {b}"));
                }
                if let Some(p) = &w.pcie {
                    key.push_str(&format!(" | {p}"));
                }
                let extra = w.mca.as_ref().map(|m| {
                    format!(
                        "MCA code 0x{:04X}{}{}",
                        m.code,
                        if m.uncorrected { " UC" } else { "" },
                        if m.pcc { " PCC" } else { "" }
                    )
                });
                bump(&mut a.whea, key.clone(), t, extra);
                a.notables.push(Notable {
                    time: t,
                    severity: if w.fatal {
                        Severity::Bad
                    } else {
                        Severity::Warn
                    },
                    tag: "WHEA",
                    key: format!("{} {}", e.id, w.error_type),
                    text: format!(
                        "WHEA {} {}{}{}",
                        e.id,
                        classify::whea_id_meaning(e.id),
                        if w.error_type.is_empty() {
                            String::new()
                        } else {
                            format!(", {}", w.error_type)
                        },
                        w.apic
                            .as_ref()
                            .map(|x| format!(", APIC {x}"))
                            .unwrap_or_default()
                    ),
                });
            }
            Kind::Tdr | Kind::GpuDriver => {
                let drv = if k == Kind::Tdr {
                    classify::tdr_driver(e)
                } else {
                    format!("{} event {}", e.provider, e.id)
                };
                bump(&mut a.tdr, drv.clone(), t, None);
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Warn,
                    tag: "GPU",
                    key: drv.clone(),
                    text: if k == Kind::Tdr {
                        format!("display driver {drv} stopped responding and was reset (TDR)")
                    } else {
                        format!("GPU driver error: {drv}")
                    },
                });
            }
            Kind::Wer => {
                let w = classify::wer_report(e);
                if w.is("LiveKernelEvent") {
                    let code = classify::lke_code(&w);
                    let name = code
                        .map(classify::code_name)
                        .unwrap_or_else(|| "LiveKernelEvent".into());
                    bump(&mut a.lke, name.clone(), t, None);
                    a.notables.push(Notable {
                        time: t,
                        severity: Severity::Warn,
                        tag: "LiveKernelEvent",
                        key: name.clone(),
                        text: format!("LiveKernelEvent {name} (kernel hang/recovered failure)"),
                    });
                } else if !has_app_error
                    && (w.is("APPCRASH") || w.is("BEX") || w.is("BEX64") || w.is("MoAppCrash"))
                {
                    // Duplicates Application Error 1000: only used when that is absent.
                    let key = format!("{} | {}", w.p(1), w.p(4));
                    bump(&mut a.app_crashes, key, t, Some(w.p(7).to_string()));
                    a.notables.push(Notable {
                        time: t,
                        severity: Severity::Note,
                        tag: "app crash",
                        key: w.p(1).to_string(),
                        text: format!("{} crashed in {} (WER)", w.p(1), w.p(4)),
                    });
                }
            }
            Kind::AppError | Kind::AppHang | Kind::DotNet => {
                let c = match k {
                    Kind::AppError => classify::app_error(e),
                    Kind::AppHang => classify::app_hang(e),
                    _ => classify::dotnet(e),
                };
                let key = format!("{} | {}", c.app, c.module);
                let map = match k {
                    Kind::AppError => &mut a.app_crashes,
                    Kind::AppHang => &mut a.app_hangs,
                    _ => &mut a.dotnet,
                };
                bump(map, key, t, Some(c.exception.clone()));
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Note,
                    tag: match k {
                        Kind::AppHang => "app hang",
                        _ => "app crash",
                    },
                    key: c.app.clone(),
                    text: match k {
                        Kind::AppHang => format!("{} hung", c.app),
                        _ => format!("{} crashed in {} {}", c.app, c.module, c.exception)
                            .trim_end()
                            .to_string(),
                    },
                });
            }
            Kind::Disk | Kind::Ntfs => {
                // Ntfs 98 "volume is healthy" is informational.
                if k == Kind::Ntfs && e.id == 98 && (e.level == 0 || e.level >= 4) {
                    continue;
                }
                let dev = classify::device_of(e);
                let key = format!(
                    "{} {}{}",
                    e.provider,
                    e.id,
                    if dev.is_empty() {
                        String::new()
                    } else {
                        format!(" {dev}")
                    }
                );
                bump(&mut a.storage, key.clone(), t, None);
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Warn,
                    tag: "storage",
                    key: key.clone(),
                    text: format!("storage: {} ({})", key, storage_meaning(&e.provider, e.id)),
                });
            }
            Kind::VolMgr => {
                let key = format!("volmgr {} {}", e.id, volmgr_meaning(e.id));
                bump(&mut a.dump_problems, key, t, None);
            }
            Kind::Scm => {
                let svc = classify::scm_service(e);
                let key = format!("{svc} | {} {}", e.id, classify::scm_meaning(e.id));
                bump(&mut a.services, key, t, None);
                let sev = if matches!(e.id, 7031 | 7034 | 7023 | 7024 | 7043 | 7011) {
                    Severity::Note
                } else {
                    Severity::Info
                };
                a.notables.push(Notable {
                    time: t,
                    severity: sev,
                    tag: "service",
                    key: format!("{svc} {}", e.id),
                    text: format!("service {svc} {}", classify::scm_meaning(e.id)),
                });
            }
            Kind::PnpFail => {
                let drv = e
                    .get_any(&["DriverName", "DeviceInstanceID", "DeviceInstanceId"])
                    .unwrap_or("?")
                    .to_string();
                let status = e
                    .get("Status")
                    .map(|s| match classify::num(s) {
                        Some(n) if !s.trim().starts_with("0x") => {
                            format!("0x{:08X}", n & 0xFFFF_FFFF)
                        }
                        _ => s.trim().to_string(),
                    })
                    .unwrap_or_default();
                bump(
                    &mut a.pnp_fail,
                    format!("{} {drv}", e.id),
                    t,
                    Some(status.clone()),
                );
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Info,
                    tag: "PnP",
                    key: drv.clone(),
                    text: format!("Kernel-PnP {}: {drv} failed ({status})", e.id),
                });
            }
            Kind::Thermal | Kind::CpuThrottle => {
                let key = if k == Kind::CpuThrottle {
                    "Kernel-Processor-Power 37: CPU speed limited by firmware".to_string()
                } else {
                    format!("{} {} thermal event", e.provider, e.id)
                };
                bump(&mut a.thermal, key.clone(), t, None);
                a.notables.push(Notable {
                    time: t,
                    severity: if k == Kind::Thermal {
                        Severity::Warn
                    } else {
                        Severity::Note
                    },
                    tag: "thermal",
                    key: key.clone(),
                    text: key,
                });
            }
            Kind::ResExhaust => {
                let procs = e
                    .get_any(&["ProcessName1", "Process1"])
                    .unwrap_or("")
                    .to_string();
                bump(
                    &mut a.resource,
                    "Resource-Exhaustion 2004: low virtual memory".into(),
                    t,
                    Some(procs.clone()),
                );
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Warn,
                    tag: "memory",
                    key: "2004".into(),
                    text: format!("low virtual memory (Resource-Exhaustion 2004) {procs}")
                        .trim_end()
                        .to_string(),
                });
            }
            Kind::MemDiag => {
                let r = match e.id {
                    1101 | 1201 => "Windows Memory Diagnostic: no errors",
                    1102 | 1202 => "Windows Memory Diagnostic: ERRORS DETECTED",
                    _ => "Windows Memory Diagnostic event",
                };
                bump(&mut a.memdiag, format!("{} ({})", r, e.id), t, None);
            }
            Kind::Chkdsk => {
                bump(&mut a.chkdsk, format!("{} {}", e.provider, e.id), t, None);
            }
            Kind::TimeChange => {
                if let Some((old, new, reason)) = classify::time_change(e) {
                    let jump = new.duration_since(old).as_secs();
                    if jump.abs() >= 600 {
                        a.time_jumps.push((t, reason.clone(), jump));
                        a.notables.push(Notable {
                            time: t,
                            severity: if jump.abs() > 86400 {
                                Severity::Warn
                            } else {
                                Severity::Note
                            },
                            tag: "clock",
                            key: "jump".into(),
                            text: format!(
                                "system clock jumped {} {} ({reason}; was {})",
                                if jump < 0 { "back" } else { "forward" },
                                fmt_dur(SignedDuration::from_secs(jump.abs())),
                                ts(old)
                            ),
                        });
                    }
                }
            }
            Kind::Sleep | Kind::Wake | Kind::StandbyEnter | Kind::StandbyExit => {
                let text = match k {
                    Kind::Sleep => "entering sleep",
                    Kind::Wake => "resumed from sleep",
                    Kind::StandbyEnter => "entering modern standby",
                    _ => "leaving modern standby",
                };
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Info,
                    tag: "power",
                    key: text.into(),
                    text: text.into(),
                });
            }
            Kind::DriverInstall => {
                let d = classify::driver_install(e);
                // One inf installed on several devices / logged twice: list it once.
                if a.changes.iter().rev().take(30).any(|c| {
                    c.what == "driver"
                        && c.text == d
                        && t.duration_since(c.time) < SignedDuration::from_secs(1800)
                }) {
                    continue;
                }
                a.changes.push(Change {
                    time: t,
                    what: "driver",
                    text: d.clone(),
                });
                a.notables.push(Notable {
                    time: t,
                    severity: Severity::Note,
                    tag: "driver install",
                    key: d.clone(),
                    text: format!("driver installed/updated: {d}"),
                });
            }
            Kind::UpdateOk | Kind::UpdateFail => {
                let title = classify::update_title(e);
                if classify::is_routine_update(&title) {
                    a.routine_updates += 1;
                    continue;
                }
                if k == Kind::UpdateFail {
                    let code = e.get_any(&["errorCode", "ErrorCode"]).unwrap_or("");
                    bump(&mut a.update_failures, title.clone(), t, Some(code.into()));
                    continue;
                }
                let store = classify::is_store_app(&title);
                if store {
                    a.store_updates += 1;
                }
                a.changes.push(Change {
                    time: t,
                    what: if store { "store app" } else { "update" },
                    text: title.clone(),
                });
                if !store {
                    a.notables.push(Notable {
                        time: t,
                        severity: Severity::Note,
                        tag: "update",
                        key: title.clone(),
                        text: format!("update installed: {title}"),
                    });
                }
            }
            Kind::Msi => {
                if let Some((installed, name)) = classify::msi(e) {
                    // 1033 and 11707 describe the same install: skip the duplicate.
                    let what = if installed {
                        "program"
                    } else {
                        "program removed"
                    };
                    if a.changes.iter().rev().take(8).any(|c| {
                        c.what == what
                            && c.time.duration_since(t).abs() < SignedDuration::from_secs(120)
                            && (c.text.starts_with(&name) || name.starts_with(&c.text))
                    }) {
                        continue;
                    }
                    a.changes.push(Change {
                        time: t,
                        what,
                        text: name.clone(),
                    });
                    a.notables.push(Notable {
                        time: t,
                        severity: Severity::Note,
                        tag: "program",
                        key: name.clone(),
                        text: format!(
                            "{} {name}",
                            if installed {
                                "program installed:"
                            } else {
                                "program removed:"
                            }
                        ),
                    });
                }
            }
            Kind::Servicing => {
                *a.servicing_days.entry(day(t)).or_default() += 1;
            }
            _ => {}
        }
    }
    // Windows build changes between boots.
    let mut prev_build: Option<&str> = None;
    for s in &a.sessions {
        if let (Some(b), Some(boot)) = (s.build.as_deref(), s.boot) {
            if let Some(p) = prev_build
                && p != b
            {
                let major = |x: &str| x.split('.').next().unwrap_or("").to_string();
                a.changes.push(Change {
                    time: boot,
                    what: if major(p) != major(b) {
                        "windows upgrade"
                    } else {
                        "windows build"
                    },
                    text: format!("Windows build {p} -> {b}"),
                });
                a.notables.push(Notable {
                    time: boot,
                    severity: Severity::Note,
                    tag: "update",
                    key: b.to_string(),
                    text: format!("booted a new Windows build {p} -> {b}"),
                });
            }
            prev_build = Some(b);
        }
    }
    a.changes.sort_by_key(|c| c.time);
    a.notables.sort_by_key(|n| n.time);

    // ---- crash catalogue ---------------------------------------------------------------
    for s in a.sessions.iter().filter(|s| s.end_kind.is_crash()) {
        let time = s.end.or(s.next_boot).or(s.boot);
        let Some(time) = time else { continue };
        a.crashes.push(SysCrash {
            time,
            kind: s.end_kind,
            code: s.bugcheck_code,
            detail: s.detail.clone(),
            dump: s.dump.clone(),
            uptime_s: s.uptime().map(|d| d.as_secs()),
            state: s.state_at_end,
            boot: s.boot,
            next_boot: s.next_boot,
            before: Vec::new(),
            under_load: None,
            after_wake: false,
        });
    }
    // BugCheck 1001 not tied to any session end (e.g. the boot marker was lost).
    let used: BTreeSet<Timestamp> = a.crashes.iter().filter_map(|c| c.next_boot).collect();
    for e in ev.iter().filter(|e| e.kind == Some(Kind::BugCheck)) {
        let Some(b) = classify::bugcheck_from_1001(e) else {
            continue;
        };
        let tied = used.iter().any(|nb| {
            e.time >= sub(*nb, SignedDuration::from_secs(120))
                && e.time <= add(*nb, SignedDuration::from_secs(3 * 3600))
        });
        if tied {
            continue;
        }
        a.crashes.push(SysCrash {
            time: e.time,
            kind: EndKind::Bsod,
            code: Some(b.code),
            detail: format!(
                "BugCheck 1001 {} (logged after the reboot; not matched to a boot session)",
                classify::code_name(b.code)
            ),
            dump: b.dump.clone(),
            uptime_s: None,
            state: None,
            boot: None,
            next_boot: None,
            before: Vec::new(),
            under_load: None,
            after_wake: false,
        });
    }
    a.crashes.sort_by_key(|c| c.time);
    for c in &mut a.crashes {
        *a.crashes_per_day.entry(day(c.time)).or_default() += 1;
        let lo = sub(c.time, BEFORE_CRASH);
        let hi = add(c.time, SignedDuration::from_secs(30));
        let lo_i = a.notables.partition_point(|n| n.time < lo);
        let hi_i = a.notables.partition_point(|n| n.time <= hi);
        let window = a.notables.get(lo_i..hi_i.max(lo_i)).unwrap_or(&[]);
        // Collapse repeats: (tag, key) → count, last text.
        let mut agg: Vec<(&'static str, String, u32, Timestamp, String)> = Vec::new();
        for n in window {
            match agg
                .iter_mut()
                .find(|(tag, key, ..)| *tag == n.tag && *key == n.key)
            {
                Some(x) => {
                    x.2 += 1;
                    x.3 = n.time;
                }
                None => agg.push((n.tag, n.key.clone(), 1, n.time, n.text.clone())),
            }
        }
        let total = agg.len();
        // Keep the newest lines when there are too many.
        let skip = total.saturating_sub(MAX_BEFORE_LINES);
        for (_, _, cnt, t, text) in agg.into_iter().skip(skip) {
            let ago = c.time.duration_since(t);
            c.before.push(format!(
                "{} ({} before){}: {}",
                t.strftime("%H:%M:%S"),
                if ago.is_negative() {
                    "0s".into()
                } else {
                    fmt_dur(ago)
                },
                if cnt > 1 {
                    format!(" x{cnt}")
                } else {
                    String::new()
                },
                text
            ));
        }
        if skip > 0 {
            c.before
                .insert(0, format!("({skip} older kinds of events not shown)"));
        }
        let load_lo = sub(c.time, LOAD_WINDOW);
        let load: Vec<&Notable> = window
            .iter()
            .filter(|n| {
                n.time >= load_lo
                    && matches!(n.tag, "GPU" | "LiveKernelEvent" | "app crash" | "app hang")
            })
            .collect();
        if let Some(n) = load.last() {
            c.under_load = Some(n.text.clone());
        }
        let wake_lo = sub(c.time, WAKE_WINDOW);
        c.after_wake = window
            .iter()
            .any(|n| n.time >= wake_lo && n.tag == "power" && n.key.starts_with("resumed"));
    }

    // ---- onset -------------------------------------------------------------------------
    if let Some(first) = a.crashes.first() {
        let logs_start = l.oldest.unwrap_or(first.time);
        let lead = first.time.duration_since(logs_start);
        if lead < SignedDuration::from_hours(48) {
            a.onset = Some(format!(
                "The first crash in the logs ({}) is within {} of the oldest event ({}): \
                 crashes were probably already happening before the logs begin, so the \
                 onset cannot be dated from these logs.",
                ts(first.time),
                fmt_dur(lead.max(SignedDuration::ZERO)),
                ts(logs_start)
            ));
        } else {
            let lo = sub(
                first.time,
                SignedDuration::from_hours(24 * ONSET_LOOKBACK_DAYS),
            );
            let mut near: Vec<&Change> = a
                .changes
                .iter()
                .filter(|c| c.time >= lo && c.time <= first.time && c.what != "store app")
                .collect();
            near.sort_by_key(|c| std::cmp::Reverse(c.time));
            a.onset = Some(format!(
                "First crash in the logs: {} ({} after the oldest event, {}); {} change(s) \
                 in the {ONSET_LOOKBACK_DAYS} days before it.",
                ts(first.time),
                fmt_dur(lead),
                ts(logs_start),
                near.len()
            ));
            for c in near.iter().take(20) {
                a.onset_changes.push(format!(
                    "{} ({} before): {} {}",
                    ts(c.time),
                    fmt_dur(first.time.duration_since(c.time)),
                    c.what,
                    c.text
                ));
            }
        }
    }
    a
}

pub fn storage_meaning(provider: &str, id: u32) -> &'static str {
    let p = provider.to_ascii_lowercase();
    if p == "disk" {
        return match id {
            7 => "bad block",
            11 => "controller error",
            51 => "error during a paging operation",
            52 => "imminent failure predicted (SMART)",
            153 => "IO retried",
            154 => "IO failed: hardware error",
            157 => "disk surprise-removed",
            _ => "disk error",
        };
    }
    if p.contains("ntfs") {
        return match id {
            55 => "file system corruption",
            98 => "volume needs repair",
            130 => "file system repaired",
            137 => "transaction resource manager error",
            140 => "flush failed: data may be lost (IO error)",
            50 => "delayed write lost",
            _ => "NTFS warning/error",
        };
    }
    match id {
        129 => "reset to device issued (device stopped responding)",
        153 => "IO timed out and was retried",
        11 => "controller error",
        9 => "device timeout",
        _ => "storage driver warning/error",
    }
}

pub fn volmgr_meaning(id: u32) -> &'static str {
    match id {
        45 => "dump file too small / dump disabled",
        46 => "crash dump initialisation failed",
        49 => "page file too small for a dump",
        161 => "dump file creation failed",
        _ => "dump configuration problem",
    }
}

// =============================================================================================
// Findings
// =============================================================================================

pub fn findings(a: &Analysis, l: &Loaded, days: Option<u32>) -> Vec<Finding> {
    let mut f = Vec::new();
    let span_days = match (l.oldest, l.newest) {
        (Some(o), Some(n)) => (n.duration_since(o).as_secs() as f64 / 86400.0).max(0.0),
        _ => 0.0,
    };
    let days_txt = if span_days >= 1.0 {
        format!("{span_days:.0} days")
    } else {
        format!("{:.0} hours", span_days * 24.0)
    };

    // Sessions summary.
    let mut ends: BTreeMap<EndKind, usize> = BTreeMap::new();
    for s in &a.sessions {
        *ends.entry(s.end_kind).or_default() += 1;
    }
    let by_updates = a
        .sessions
        .iter()
        .filter(|s| s.shutdown.as_ref().is_some_and(|x| x.by_updates()))
        .count();
    if !a.sessions.is_empty() {
        let mut fi = Finding::new(
            Severity::Info,
            format!(
                "{} boot sessions in {days_txt} of event logs{}",
                a.sessions.len(),
                days.map(|d| format!(" (collection window {d} days)"))
                    .unwrap_or_default()
            ),
        );
        let parts: Vec<String> = ends
            .iter()
            .map(|(k, n)| format!("{n} {}", k.label()))
            .collect();
        fi = fi.detail(parts.join(", "));
        if by_updates > 0 {
            fi = fi.detail(format!(
                "{by_updates} restart(s)/shutdown(s) started by Windows Update"
            ));
        }
        f.push(fi);
    }

    // System crashes.
    let n = a.crashes.len();
    let count = |k: EndKind| a.crashes.iter().filter(|c| c.kind == k).count();
    let (bsod, hard, pb, unexp) = (
        count(EndKind::Bsod),
        count(EndKind::HardReset),
        count(EndKind::PowerButton),
        count(EndKind::Unexpected),
    );
    if n > 0 {
        let sev = if n >= 2 {
            Severity::Bad
        } else {
            Severity::Warn
        };
        let mut fi = Finding::new(
            sev,
            format!(
                "{n} system crash(es)/unexpected shutdown(s) in {days_txt}: {bsod} BSOD, {hard} hard reset (Kernel-Power 41, bugcheck 0), {pb} forced power-off, {unexp} unexpected without detail"
            ),
        )
        .score(6);
        if let (Some(fc), Some(lc)) = (a.crashes.first(), a.crashes.last()) {
            fi = fi.detail(format!("first {}, last {}", ts(fc.time), ts(lc.time)));
        }
        if let Some((d, m)) = a.crashes_per_day.iter().max_by_key(|(_, v)| **v) {
            fi = fi.detail(format!(
                "{} day(s) with crashes, up to {m} on {d}",
                a.crashes_per_day.len()
            ));
        }
        let short: Vec<&SysCrash> = a
            .crashes
            .iter()
            .filter(|c| c.uptime_s.is_some_and(|u| u < 300))
            .collect();
        if !short.is_empty() {
            fi = fi.detail(format!("{} within 5 minutes of booting", short.len()));
        }
        f.push(fi);
    }
    if hard + pb > 0 && hard + pb >= bsod {
        let sev = if hard + pb >= 2 {
            Severity::Bad
        } else {
            Severity::Warn
        };
        let mut fi = Finding::new(
            sev,
            format!(
                "{} of {n} crashes were hard resets with NO bugcheck (Kernel-Power 41, BugcheckCode 0){}",
                hard + pb,
                if pb > 0 {
                    format!(", {pb} ended with the power button held")
                } else {
                    String::new()
                }
            ),
        )
        .score(if hard + pb >= 2 { 8 } else { 6 })
        .detail(
            "no BSOD and no dump: the PC lost power or reset itself (or hung and was switched off)",
        )
        .detail(
            "typical causes: PSU or power delivery, unstable RAM overclock (EXPO/XMP), CPU undervolt/PBO/Curve Optimizer, overheating CPU/VRM, or a total hang",
        );
        let sleep = a
            .crashes
            .iter()
            .filter(|c| matches!(c.kind, EndKind::HardReset | EndKind::PowerButton))
            .filter(|c| {
                c.state
                    .is_some_and(|s| s.contains("sleep") || s.contains("standby"))
            })
            .count();
        if sleep > 0 {
            fi = fi.detail(format!("{sleep} of them during sleep/standby transitions"));
        }
        f.push(fi);
    }
    // BSOD codes.
    let mut codes: BTreeMap<u32, usize> = BTreeMap::new();
    for c in &a.crashes {
        if let Some(code) = c.code {
            *codes.entry(code).or_default() += 1;
        }
    }
    if !codes.is_empty() {
        let mut v: Vec<(u32, usize)> = codes.iter().map(|(k, v)| (*k, *v)).collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        let list: Vec<String> = v
            .iter()
            .map(|(c, k)| format!("{} x{k}", classify::code_name(*c)))
            .collect();
        let total: usize = v.iter().map(|x| x.1).sum();
        let mut fi = Finding::new(
            if total >= 2 {
                Severity::Bad
            } else {
                Severity::Warn
            },
            format!("BSOD stop codes in the event log: {}", list.join(", ")),
        )
        .score(if v.len() >= 3 { 8 } else { 7 });
        for (c, _) in v.iter().take(4) {
            if let Some(h) = classify::code_hint(*c) {
                fi = fi.detail(format!("{}: {h}", classify::hex_code(*c)));
            }
        }
        if v.len() >= 3 {
            fi = fi.detail(
                "several different stop codes: random corruption points at RAM/EXPO/CPU instability more than one bad driver",
            );
        }
        let nodump = a
            .crashes
            .iter()
            .filter(|c| c.kind == EndKind::Bsod && c.dump.is_none())
            .count();
        if nodump > 0 {
            fi = fi.detail(format!("{nodump} BSOD(s) without a dump path in the log"));
        }
        f.push(fi);
    }
    // Sleep / wake / load patterns.
    if n > 0 {
        let sleep = a
            .crashes
            .iter()
            .filter(|c| {
                c.state
                    .is_some_and(|s| s.contains("sleep") || s.contains("standby"))
            })
            .count();
        let wake = a.crashes.iter().filter(|c| c.after_wake).count();
        if sleep + wake >= 2 || (sleep + wake >= 1 && n <= 2) {
            f.push(
                Finding::new(
                    Severity::Warn,
                    format!(
                        "{} of {n} crashes during sleep/standby and {wake} within 5 minutes after waking",
                        sleep
                    ),
                )
                .score(5)
                .detail("power-state transitions: chipset/GPU/USB/network driver, BIOS, or RAM/CPU instability at low-power states (try disabling sleep / fast startup to compare)"),
            );
        }
        let load = a.crashes.iter().filter(|c| c.under_load.is_some()).count();
        if load > 0 {
            let mut fi = Finding::new(
                Severity::Note,
                format!(
                    "{load} of {n} crashes had an app crash, GPU reset or LiveKernelEvent in the 10 minutes before (load/gaming?)"
                ),
            )
            .score(3);
            for c in a.crashes.iter().filter(|c| c.under_load.is_some()).take(3) {
                fi = fi.detail(format!(
                    "{}: {}",
                    ts(c.time),
                    c.under_load.as_deref().unwrap_or("")
                ));
            }
            f.push(fi);
        }
        let shutdown = a
            .crashes
            .iter()
            .filter(|c| c.state == Some("shutting down"))
            .count();
        if shutdown > 0 {
            f.push(
                Finding::new(
                    Severity::Note,
                    format!("{shutdown} crash(es) after a shutdown/restart had already started (hang while shutting down)"),
                )
                .score(3),
            );
        }
        let boot_loop = a
            .crashes
            .iter()
            .filter(|c| c.uptime_s.is_some_and(|u| u < 180))
            .count();
        if boot_loop >= 2 {
            f.push(
                Finding::new(
                    Severity::Warn,
                    format!("{boot_loop} crashes less than 3 minutes after boot (boot-time crashes)"),
                )
                .score(5)
                .detail("crashes this early: a driver loaded at boot, storage, or memory training/instability right after POST"),
            );
        }
    }
    // Onset.
    if let Some(o) = &a.onset {
        let mut fi = Finding::new(Severity::Note, o.clone()).score(if a.onset_changes.is_empty() {
            1
        } else {
            4
        });
        for c in a.onset_changes.iter().take(6) {
            fi = fi.detail(c.clone());
        }
        if a.onset_changes.is_empty() && !o.contains("before the logs") {
            fi = fi.detail("no driver/update/program change in the days before");
        }
        f.push(fi);
    }

    // WHEA.
    if a.whea_total > 0 {
        let fatal = a.whea_fatal;
        let corrected = a.whea_total - fatal;
        let total_all: u64 = l
            .counts
            .iter()
            .filter(|((p, _, _), _)| p.eq_ignore_ascii_case("Microsoft-Windows-WHEA-Logger"))
            .map(|(_, s)| s.count)
            .sum::<u64>()
            .max(a.whea_total);
        let top = sorted_groups(&a.whea);
        let (sev, score) = if fatal > 0 {
            (Severity::Bad, 9)
        } else if corrected >= 10 {
            (Severity::Warn, 7)
        } else {
            (Severity::Warn, 5)
        };
        let mut fi = Finding::new(
            sev,
            format!(
                "WHEA hardware errors: {total_all} event(s), {fatal} fatal, {corrected} corrected"
            ),
        )
        .score(score);
        for g in top.iter().take(4) {
            fi = fi.detail(format!(
                "x{} {} ({} .. {})",
                g.count,
                g.key,
                day(g.first),
                day(g.last)
            ));
        }
        // Pattern hints.
        let c19 = a.whea_by_id.get(&19).copied().unwrap_or(0);
        let bus = a
            .whea_classes
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().contains("bus"))
            .map(|(_, v)| *v)
            .sum::<u64>();
        let cache = a
            .whea_classes
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().contains("cache"))
            .map(|(_, v)| *v)
            .sum::<u64>();
        let apic0 = a.whea_apics.get("0").copied().unwrap_or(0);
        if c19 > 0 && bus * 2 >= c19 {
            fi = fi.detail(format!(
                "corrected machine checks mostly Bus/Interconnect{}: on AMD Ryzen this is the Infinity Fabric / memory controller (FCLK, UCLK, VSOC) - typical of EXPO or FCLK set too high; test with EXPO off / lower FCLK",
                if apic0 * 2 >= c19 { " on APIC 0" } else { "" }
            ));
        } else if cache > 0 && a.whea_apics.len() >= 2 {
            fi = fi.detail(format!(
                "cache-hierarchy errors on {} different cores: CPU core instability (PBO/Curve Optimizer/undervolt, or a degrading CPU)",
                a.whea_apics.len()
            ));
        } else if cache > 0 {
            fi = fi.detail("cache-hierarchy errors on one core: that core is unstable (Curve Optimizer per-core offset, or a degrading CPU)");
        }
        if a.whea_by_id.get(&47).copied().unwrap_or(0) > 0 {
            fi = fi.detail(
                "WHEA 47 = corrected memory errors: RAM or its settings (EXPO timings/voltage)",
            );
        }
        if a.whea_by_id.get(&17).copied().unwrap_or(0) > 0 {
            fi = fi.detail("WHEA 17 = corrected PCIe errors: the named device/slot (GPU/NVMe riser, PCIe Gen setting, ASPM)");
        }
        f.push(fi);
    }

    // GPU.
    let tdr: u64 = a.tdr.values().map(|g| g.count).sum();
    let lke: u64 = a.lke.values().map(|g| g.count).sum();
    if tdr + lke > 0 {
        let mut fi = Finding::new(
            if tdr + lke >= 3 {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!(
                "GPU problems: {tdr} driver reset/error event(s) (TDR), {lke} LiveKernelEvent(s)"
            ),
        )
        .score(if tdr + lke >= 3 { 5 } else { 2 });
        for g in sorted_groups(&a.tdr)
            .iter()
            .chain(sorted_groups(&a.lke).iter())
            .take(4)
        {
            fi = fi.detail(format!("x{} {} (last {})", g.count, g.key, ts(g.last)));
        }
        f.push(fi);
    }

    // App crashes.
    let app_total: u64 = a.app_crashes.values().map(|g| g.count).sum();
    if app_total > 0 {
        let apps: BTreeSet<String> = a
            .app_crashes
            .keys()
            .map(|k| k.split(" | ").next().unwrap_or("").to_ascii_lowercase())
            .collect();
        let av_apps: BTreeSet<String> = a
            .app_crashes
            .values()
            .filter(|g| g.extra.iter().any(|x| x.eq_ignore_ascii_case("0xc0000005")))
            .map(|g| g.key.split(" | ").next().unwrap_or("").to_ascii_lowercase())
            .collect();
        let widespread = av_apps.len() >= 4;
        let mut fi = Finding::new(
            if widespread {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!(
                "{app_total} application crash(es) in {} different program(s){}",
                apps.len(),
                if widespread {
                    format!(
                        "; access violations (0xc0000005) in {} unrelated programs",
                        av_apps.len()
                    )
                } else {
                    String::new()
                }
            ),
        )
        .score(if widespread { 5 } else { 1 });
        if widespread {
            fi = fi.detail("many unrelated programs crashing with memory access violations points at system-level memory instability (RAM/EXPO, CPU undervolt) rather than at the programs");
        }
        for g in sorted_groups(&a.app_crashes).iter().take(4) {
            fi = fi.detail(format!(
                "x{} {} {}",
                g.count,
                g.key,
                g.extra.iter().cloned().collect::<Vec<_>>().join(",")
            ));
        }
        f.push(fi);
    }

    // Storage.
    let st: u64 = a.storage.values().map(|g| g.count).sum();
    if st > 0 {
        let serious = a.storage.keys().any(|k| {
            let l = k.to_ascii_lowercase();
            l.starts_with("disk 7")
                || l.starts_with("disk 51")
                || l.starts_with("disk 154")
                || l.contains(" 129")
                || l.contains("ntfs 55")
                || l.contains("ntfs 140")
        });
        let mut fi = Finding::new(
            if serious {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!("{st} disk/storage/file-system error event(s)"),
        )
        .score(if serious { 6 } else { 2 });
        for g in sorted_groups(&a.storage).iter().take(5) {
            fi = fi.detail(format!("x{} {} (last {})", g.count, g.key, ts(g.last)));
        }
        if serious {
            fi = fi.detail("check SMART, cables/slot, SSD firmware; paging errors and controller resets can crash Windows (0x7A, 0xF4, 0xEF, hard hangs)");
        }
        f.push(fi);
    }
    // Dumps.
    if !a.dump_problems.is_empty() {
        let mut fi = Finding::new(
            Severity::Warn,
            "Crash dump problems logged (volmgr): BSODs may leave no dump".to_string(),
        )
        .score(3);
        for g in sorted_groups(&a.dump_problems) {
            fi = fi.detail(format!("x{} {} (last {})", g.count, g.key, ts(g.last)));
        }
        fi = fi.detail("check the page file (system-managed on C:), CrashControl settings and free space on C:");
        f.push(fi);
    }
    // Services.
    let svc_crash: Vec<&Group> = sorted_groups(&a.services)
        .into_iter()
        .filter(|g| g.key.contains(" 7031 ") || g.key.contains(" 7034 "))
        .collect();
    if !svc_crash.is_empty() {
        let total: u64 = svc_crash.iter().map(|g| g.count).sum();
        let mut fi = Finding::new(
            Severity::Note,
            format!(
                "{total} service crash(es) (SCM 7031/7034) in {} service(s)",
                svc_crash.len()
            ),
        )
        .score(1);
        for g in svc_crash.iter().take(5) {
            fi = fi.detail(format!("x{} {}", g.count, g.key));
        }
        f.push(fi);
    }
    if !a.pnp_fail.is_empty() {
        let total: u64 = a.pnp_fail.values().map(|g| g.count).sum();
        let mut fi = Finding::new(
            Severity::Note,
            format!("{total} driver/device start failure(s) (Kernel-PnP 219/411)"),
        )
        .score(1);
        for g in sorted_groups(&a.pnp_fail).iter().take(5) {
            fi = fi.detail(format!(
                "x{} {} {}",
                g.count,
                g.key,
                g.extra.iter().cloned().collect::<Vec<_>>().join(",")
            ));
        }
        f.push(fi);
    }
    // Thermal / throttle.
    for g in sorted_groups(&a.thermal) {
        let throttle = g.key.contains("Processor-Power");
        f.push(
            Finding::new(
                if throttle {
                    Severity::Note
                } else {
                    Severity::Warn
                },
                format!(
                    "x{} {} ({} .. {})",
                    g.count,
                    g.key,
                    day(g.first),
                    day(g.last)
                ),
            )
            .score(if throttle { 2 } else { 4 })
            .detail(if throttle {
                "firmware limited the CPU clock: thermal or power (PPT/TDC/EDC, VRM) limit reached"
            } else {
                "thermal event: check cooling, fans, dust, paste, case airflow"
            }),
        );
    }
    if let Some(g) = a.resource.values().next() {
        f.push(
            Finding::new(
                Severity::Warn,
                format!("Low virtual memory x{} (Resource-Exhaustion 2004)", g.count),
            )
            .score(4)
            .detail(format!(
                "top processes: {}",
                g.extra.iter().cloned().collect::<Vec<_>>().join(", ")
            ))
            .detail("a memory leak or a too-small page file; can lead to app and system crashes"),
        );
    }
    for g in a.memdiag.values() {
        let bad = g.key.contains("ERRORS");
        f.push(
            Finding::new(
                if bad { Severity::Bad } else { Severity::Info },
                format!("{} (x{}, last {})", g.key, g.count, ts(g.last)),
            )
            .score(if bad { 9 } else { 0 }),
        );
    }
    if !a.time_jumps.is_empty() {
        let big = a.time_jumps.iter().filter(|j| j.2.abs() > 86400).count();
        let mut fi = Finding::new(
            if big > 0 {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!(
                "System clock jumped by more than 10 minutes {} time(s){}",
                a.time_jumps.len(),
                if big > 0 {
                    format!(", {big} by more than a day (CMOS/RTC battery or BIOS reset?)")
                } else {
                    String::new()
                }
            ),
        )
        .score(if big > 0 { 3 } else { 1 });
        for (t, r, j) in a.time_jumps.iter().take(4) {
            fi = fi.detail(format!(
                "{}: {} {} ({r})",
                ts(*t),
                if *j < 0 { "back" } else { "forward" },
                fmt_dur(SignedDuration::from_secs(j.abs()))
            ));
        }
        f.push(fi);
    }
    // Changes summary.
    let drivers = a.changes.iter().filter(|c| c.what == "driver").count();
    let updates = a.changes.iter().filter(|c| c.what == "update").count();
    let progs = a
        .changes
        .iter()
        .filter(|c| c.what.starts_with("program"))
        .count();
    let builds: Vec<&Change> = a
        .changes
        .iter()
        .filter(|c| c.what.starts_with("windows"))
        .collect();
    if drivers + updates + progs + builds.len() > 0 || a.store_updates > 0 {
        let mut fi = Finding::new(
            Severity::Info,
            format!(
                "Changes in the logs: {drivers} driver install(s), {updates} Windows update(s), {} Store app update(s), {progs} program install/removal(s), {} Windows build change(s)",
                a.store_updates,
                builds.len()
            ),
        );
        for b in builds.iter().take(3) {
            fi = fi.detail(format!("{}: {}", ts(b.time), b.text));
        }
        if !a.update_failures.is_empty() {
            fi = fi.detail(format!(
                "{} update(s) failed to install",
                a.update_failures.len()
            ));
        }
        f.push(fi);
    }
    f
}

// =============================================================================================
// Timeline
// =============================================================================================

pub fn timeline(a: &Analysis) -> Vec<TimelineEvent> {
    let mut out: Vec<(u8, TimelineEvent)> = Vec::new();
    // Crashes: always.
    for c in &a.crashes {
        let kind = match c.kind {
            EndKind::Bsod => "BSOD",
            EndKind::HardReset => "hard reset",
            EndKind::PowerButton => "forced off",
            _ => "unexpected shutdown",
        };
        let mut text = c.detail.clone();
        if let Some(u) = c.uptime_s {
            text.push_str(&format!(
                " (uptime {})",
                fmt_dur(SignedDuration::from_secs(u))
            ));
        }
        out.push((
            0,
            TimelineEvent::new(
                c.time,
                Severity::Bad,
                kind,
                format!("last sign of life before: {text}"),
            ),
        ));
    }
    // Clean session ends (only when not too many).
    let clean: Vec<&Session> = a
        .sessions
        .iter()
        .filter(|s| matches!(s.end_kind, EndKind::Shutdown | EndKind::Restart))
        .collect();
    if clean.len() <= 120 {
        for s in clean {
            if let Some(t) = s.end {
                out.push((
                    3,
                    TimelineEvent::new(t, Severity::Info, s.end_kind.label(), s.detail.clone()),
                ));
            }
        }
    }
    // Notables, aggregated per hour and (tag, key).
    // Changes (drivers/updates/programs) are merged per hour into one row listing a few names.
    type Agg = BTreeMap<(i64, &'static str, String), (Timestamp, Severity, Vec<String>, u32)>;
    let mut agg: Agg = BTreeMap::new();
    for n in &a.notables {
        if n.tag == "power" || n.tag == "PnP" {
            continue;
        }
        if n.tag == "service" && n.severity < Severity::Note {
            continue;
        }
        let change = matches!(n.tag, "driver install" | "update" | "program");
        let hour = n.time.as_second().div_euclid(3600);
        let key = if change { String::new() } else { n.key.clone() };
        let e = agg
            .entry((hour, n.tag, key))
            .or_insert((n.time, n.severity, Vec::new(), 0));
        e.3 += 1;
        e.1 = e.1.max(n.severity);
        if e.2.len() < if change { 4 } else { 1 } {
            e.2.push(n.text.clone());
        }
    }
    for ((_, tag, key), (t, sev, texts, cnt)) in agg {
        let prio = match tag {
            "WHEA" | "GPU" | "LiveKernelEvent" | "storage" | "thermal" | "memory" | "clock" => 1,
            "driver install" | "update" | "program" => 2,
            _ => 4,
        };
        let text = if key.is_empty() && cnt > 1 {
            let more = cnt as usize - texts.len();
            format!(
                "{cnt} in this hour: {}{}",
                texts.join("; "),
                if more > 0 {
                    format!("; +{more} more")
                } else {
                    String::new()
                }
            )
        } else if cnt > 1 {
            format!("{} (x{cnt} in this hour)", texts.join("; "))
        } else {
            texts.join("; ")
        };
        out.push((prio, TimelineEvent::new(t, sev, tag, text)));
    }
    if out.len() > MAX_TIMELINE {
        // Drop the lowest priority (highest number) first, oldest first within a priority.
        out.sort_by(|x, y| x.0.cmp(&y.0).then(y.1.time.cmp(&x.1.time)));
        out.truncate(MAX_TIMELINE);
    }
    let mut v: Vec<TimelineEvent> = out.into_iter().map(|(_, e)| e).collect();
    v.sort_by_key(|e| e.time);
    v
}

/// Count of every (provider, id) at level Critical/Error, for the "top errors" table.
pub struct TopError {
    pub provider: String,
    pub id: u32,
    pub level: u8,
    pub count: u64,
    pub first: Option<Timestamp>,
    pub last: Option<Timestamp>,
}

pub fn top_errors(l: &Loaded, max: usize) -> Vec<TopError> {
    let mut m: HashMap<(String, u32), TopError> = HashMap::new();
    for ((p, id, level), s) in &l.counts {
        if *level == 0 || *level > 2 {
            continue;
        }
        let e = m.entry((p.to_string(), *id)).or_insert(TopError {
            provider: p.to_string(),
            id: *id,
            level: *level,
            count: 0,
            first: None,
            last: None,
        });
        e.count += s.count;
        e.level = e.level.min(*level);
        e.first = match (e.first, s.first) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        e.last = match (e.last, s.last) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    let mut v: Vec<TopError> = m.into_values().collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.provider.cmp(&b.provider)));
    v.truncate(max);
    v
}

/// Known meaning of a (provider, id) for the top-errors table.
pub fn meaning(provider: &str, id: u32) -> &'static str {
    let p = provider.to_ascii_lowercase();
    match (p.as_str(), id) {
        ("microsoft-windows-distributedcom", 10016 | 10010 | 10005) => {
            "DCOM permission/timeout: harmless noise"
        }
        ("microsoft-windows-kernel-power", 41) => "unexpected reboot",
        ("eventlog", 6008) => "previous shutdown was unexpected",
        ("microsoft-windows-wer-systemerrorreporting", 1001) | ("bugcheck", 1001) => {
            "BSOD (bugcheck)"
        }
        ("application error", 1000) => "application crash",
        ("application hang", 1002) => "application hang",
        (".net runtime", 1026) => ".NET application crash",
        ("display", 4101) => "GPU driver reset (TDR)",
        ("volmgr", _) => volmgr_meaning(id),
        ("service control manager", _) => classify::scm_meaning(id),
        ("microsoft-windows-whea-logger", _) => classify::whea_id_meaning(id),
        ("microsoft-windows-kernel-pnp", 219) => "driver failed to load",
        ("microsoft-windows-windowsupdateclient", 20) => "update failed",
        ("disk", _) | ("ntfs", _) | ("microsoft-windows-ntfs", _) => storage_meaning(provider, id),
        ("microsoft-windows-time-service", _) => "time sync problem",
        ("microsoft-windows-dns-client", _) => "DNS resolution problem (network)",
        ("netbt", _) | ("tcpip", _) => "network",
        ("schannel", _) => "TLS error: usually harmless",
        ("microsoft-windows-security-spp", _) => "licensing service: usually harmless",
        _ if classify::STORAGE_PROVIDERS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&p)) =>
        {
            storage_meaning(provider, id)
        }
        _ => "",
    }
}
