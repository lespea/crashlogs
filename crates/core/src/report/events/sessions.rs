//! Boot sessions: from each OS start to the next, with how the session ended.
//!
//! Boots are anchored on Kernel-General 12 (its `StartTime`); boots without one (log gaps)
//! fall back to EventLog 6005/6009 or Kernel-Boot 20/27 clusters. The end of session *i* is
//! read from two places:
//! - inside the session: Kernel-General 13 / EventLog 6006 (clean shutdown), User32 1074
//!   (who restarted or shut down and why), the last sleep / modern-standby transition;
//! - at the next boot: Kernel-Power 41 (with BugcheckCode, SleepInProgress,
//!   PowerButtonTimestamp), EventLog 6008, Kernel-Boot 20 (LastShutdownGood), and the
//!   BugCheck 1001 / WER BlueScreen written once the dump was processed.

use std::collections::BTreeSet;

use jiff::{SignedDuration, Timestamp};
use serde::Serialize;

use super::classify::{self, Bugcheck, Kind, Kp41, Shutdown1074};
use super::load::Ev;

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndKind {
    /// Still running when the logs were collected.
    Running,
    /// Clean shutdown (power off).
    Shutdown,
    /// Clean restart.
    Restart,
    /// Blue screen (bugcheck code known).
    Bsod,
    /// Kernel-Power 41 with BugcheckCode 0: power loss, hard reset, hard hang.
    HardReset,
    /// Kernel-Power 41 with the power button held.
    PowerButton,
    /// Dirty shutdown without more detail (6008 / LastShutdownGood=false only).
    Unexpected,
    /// No end evidence (log gap).
    Unknown,
}

impl EndKind {
    pub fn is_crash(self) -> bool {
        matches!(
            self,
            EndKind::Bsod | EndKind::HardReset | EndKind::PowerButton | EndKind::Unexpected
        )
    }
    pub fn label(self) -> &'static str {
        match self {
            EndKind::Running => "running at collection",
            EndKind::Shutdown => "clean shutdown",
            EndKind::Restart => "clean restart",
            EndKind::Bsod => "BSOD",
            EndKind::HardReset => "HARD RESET / power loss (no bugcheck)",
            EndKind::PowerButton => "forced off (power button held)",
            EndKind::Unexpected => "unexpected shutdown",
            EndKind::Unknown => "unknown (no end evidence)",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    /// `None` = began before the logs.
    pub boot: Option<Timestamp>,
    pub boot_source: &'static str,
    /// Windows build at this boot (Kernel-General 12), e.g. `26100.1234`.
    pub build: Option<String>,
    /// Kernel-Boot 27 BootType (0 cold, 1 fast startup, 2 resume from hibernation).
    pub boot_type: Option<u64>,
    /// Shutdown time (clean) or last sign of life (crash/unknown) or collection time.
    pub end: Option<Timestamp>,
    pub end_kind: EndKind,
    pub detail: String,
    #[serde(skip)]
    pub bugcheck: Option<Bugcheck>,
    pub bugcheck_code: Option<u32>,
    pub dump: Option<String>,
    #[serde(skip)]
    pub kp41: Option<Kp41>,
    #[serde(skip)]
    pub shutdown: Option<Shutdown1074>,
    /// Power state the session was in at its end: "sleep", "modern standby", "shutting down".
    pub state_at_end: Option<&'static str>,
    /// Next boot (where the end evidence was logged).
    pub next_boot: Option<Timestamp>,
}

impl Session {
    pub fn uptime(&self) -> Option<SignedDuration> {
        Some(self.end?.duration_since(self.boot?))
    }
}

const STARTUP_BEFORE: SignedDuration = SignedDuration::from_secs(90);
const STARTUP_AFTER: SignedDuration = SignedDuration::from_secs(15 * 60);
const BUGCHECK_AFTER: SignedDuration = SignedDuration::from_secs(3 * 3600);
const SAME_BOOT: SignedDuration = SignedDuration::from_secs(30);
const CLUSTER: SignedDuration = SignedDuration::from_secs(5 * 60);

struct Anchor {
    boot: Timestamp,
    source: &'static str,
    build: Option<String>,
}

fn is_kind(e: &Ev, k: Kind) -> bool {
    e.kind == Some(k)
}

/// `t + d`, saturating.
pub fn add(t: Timestamp, d: SignedDuration) -> Timestamp {
    t.checked_add(d).unwrap_or(if d.is_negative() {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

/// `t - d`, saturating.
pub fn sub(t: Timestamp, d: SignedDuration) -> Timestamp {
    add(t, -d)
}

/// Events with `lo <= time <= hi` (`events` sorted by time).
pub fn span(events: &[Ev], lo: Timestamp, hi: Timestamp) -> &[Ev] {
    let a = events.partition_point(|e| e.time < lo);
    let b = events.partition_point(|e| e.time <= hi);
    events.get(a..b.max(a)).unwrap_or(&[])
}

/// Reconstruct the sessions. `events` sorted by time; `times` = every event time, sorted;
/// `collected` = when the logs were collected (end of the last session).
pub fn sessions(events: &[Ev], times: &[Timestamp], collected: Option<Timestamp>) -> Vec<Session> {
    let anchors = anchors(events);
    let mut out = Vec::new();
    // Minidumps already attributed to a session (WER re-sends name them again later).
    let mut claimed = BTreeSet::new();
    let first_time = times.first().copied().or(events.first().map(|e| e.time));
    // A leading session (started before the logs) if anything happened before the first boot
    // or the first boot reports how the previous session ended.
    if let Some(a0) = anchors.first() {
        let before = first_time.is_some_and(|t| t < sub(a0.boot, STARTUP_BEFORE));
        let lead_evidence = events.iter().any(|e| {
            e.time >= sub(a0.boot, STARTUP_BEFORE)
                && e.time <= add(a0.boot, STARTUP_AFTER)
                && matches!(e.kind, Some(Kind::Kp41) | Some(Kind::Unexpected6008))
        });
        if before || lead_evidence {
            out.push(build_session(
                events,
                times,
                None,
                "before the logs",
                None,
                Some(a0.boot),
                anchors.get(1).map(|a| a.boot),
                collected,
                &mut claimed,
            ));
        }
    } else if !events.is_empty() || !times.is_empty() {
        out.push(build_session(
            events,
            times,
            None,
            "before the logs",
            None,
            None,
            None,
            collected,
            &mut claimed,
        ));
        return out;
    }
    for (i, a) in anchors.iter().enumerate() {
        let next = anchors.get(i + 1).map(|n| n.boot);
        let next2 = anchors.get(i + 2).map(|n| n.boot);
        out.push(build_session(
            events,
            times,
            Some(a.boot),
            a.source,
            a.build.clone(),
            next,
            next2,
            collected,
            &mut claimed,
        ));
    }
    out
}

fn anchors(events: &[Ev]) -> Vec<Anchor> {
    let mut v: Vec<Anchor> = Vec::new();
    for e in events.iter().filter(|e| is_kind(e, Kind::OsStart)) {
        let (start, build) = classify::os_start(e);
        let boot = start
            .filter(|s| *s <= e.time && *s >= sub(e.time, SignedDuration::from_secs(15 * 60)))
            .unwrap_or(e.time);
        if v.iter()
            .any(|a| a.boot.duration_since(boot).abs() < SAME_BOOT)
        {
            continue;
        }
        v.push(Anchor {
            boot,
            source: "Kernel-General 12",
            build,
        });
    }
    v.sort_by_key(|a| a.boot);
    // Boots without Kernel-General 12.
    let covered = |t: Timestamp, v: &[Anchor]| {
        v.iter()
            .any(|a| t >= sub(a.boot, STARTUP_BEFORE) && t <= add(a.boot, STARTUP_AFTER))
    };
    let mut extra: Vec<Anchor> = Vec::new();
    for e in events.iter() {
        let src = match (e.kind, e.id) {
            (Some(Kind::LogStart), _) => "EventLog 6005",
            (Some(Kind::OsVersion), _) => "EventLog 6009",
            (Some(Kind::BootInfo), 20 | 27) => "Kernel-Boot",
            _ => continue,
        };
        if covered(e.time, &v) {
            continue;
        }
        if let Some(last) = extra.last()
            && e.time.duration_since(last.boot) < CLUSTER
        {
            continue;
        }
        extra.push(Anchor {
            boot: e.time,
            source: src,
            build: None,
        });
    }
    v.extend(extra);
    v.sort_by_key(|a| a.boot);
    v
}

/// Minidump identity for de-duplication: the file name, case-insensitive.
fn dump_key(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

#[allow(clippy::too_many_arguments)]
fn build_session(
    events: &[Ev],
    times: &[Timestamp],
    boot: Option<Timestamp>,
    source: &'static str,
    build: Option<String>,
    next: Option<Timestamp>,
    next2: Option<Timestamp>,
    collected: Option<Timestamp>,
    claimed: &mut BTreeSet<String>,
) -> Session {
    let lo = boot.unwrap_or(Timestamp::MIN);
    let hi = next.unwrap_or(Timestamp::MAX);
    let in_session: Vec<&Ev> = span(events, lo, hi)
        .iter()
        .filter(|e| e.time < hi)
        .collect();

    let boot_type = boot.and_then(|b| {
        events
            .iter()
            .filter(|e| {
                e.time >= sub(b, STARTUP_BEFORE)
                    && e.time <= add(b, STARTUP_AFTER)
                    && is_kind(e, Kind::BootInfo)
                    && e.id == 27
            })
            .find_map(|e| e.get("BootType").and_then(classify::num))
    });

    // Evidence logged at the next boot.
    let (mut kp41, mut e6008, mut last_bad) = (None, false, false);
    let mut bugcheck: Option<Bugcheck> = None;
    if let Some(n) = next {
        let sw_hi = add(n, STARTUP_AFTER).min(next2.unwrap_or(Timestamp::MAX));
        for e in span(events, sub(n, STARTUP_BEFORE), sw_hi) {
            match e.kind {
                Some(Kind::Kp41) if kp41.is_none() => kp41 = Some(classify::kp41(e)),
                Some(Kind::Unexpected6008) => e6008 = true,
                Some(Kind::BootInfo)
                    if e.id == 20
                        && e.get("LastShutdownGood").is_some_and(|v| {
                            v.eq_ignore_ascii_case("false") || v.trim() == "0"
                        }) =>
                {
                    last_bad = true;
                }
                _ => {}
            }
        }
        let bc_hi = add(n, BUGCHECK_AFTER).min(next2.unwrap_or(Timestamp::MAX));
        for e in span(events, n, bc_hi) {
            match e.kind {
                Some(Kind::BugCheck) => {
                    if let Some(b) = classify::bugcheck_from_1001(e) {
                        bugcheck = Some(b);
                        break;
                    }
                }
                Some(Kind::Wer) if bugcheck.is_none() => {
                    let w = classify::wer_report(e);
                    // A re-sent report of an older crash (its minidump was already attributed
                    // to an earlier session, or its name dates it well before this boot) says
                    // nothing about this session.
                    let resend = w.attached_dump.as_deref().is_some_and(|d| {
                        claimed.contains(&dump_key(d))
                            || crate::analysis::minidump_name_time(d).is_some_and(|t| {
                                n.as_second().saturating_sub(t.as_second())
                                    > crate::analysis::WER_RESEND_SECS
                            })
                    });
                    if w.is("BlueScreen")
                        && !resend
                        && let Some(b) = classify::wer_bluescreen(&w)
                    {
                        bugcheck = Some(b);
                    }
                }
                _ => {}
            }
        }
        if let Some(d) = bugcheck.as_ref().and_then(|b| b.dump.as_deref()) {
            claimed.insert(dump_key(d));
        }
    }

    // Evidence inside the session.
    let last_of = |k: Kind| in_session.iter().rev().find(|e| is_kind(e, k)).copied();
    let shut13 = last_of(Kind::OsShutdown);
    let stop6006 = last_of(Kind::LogStop);
    let u1074 = last_of(Kind::UserShutdown);
    let shutdown = u1074.map(classify::shutdown_1074);
    let mut state_at_end = None;
    if let Some(p) = in_session.iter().rev().find(|e| {
        matches!(
            e.kind,
            Some(Kind::Sleep | Kind::Wake | Kind::StandbyEnter | Kind::StandbyExit)
        )
    }) {
        match p.kind {
            Some(Kind::Sleep) => state_at_end = Some("sleep"),
            Some(Kind::StandbyEnter) => state_at_end = Some("modern standby"),
            _ => {}
        }
    }

    // Last sign of life: the newest event of any kind before the next boot.
    let last_seen = {
        let upto = times.partition_point(|t| *t < hi);
        let t = upto.checked_sub(1).and_then(|i| times.get(i)).copied();
        let ev_t = in_session.last().map(|e| e.time);
        match (t, ev_t) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
        .filter(|t| *t >= lo)
    };
    let clean_time = shut13
        .map(|e| {
            e.get("StopTime")
                .and_then(|s| s.trim().parse::<Timestamp>().ok())
                .unwrap_or(e.time)
        })
        .or(stop6006.map(|e| e.time));

    let mut s = Session {
        boot,
        boot_source: source,
        build,
        boot_type,
        end: None,
        end_kind: EndKind::Unknown,
        detail: String::new(),
        bugcheck_code: None,
        dump: None,
        bugcheck: None,
        kp41: kp41.clone(),
        shutdown: shutdown.clone(),
        state_at_end,
        next_boot: next,
    };
    let kp_code = kp41.as_ref().and_then(|k| k.bugcheck).filter(|&c| c != 0);
    let mut notes: Vec<String> = Vec::new();
    if let Some(k) = &kp41 {
        if k.sleep_in_progress != 0 {
            notes.push(format!(
                "during sleep/resume (SleepInProgress={})",
                k.sleep_in_progress
            ));
            s.state_at_end = Some("sleep transition");
        }
        if k.standby {
            notes.push("in modern standby".into());
            s.state_at_end = Some("modern standby");
        }
    }
    if clean_time.is_some() && kp41.is_some() {
        notes.push("after shutdown/restart had begun (hang while shutting down?)".into());
        s.state_at_end = Some("shutting down");
    }
    if let Some(b) = &bugcheck {
        s.end_kind = EndKind::Bsod;
        s.bugcheck_code = Some(b.code);
        s.dump.clone_from(&b.dump);
        s.detail = format!("bugcheck {}", classify::code_name(b.code));
        if let Some(d) = &b.dump {
            s.detail.push_str(&format!(", dump {d}"));
        }
        s.bugcheck = Some(b.clone());
        s.end = last_seen;
    } else if let Some(c) = kp_code {
        s.end_kind = EndKind::Bsod;
        s.bugcheck_code = Some(c);
        s.detail = format!(
            "bugcheck {} (Kernel-Power 41 only: no BugCheck 1001, dump probably not written)",
            classify::code_name(c)
        );
        s.end = last_seen;
    } else if let Some(k) = &kp41 {
        if k.power_button || k.long_press {
            s.end_kind = EndKind::PowerButton;
            s.detail = "Kernel-Power 41, BugcheckCode 0, power button held: the PC was hung or \
                        was switched off by hand"
                .into();
        } else {
            s.end_kind = EndKind::HardReset;
            s.detail = "Kernel-Power 41, BugcheckCode 0: no BSOD - power loss, PSU/OC/EXPO \
                        instability, or a hard hang followed by a reset"
                .into();
        }
        s.end = last_seen;
    } else if e6008 || last_bad {
        s.end_kind = EndKind::Unexpected;
        s.detail = if e6008 {
            "EventLog 6008 (previous shutdown was unexpected), no Kernel-Power 41".into()
        } else {
            "Kernel-Boot 20: LastShutdownGood=false".into()
        };
        s.end = last_seen;
    } else if clean_time.is_some() || u1074.is_some() {
        let restart = shutdown.as_ref().is_some_and(|x| x.is_restart());
        s.end_kind = if restart {
            EndKind::Restart
        } else {
            EndKind::Shutdown
        };
        s.end = clean_time.or(last_seen);
        if let Some(x) = &shutdown {
            let who = if x.by_updates() {
                format!("{} (Windows Update/servicing)", x.process_name())
            } else {
                x.process_name()
            };
            s.detail = format!(
                "{} by {}{}",
                if x.kind.is_empty() {
                    "shutdown"
                } else {
                    &x.kind
                },
                if who.is_empty() { "?".into() } else { who },
                if x.reason.is_empty() {
                    String::new()
                } else {
                    format!(": {}", x.reason)
                }
            );
        } else {
            s.detail = "Kernel-General 13 / EventLog 6006, no User32 1074".into();
        }
        if next.is_none() && clean_time.is_none() {
            // 1074 logged but the machine did not go down before collection.
            s.end_kind = EndKind::Running;
            s.end = collected.or(last_seen);
        }
    } else if next.is_none() {
        s.end_kind = EndKind::Running;
        s.end = collected
            .filter(|c| last_seen.is_none_or(|l| *c >= l))
            .or(last_seen);
        s.detail = "running when the logs were collected".into();
    } else {
        s.end_kind = EndKind::Unknown;
        s.end = last_seen;
        s.detail = "no shutdown or crash evidence (log gap, or fast startup/hibernation)".into();
        if boot_type_of_next(events, next) == Some(2) {
            s.detail = "resumed from hibernation at the next boot".into();
        }
    }
    if !notes.is_empty() {
        if !s.detail.is_empty() {
            s.detail.push_str("; ");
        }
        s.detail.push_str(&notes.join("; "));
    }
    if s.state_at_end.is_none() && s.end_kind.is_crash() && state_at_end.is_some() {
        s.state_at_end = state_at_end;
    }
    s
}

fn boot_type_of_next(events: &[Ev], next: Option<Timestamp>) -> Option<u64> {
    let n = next?;
    events
        .iter()
        .filter(|e| {
            e.time >= sub(n, STARTUP_BEFORE)
                && e.time <= add(n, STARTUP_AFTER)
                && is_kind(e, Kind::BootInfo)
                && e.id == 27
        })
        .find_map(|e| e.get("BootType").and_then(classify::num))
}
