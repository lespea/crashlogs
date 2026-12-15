//! Tests for the events section. Synthetic events only (plus, in two tests, a .evtx exported
//! from the machine running the tests, which is never written into the repository).

use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde_json::json;

use super::analyze::{self, Analysis};
use super::classify::{self, Kind};
use super::load::{self, Ev, Loaded, Sink, Window};
use super::sessions::{self, EndKind};
use super::*;
use crate::report::Severity;
use crate::report::test_util::TempArchive;

fn t(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn ev(time: &str, provider: &str, id: u32, level: u8, data: &[(&str, &str)]) -> Ev {
    Ev {
        time: t(time),
        channel: Arc::from("System"),
        provider: Arc::from(provider),
        id,
        level,
        data: data
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        message: String::new(),
        kind: None,
    }
    .classify()
}

fn loaded(evs: Vec<Ev>) -> Loaded {
    let mut sink = Sink::default();
    for e in evs {
        sink.push(e);
    }
    let (events, counts, capped, times) = sink.into_events();
    Loaded {
        oldest: times.first().copied(),
        newest: times.last().copied(),
        events,
        counts,
        capped,
        times,
        ..Default::default()
    }
}

fn boot(time: &str) -> Vec<Ev> {
    vec![
        ev(
            time,
            "Microsoft-Windows-Kernel-General",
            12,
            4,
            &[
                ("MajorVersion", "10"),
                ("BuildVersion", "26100"),
                ("QfeVersion", "1000"),
                ("StartTime", time),
            ],
        ),
        ev(time, "EventLog", 6005, 4, &[]),
        ev(
            time,
            "Microsoft-Windows-Kernel-Boot",
            27,
            4,
            &[("BootType", "0")],
        ),
    ]
}

fn kp41(time: &str, code: &str, sleep: &str, button: &str) -> Ev {
    ev(
        time,
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        &[
            ("BugcheckCode", code),
            ("BugcheckParameter1", "0x3"),
            ("SleepInProgress", sleep),
            ("PowerButtonTimestamp", button),
        ],
    )
}

/// Four boots: restart by updates, hard reset under load, BSOD 0x9F while asleep, running.
fn scenario() -> Vec<Ev> {
    let mut v = Vec::new();
    v.extend(boot("2026-11-20T08:00:00Z"));
    v.push(ev(
        "2026-11-20T09:00:00Z",
        "Microsoft-Windows-WindowsUpdateClient",
        19,
        4,
        &[("updateTitle", "2026-11 Cumulative Update (KB5000001)")],
    ));
    v.push(ev(
        "2026-11-20T10:00:00Z",
        "User32",
        1074,
        4,
        &[
            ("param1", "C:\\Windows\\System32\\TrustedInstaller.exe (PC)"),
            ("param2", "PC"),
            ("param3", "Operating System: Upgrade (Planned)"),
            ("param4", "0x80020003"),
            ("param5", "restart"),
            ("param6", ""),
            ("param7", "NT AUTHORITY\\SYSTEM"),
        ],
    ));
    v.push(ev(
        "2026-11-20T10:00:30Z",
        "Microsoft-Windows-Kernel-General",
        13,
        4,
        &[("StopTime", "2026-11-20T10:00:30Z")],
    ));
    v.extend(boot("2026-11-20T10:01:30Z"));
    v.push(ev(
        "2026-11-20T11:00:00Z",
        "Microsoft-Windows-UserPnp",
        20001,
        4,
        &[
            ("DriverName", "oem42.inf"),
            ("DriverVersion", "1.2.3.4"),
            ("DriverProvider", "Example GPU Vendor"),
            (
                "DeviceInstanceID",
                "PCI\\VEN_ABCD&DEV_1234&SUBSYS_0001\\4&1",
            ),
        ],
    ));
    v.push(ev(
        "2026-11-20T12:00:00Z",
        "Application Error",
        1000,
        2,
        &[
            ("AppName", "game.exe"),
            ("AppVersion", "1.0"),
            ("ModuleName", "engine.dll"),
            ("ExceptionCode", "0xc0000005"),
        ],
    ));
    v.push(ev(
        "2026-11-20T12:05:00Z",
        "Display",
        4101,
        3,
        &[("Data0", "gpudrv"), ("Data1", "")],
    ));
    v.push(ev(
        "2026-11-20T12:10:00Z",
        "Service Control Manager",
        7036,
        4,
        &[],
    ));
    // Hard reset at ~12:10, next boot 12:15.
    v.extend(boot("2026-11-20T12:15:00Z"));
    v.push(kp41("2026-11-20T12:15:05Z", "0", "0", "0"));
    v.push(ev(
        "2026-11-20T12:15:06Z",
        "EventLog",
        6008,
        2,
        &[("Data0", "12:10:00"), ("Data1", "20.11.2026")],
    ));
    v.push(ev(
        "2026-11-20T20:00:00Z",
        "Microsoft-Windows-Kernel-Power",
        42,
        4,
        &[("TargetState", "4")],
    ));
    // BSOD while asleep, next boot 21:00.
    v.extend(boot("2026-11-20T21:00:00Z"));
    v.push(kp41("2026-11-20T21:00:05Z", "159", "4", "0"));
    v.push(ev(
        "2026-11-20T21:02:00Z",
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        &[
            (
                "param1",
                "0x0000009f (0x0000000000000003, 0xffff8000aaaa0000, 0xffff8000bbbb0000, 0xffff8000cccc0000)",
            ),
            ("param2", "C:\\Windows\\Minidump\\112026-0001-01.dmp"),
            ("param3", "112026-0001-01"),
        ],
    ));
    v.push(ev(
        "2026-11-20T22:00:00Z",
        "Service Control Manager",
        7036,
        4,
        &[],
    ));
    v
}

#[test]
fn sessions_and_end_reasons() {
    let l = loaded(scenario());
    let s = sessions::sessions(&l.events, &l.times, Some(t("2026-11-20T23:00:00Z")));
    let kinds: Vec<EndKind> = s.iter().map(|x| x.end_kind).collect();
    assert_eq!(
        kinds,
        vec![
            EndKind::Restart,
            EndKind::HardReset,
            EndKind::Bsod,
            EndKind::Running
        ],
        "{s:#?}"
    );
    // Restart by updates.
    assert!(
        s[0].detail.contains("TrustedInstaller.exe"),
        "{}",
        s[0].detail
    );
    assert!(s[0].detail.contains("Windows Update"), "{}", s[0].detail);
    assert_eq!(s[0].end, Some(t("2026-11-20T10:00:30Z")));
    assert_eq!(s[0].build.as_deref(), Some("26100.1000"));
    // Hard reset: last sign of life 12:10.
    assert_eq!(s[1].end, Some(t("2026-11-20T12:10:00Z")));
    assert!(s[1].detail.contains("BugcheckCode 0"));
    // BSOD 0x9F during sleep, with dump.
    assert_eq!(s[2].bugcheck_code, Some(0x9F));
    assert!(s[2].dump.as_deref().unwrap().ends_with(".dmp"));
    assert!(s[2].state_at_end.unwrap().contains("sleep"));
    assert!(s[2].detail.contains("DRIVER_POWER_STATE_FAILURE"));
    // Running until collection.
    assert_eq!(s[3].end, Some(t("2026-11-20T23:00:00Z")));
    assert_eq!(
        s[3].uptime().unwrap().as_secs(),
        2 * 3600,
        "uptime of the running session"
    );
}

#[test]
fn crash_catalogue_correlation_findings_timeline() {
    let l = loaded(scenario());
    let a = analyze::analyze(&l, Some(t("2026-11-20T23:00:00Z")));
    assert_eq!(a.crashes.len(), 2);
    let hard = &a.crashes[0];
    assert_eq!(hard.kind, EndKind::HardReset);
    // The app crash and TDR before the hard reset are listed and flag "under load".
    assert!(
        hard.before.iter().any(|b| b.contains("game.exe")),
        "{:?}",
        hard.before
    );
    assert!(
        hard.before.iter().any(|b| b.contains("gpudrv")),
        "{:?}",
        hard.before
    );
    assert!(hard.under_load.as_deref().unwrap().contains("gpudrv"));
    let bsod = &a.crashes[1];
    assert_eq!(bsod.code, Some(0x9F));
    assert!(bsod.before.iter().any(|b| b.contains("entering sleep")));
    assert_eq!(a.crashes_per_day.get("2026-11-20"), Some(&2));
    // Changes: the update and the driver; the driver text has no instance id.
    assert!(a.changes.iter().any(|c| c.what == "update"));
    let drv = a.changes.iter().find(|c| c.what == "driver").unwrap();
    assert!(drv.text.contains("oem42.inf v1.2.3.4"), "{}", drv.text);
    assert!(drv.text.contains("PCI\\VEN_ABCD&DEV_1234") && !drv.text.contains("4&1"));

    let f = analyze::findings(&a, &l, Some(30));
    let titles: Vec<&str> = f.iter().map(|x| x.title.as_str()).collect();
    assert!(
        titles.iter().any(|x| x.contains("2 system crash")
            && x.contains("1 BSOD")
            && x.contains("1 hard reset")),
        "{titles:#?}"
    );
    assert!(
        titles
            .iter()
            .any(|x| x.contains("hard resets with NO bugcheck"))
    );
    assert!(
        titles
            .iter()
            .any(|x| x.contains("0x9F DRIVER_POWER_STATE_FAILURE x1"))
    );
    assert!(titles.iter().any(|x| x.contains("during sleep")));
    // Logs begin the same day: the onset cannot be dated.
    assert!(
        a.onset
            .as_deref()
            .unwrap()
            .contains("before the logs begin")
    );

    let tl = analyze::timeline(&a);
    assert!(tl.iter().any(|e| e.kind == "BSOD"));
    assert!(tl.iter().any(|e| e.kind == "hard reset"));
    assert!(tl.iter().any(|e| e.kind == "driver install"));
    assert!(tl.windows(2).all(|w| w[0].time <= w[1].time));

    let r = report(&l, Some(t("2026-11-20T23:00:00Z")), Some(30), 5);
    assert!(r.markdown.contains("### Boot sessions"));
    assert!(r.markdown.contains("HARD RESET"));
    assert!(r.markdown.contains("### What happened before each crash"));
    assert!(r.data["analysis"]["crashes"].as_array().unwrap().len() == 2);
    assert!(r.findings.iter().any(|f| f.severity == Severity::Bad));
}

#[test]
fn onset_after_driver_install() {
    let mut v = Vec::new();
    // Ten quiet days of clean shutdowns, then a driver, then crashes.
    for d in 1..=10 {
        let b = format!("2026-11-{d:02}T08:00:00Z");
        v.extend(boot(&b));
        v.push(ev(
            &format!("2026-11-{d:02}T20:00:00Z"),
            "Microsoft-Windows-Kernel-General",
            13,
            4,
            &[],
        ));
    }
    v.push(ev(
        "2026-11-10T12:00:00Z",
        "Microsoft-Windows-Kernel-PnP",
        400,
        4,
        &[
            ("DeviceInstanceId", "PCI\\VEN_1111&DEV_2222\\3&1"),
            ("DriverName", "oem7.inf"),
            ("DriverVersion", "9.9"),
            ("DeviceUpdated", "true"),
        ],
    ));
    v.push(ev(
        "2026-11-10T12:00:01Z",
        "Microsoft-Windows-Kernel-PnP",
        400,
        4,
        &[("DriverName", "noise.inf"), ("DeviceUpdated", "false")],
    ));
    v.extend(boot("2026-11-11T08:00:00Z"));
    v.push(ev(
        "2026-11-11T09:00:00Z",
        "Service Control Manager",
        7036,
        4,
        &[],
    ));
    v.extend(boot("2026-11-11T09:30:00Z"));
    v.push(kp41("2026-11-11T09:30:05Z", "0", "0", "0"));
    let l = loaded(v);
    let a = analyze::analyze(&l, None);
    assert_eq!(a.crashes.len(), 1);
    assert_eq!(a.changes.iter().filter(|c| c.what == "driver").count(), 1);
    let onset = a.onset.as_deref().unwrap();
    assert!(onset.starts_with("First crash in the logs"), "{onset}");
    assert!(
        a.onset_changes[0].contains("oem7.inf"),
        "{:?}",
        a.onset_changes
    );
    let s = &a.sessions;
    assert_eq!(
        s.iter().filter(|x| x.end_kind == EndKind::Shutdown).count(),
        10
    );
}

#[test]
fn leading_session_and_boots_without_kernel_general() {
    // The logs start at a boot that reports an unexpected end of the previous session;
    // the second boot only has EventLog 6005/6009.
    let v = vec![
        ev("2026-11-01T08:00:00Z", "EventLog", 6005, 4, &[]),
        ev("2026-11-01T08:00:01Z", "EventLog", 6009, 4, &[]),
        ev("2026-11-01T08:00:02Z", "EventLog", 6008, 2, &[]),
        ev("2026-11-01T09:00:00Z", "EventLog", 6006, 4, &[]),
        ev("2026-11-01T10:00:00Z", "EventLog", 6005, 4, &[]),
        ev("2026-11-01T10:00:01Z", "EventLog", 6009, 4, &[]),
    ];
    let l = loaded(v);
    let s = sessions::sessions(&l.events, &l.times, None);
    let kinds: Vec<EndKind> = s.iter().map(|x| x.end_kind).collect();
    assert_eq!(
        kinds,
        vec![EndKind::Unexpected, EndKind::Shutdown, EndKind::Running],
        "{s:#?}"
    );
    assert!(s[0].boot.is_none());
    assert_eq!(s[1].boot_source, "EventLog 6005");
}

#[test]
fn power_button_and_crash_during_shutdown() {
    let mut v = boot("2026-11-01T08:00:00Z");
    v.push(ev(
        "2026-11-01T09:00:00Z",
        "Microsoft-Windows-Kernel-General",
        13,
        4,
        &[],
    ));
    v.extend(boot("2026-11-01T09:05:00Z"));
    v.push(kp41("2026-11-01T09:05:03Z", "0", "0", "133000000000000000"));
    let l = loaded(v);
    let s = sessions::sessions(&l.events, &l.times, None);
    assert_eq!(s[0].end_kind, EndKind::PowerButton);
    assert_eq!(s[0].state_at_end, Some("shutting down"));
}

// A WER BlueScreen re-send of a minidump already attributed to an earlier session must not
// turn a later hard reset into a second BSOD.
#[test]
fn wer_resend_does_not_reattach_dump() {
    let dump = "C:\\WINDOWS\\Minidump\\112526-10859-01.dmp";
    let wer = |time: &str| {
        ev(
            time,
            "Windows Error Reporting",
            1001,
            4,
            &[
                ("EventName", "BlueScreen"),
                ("P1", "13a"),
                ("P2", "17"),
                ("P3", "ffffba886d000340"),
                ("P4", "ffffba88d793b0f0"),
                ("P5", "0"),
                ("P6", "10_0_26200"),
                ("AttachedFiles", &format!("\\\\?\\{dump}")),
            ],
        )
    };
    let mut v = boot("2026-11-25T08:00:00Z");
    v.extend(boot("2026-11-25T22:12:00Z"));
    v.push(kp41("2026-11-25T22:12:03Z", "314", "0", "0"));
    v.push(ev(
        "2026-11-25T22:12:44Z",
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        &[
            (
                "param1",
                "0x0000013a (0x0000000000000017, 0xffffba886d000340, 0xffffba88d793b0f0, 0x0000000000000000)",
            ),
            ("param2", dump),
        ],
    ));
    v.push(wer("2026-11-25T22:13:00Z"));
    // Next day: a hard reset, and WER re-sends the queued report after the boot.
    v.extend(boot("2026-11-26T12:13:00Z"));
    v.push(kp41("2026-11-26T12:13:03Z", "0", "0", "0"));
    v.push(wer("2026-11-26T12:14:00Z"));
    let l = loaded(v);
    let s = sessions::sessions(&l.events, &l.times, None);
    assert_eq!(s[0].end_kind, EndKind::Bsod, "{:?}", s[0]);
    assert_eq!(s[0].bugcheck_code, Some(0x13A));
    assert_eq!(s[1].end_kind, EndKind::HardReset, "{:?}", s[1]);
    assert_eq!(s[1].bugcheck_code, None);
}

#[test]
fn whea_decoding_and_pattern() {
    assert_eq!(classify::mca_class(0x0E0B), "Bus/Interconnect");
    assert_eq!(classify::mca_class(0x011B), "Cache hierarchy");
    assert_eq!(classify::mca_class(0x009F), "Memory controller");
    assert_eq!(classify::mca_class(0x0015), "TLB");
    let d = classify::decode_mci_status(0xBEA0_0000_0000_0E0B);
    assert!(d.valid && d.uncorrected && d.pcc);
    assert_eq!(d.class, "Bus/Interconnect");

    let mut v = Vec::new();
    for h in 0..30 {
        v.push(ev(
            &format!("2026-11-0{}T{:02}:00:00Z", 1 + h / 24, h % 24),
            "Microsoft-Windows-WHEA-Logger",
            19,
            3,
            &[
                ("ErrorSource", "1"),
                ("ApicId", "0"),
                ("MCABank", "5"),
                ("MciStat", "0x9c00000000000e0b"),
                ("ErrorType", "12"),
            ],
        ));
    }
    let l = loaded(v);
    let a = analyze::analyze(&l, None);
    assert_eq!(a.whea_total, 30);
    assert_eq!(a.whea_fatal, 0);
    let g = analyze::sorted_groups(&a.whea);
    assert_eq!(g.len(), 1);
    assert!(g[0].key.contains("Corrected Machine Check"), "{}", g[0].key);
    assert!(g[0].key.contains("Bus/Interconnect") && g[0].key.contains("APIC 0"));
    let f = analyze::findings(&a, &l, None);
    let w = f.iter().find(|x| x.title.starts_with("WHEA")).unwrap();
    assert_eq!(w.severity, Severity::Warn);
    assert!(w.details.iter().any(|d| d.contains("Infinity Fabric")));
    // Aggregated per hour in the timeline.
    let tl = analyze::timeline(&a);
    assert_eq!(tl.iter().filter(|e| e.kind == "WHEA").count(), 30);

    // A fatal one makes it BAD.
    let l = loaded(vec![ev(
        "2026-11-01T00:00:00Z",
        "Microsoft-Windows-WHEA-Logger",
        18,
        2,
        &[
            ("ErrorSource", "0"),
            ("ApicId", "6"),
            ("MciStat", "0xbe00000000000135"),
        ],
    )]);
    let a = analyze::analyze(&l, None);
    assert_eq!(a.whea_fatal, 1);
    let f = analyze::findings(&a, &l, None);
    assert!(
        f.iter()
            .any(|x| x.title.starts_with("WHEA") && x.severity == Severity::Bad)
    );
}

#[test]
fn wer_reports_positional_and_named() {
    // Positional: bucket, bucket type, event name, response, cab id, P1..P10.
    let mut data: Vec<(String, String)> = vec![
        ("Data0".into(), "123".into()),
        ("Data1".into(), "5".into()),
        ("Data2".into(), "LiveKernelEvent".into()),
        ("Data3".into(), "Not available".into()),
        ("Data4".into(), "0".into()),
        ("Data5".into(), "141".into()),
    ];
    for i in 6..20 {
        data.push((format!("Data{i}"), String::new()));
    }
    let mut e = ev(
        "2026-11-01T00:00:00Z",
        "Windows Error Reporting",
        1001,
        4,
        &[],
    );
    e.data = data;
    let w = classify::wer_report(&e);
    assert!(w.is("LiveKernelEvent"));
    assert_eq!(classify::lke_code(&w), Some(0x141));

    let e = ev(
        "2026-11-01T00:00:00Z",
        "Windows Error Reporting",
        1001,
        4,
        &[
            ("EventName", "BlueScreen"),
            ("P1", "10.0.26100.2.0.0.256.48"),
            ("P2", "1033"),
            ("P3", "124"),
            ("P4", "0"),
            ("P5", "ffffd00000000000"),
        ],
    );
    let w = classify::wer_report(&e);
    let b = classify::wer_bluescreen(&w).unwrap();
    assert_eq!(b.code, 0x124);
    assert_eq!(b.params, vec!["0", "ffffd00000000000"]);

    // Windows 10/11 layout: P1 = stop code, P2..P5 = parameters, P6 = OS version.
    let e = ev(
        "2026-12-12T04:47:04Z",
        "Windows Error Reporting",
        1001,
        4,
        &[
            ("EventName", "BlueScreen"),
            ("P1", "1a"),
            ("P2", "41792"),
            ("P3", "ffffb1bffad8aac0"),
            ("P4", "4000"),
            ("P5", "0"),
            ("P6", "10_0_26200"),
            ("P7", "0_0"),
            ("P8", "768_1"),
            (
                "AttachedFiles",
                "\\\\?\\C:\\WINDOWS\\Minidump\\080226-11375-01.dmp\r\n\\\\?\\C:\\WINDOWS\\SystemTemp\\WER-11375-0.sysdata.xml",
            ),
        ],
    );
    let w = classify::wer_report(&e);
    let b = classify::wer_bluescreen(&w).unwrap();
    assert_eq!(b.code, 0x1A);
    assert_eq!(b.params, vec!["41792", "ffffb1bffad8aac0", "4000", "0"]);
    assert_eq!(
        b.dump.as_deref(),
        Some("C:\\WINDOWS\\Minidump\\080226-11375-01.dmp")
    );
}

#[test]
fn json_records_flatten() {
    let mut sink = Sink::default();
    let rec = json!({"Event": {
        "#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
        "System": {
            "Provider": {"#attributes": {"Name": "Application Error", "EventSourceName": "Application Error"}},
            "EventID": {"#attributes": {"Qualifiers": 0}, "#text": 1000},
            "Level": 2,
            "TimeCreated": {"#attributes": {"SystemTime": "2026-11-01T10:00:00.123456Z"}},
            "Channel": "Application",
            "Computer": "HOST"
        },
        "EventData": {"Data": {"#text": ["app.exe", "1.0", "", "mod.dll"]}, "Binary": "00AA"}
    }});
    let e = load::ev_from_json(&rec, "x", None, &mut sink)
        .unwrap()
        .classify();
    assert_eq!(e.id, 1000);
    assert_eq!(e.level, 2);
    assert_eq!(&*e.channel, "Application");
    assert_eq!(e.pos(0), Some("app.exe"));
    assert_eq!(e.pos(3), Some("mod.dll"));
    assert!(e.get("Binary").is_none());
    assert_eq!(e.kind, Some(Kind::AppError));
    assert_eq!(classify::app_error(&e).module, "mod.dll");

    let rec = json!({"Event": {
        "System": {
            "Provider": {"#attributes": {"Name": "Microsoft-Windows-Kernel-Power"}},
            "EventID": 41, "Level": 1,
            "TimeCreated": {"#attributes": {"SystemTime": "2026-11-01T10:00:00Z"}}
        },
        "EventData": {"BugcheckCode": 292, "SleepInProgress": 0, "PowerButtonTimestamp": 0,
                      "LongPowerButtonPressDetected": false, "Nested": {"A": "b"}}
    }});
    let e = load::ev_from_json(&rec, "System", None, &mut sink)
        .unwrap()
        .classify();
    assert_eq!(&*e.channel, "System");
    let k = classify::kp41(&e);
    assert_eq!(k.bugcheck, Some(0x124));
    assert!(!k.long_press && !k.power_button);
    assert_eq!(e.get("A"), Some("b"));

    let rec = json!({"Event": {
        "System": {
            "Provider": {"#attributes": {"Name": "Some-Provider"}},
            "EventID": 5, "Level": 4,
            "TimeCreated": {"#attributes": {"SystemTime": "not a time"}}
        },
        "UserData": {"Root": {"#attributes": {"xmlns": "x"}, "Item": "v", "Sub": {"Deep": 3}}}
    }});
    // Bad time: fallback used; none → None.
    assert!(load::ev_from_json(&rec, "S", None, &mut sink).is_none());
    let e = load::ev_from_json(&rec, "S", Some(t("2026-01-01T00:00:00Z")), &mut sink).unwrap();
    assert_eq!(e.get("Item"), Some("v"));
    assert_eq!(e.get("Deep"), Some("3"));
    // Garbage shapes never panic.
    for v in [
        json!(null),
        json!({"Event": 5}),
        json!({"Event": {"System": []}}),
        json!([1, 2]),
    ] {
        let _ = load::ev_from_json(&v, "S", Some(t("2026-01-01T00:00:00Z")), &mut sink);
    }
}

#[test]
fn helpers() {
    assert_eq!(
        load::channel_of_file("events/raw/Microsoft-Windows-Kernel-WHEA%4Errors.evtx"),
        "Microsoft-Windows-Kernel-WHEA/Errors"
    );
    assert_eq!(classify::num("0x1A"), Some(26));
    assert_eq!(classify::num(" 159 "), Some(159));
    assert_eq!(classify::num("-1"), Some(u64::MAX));
    assert_eq!(classify::num("x"), None);
    let long = "é".repeat(1000);
    let c = load::cap_value(long);
    assert!(c.ends_with("...") && c.chars().count() == 403);
    assert!(classify::is_store_app(
        "9NBLGGH4NNS1-Microsoft.DesktopAppInstaller"
    ));
    assert!(!classify::is_store_app(
        "2026-11 Cumulative Update (KB5000001)"
    ));
    assert!(classify::is_routine_update(
        "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602"
    ));
    assert_eq!(
        analyze::fmt_dur(jiff::SignedDuration::from_secs(90061)),
        "1d 1h"
    );
    assert_eq!(
        analyze::fmt_dur(jiff::SignedDuration::from_secs(61)),
        "1m 01s"
    );
    // Saturating time arithmetic.
    assert_eq!(
        sessions::add(Timestamp::MAX, jiff::SignedDuration::from_secs(60)),
        Timestamp::MAX
    );
    assert_eq!(
        sessions::sub(Timestamp::MIN, jiff::SignedDuration::from_secs(60)),
        Timestamp::MIN
    );
}

#[test]
fn keep_policy_caps_and_counts() {
    let mut sink = Sink::default();
    for i in 0..(load::MAX_KEEP_PER_KEY + 10) {
        let s = Timestamp::from_second(1_700_000_000 + i as i64).unwrap();
        let mut e = ev(
            "2026-01-01T00:00:00Z",
            "Display",
            4101,
            3,
            &[("Data0", "drv")],
        );
        e.time = s;
        sink.push(e);
    }
    // Unwanted events are counted, not kept.
    sink.push(ev(
        "2026-01-01T00:00:00Z",
        "Microsoft-Windows-DistributedCOM",
        10016,
        3,
        &[],
    ));
    let (events, counts, capped, times) = sink.into_events();
    assert_eq!(events.len(), load::MAX_KEEP_PER_KEY);
    assert_eq!(capped, 10);
    assert_eq!(times.len(), load::MAX_KEEP_PER_KEY + 11);
    // The newest are the ones kept.
    assert_eq!(
        events.last().unwrap().time,
        Timestamp::from_second(1_700_000_000 + load::MAX_KEEP_PER_KEY as i64 + 9).unwrap()
    );
    let dcom = counts
        .iter()
        .find(|((p, id, _), _)| &**p == "Microsoft-Windows-DistributedCOM" && *id == 10016)
        .unwrap();
    assert_eq!(dcom.1.count, 1);
}

fn key_line(
    time: &str,
    channel: &str,
    provider: &str,
    id: u32,
    level: &str,
    data: serde_json::Value,
) -> String {
    json!({"time": time, "channel": channel, "provider": provider, "event_id": id,
           "level": level, "record_id": 1, "computer": "PC", "message": "", "data": data})
    .to_string()
}

#[test]
fn key_events_fallback_and_damaged_evtx() {
    let ta = TempArchive::new("events-fallback");
    let mut lines = vec![
        key_line(
            "2026-11-01T08:00:00Z",
            "System",
            "Microsoft-Windows-Kernel-General",
            12,
            "Information",
            json!({"StartTime": "2026-11-01T08:00:00Z", "BuildVersion": "26100"}),
        ),
        key_line(
            "2026-11-01T12:00:00Z",
            "System",
            "Microsoft-Windows-Kernel-General",
            12,
            "Information",
            json!({"StartTime": "2026-11-01T12:00:00Z"}),
        ),
        key_line(
            "2026-11-01T12:00:05Z",
            "System",
            "Microsoft-Windows-Kernel-Power",
            41,
            "Critical",
            json!({"BugcheckCode": "0", "PowerButtonTimestamp": "0", "SleepInProgress": "0"}),
        ),
    ];
    let mut wer = serde_json::Map::new();
    for (i, v) in [
        "1",
        "5",
        "LiveKernelEvent",
        "x",
        "0",
        "117",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
    ]
    .iter()
    .enumerate()
    {
        wer.insert(format!("Data{i}"), json!(v));
    }
    lines.push(key_line(
        "2026-11-01T11:00:00Z",
        "Application",
        "Windows Error Reporting",
        1001,
        "Information",
        serde_json::Value::Object(wer),
    ));
    lines.push("{not json".into());
    ta.put("events/key_events.jsonl", lines.join("\n"));
    // A damaged System.evtx: the System key events still come from the jsonl.
    let mut junk = b"ElfFile\0".to_vec();
    junk.extend((0..70_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    ta.put("events/raw/System.evtx", &junk);
    ta.put("events/raw/Empty.evtx", b"");
    let a = ta.archive();
    let l = load::load(
        &a,
        Window::default(),
        Instant::now() + Duration::from_secs(30),
    );
    assert_eq!(l.jsonl_used, 4);
    assert_eq!(l.jsonl_bad, 1);
    assert!(l.fallback_channels.contains(&"System".to_string()));
    assert_eq!(l.files.len(), 2);
    let r = Events.run(&a).unwrap();
    assert!(r.markdown.contains("HARD RESET"), "{}", r.markdown);
    assert!(r.markdown.contains("0x117 VIDEO_TDR_TIMEOUT_DETECTED"));
    assert!(
        r.findings
            .iter()
            .any(|f| f.title.contains("only from key_events.jsonl"))
    );
}

#[test]
fn window_filters_jsonl() {
    let ta = TempArchive::new("events-window");
    let lines = [
        key_line(
            "2026-10-01T08:00:00Z",
            "System",
            "EventLog",
            6008,
            "Error",
            json!({}),
        ),
        key_line(
            "2026-11-01T08:00:00Z",
            "System",
            "EventLog",
            6008,
            "Error",
            json!({}),
        ),
    ];
    ta.put("events/key_events.jsonl", lines.join("\n"));
    let a = ta.archive();
    let w = Window {
        start: Some(t("2026-10-15T00:00:00Z")),
        end: None,
    };
    let l = load::load(&a, w, Instant::now() + Duration::from_secs(30));
    assert_eq!(l.events.len(), 1);
}

#[test]
fn empty_archive_reports_missing_logs() {
    let ta = TempArchive::new("events-empty");
    let r = Events.run(&ta.archive()).unwrap();
    assert!(r.findings.iter().any(|f| f.title.contains("No event logs")));
    assert!(r.timeline.is_empty());
}

#[test]
fn timeline_is_capped() {
    let mut v = Vec::new();
    for h in 0..2000i64 {
        let ts = Timestamp::from_second(1_780_000_000 + h * 3600)
            .unwrap()
            .to_string();
        v.push(ev(&ts, "Display", 4101, 3, &[("Data0", "drv")]));
        v.push(ev(
            &ts,
            "Service Control Manager",
            7034,
            2,
            &[("param1", "svc")],
        ));
    }
    let l = loaded(v);
    let a: Analysis = analyze::analyze(&l, None);
    let tl = analyze::timeline(&a);
    assert!(tl.len() <= analyze::MAX_TIMELINE);
    // GPU events have priority over service crashes.
    assert!(tl.iter().all(|e| e.kind == "GPU"));
}

/// Parses a real .evtx (`CRASHLOGS_TEST_EVTX=<path>`; skipped when unset, none is stored in
/// the repo): records are read and a damaged copy never panics. On Windows, e.g.
/// `wevtutil epl System %TEMP%\System.evtx`.
#[test]
fn real_exported_evtx_parses() {
    let Some(src) = std::env::var_os("CRASHLOGS_TEST_EVTX") else {
        return;
    };
    let ta = TempArchive::new("events-real");
    let dst = ta.0.join("events").join("raw");
    std::fs::create_dir_all(&dst).unwrap();
    let file = dst.join("System.evtx");
    std::fs::copy(&src, &file).unwrap();
    let good = std::fs::read(&file).unwrap();
    // Damaged copy: zero a stretch in the middle of the first chunk.
    let mut bad = good.clone();
    let end = bad.len().min(0x1000 + 0x8000);
    for b in bad.iter_mut().take(end).skip(0x1000 + 0x300) {
        *b = 0x41;
    }
    std::fs::write(dst.join("Damaged.evtx"), &bad).unwrap();
    let a = ta.archive();
    let l = load::load(
        &a,
        Window::default(),
        Instant::now() + Duration::from_secs(60),
    );
    let sys = l
        .files
        .iter()
        .find(|f| f.file.ends_with("System.evtx"))
        .unwrap();
    assert!(sys.error.is_none(), "{:?}", sys.error);
    assert!(sys.records > 0);
    let r = report(&l, None, None, 0);
    assert!(r.markdown.contains("### Sources"));
}
