//! What each event means: [`kind`] maps (provider, id, data) to a [`Kind`]; the extractors
//! pull the typed facts (bugcheck codes, WHEA fields, app names, ...) out of the data.

use jiff::Timestamp;

use super::load::Ev;

/// The event types the analysis uses. Everything else is only counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    // Boot / power
    OsStart,
    OsShutdown,
    TimeChange,
    LogStart,
    LogStop,
    Unexpected6008,
    OsVersion,
    Kp41,
    UserShutdown,
    BootInfo,
    PowerTransition,
    Sleep,
    Wake,
    StandbyEnter,
    StandbyExit,
    Thermal,
    CpuThrottle,
    // Crashes
    BugCheck,
    Wer,
    Tdr,
    GpuDriver,
    AppError,
    AppHang,
    DotNet,
    // Hardware / drivers
    Whea,
    Disk,
    Ntfs,
    VolMgr,
    PnpFail,
    Scm,
    ResExhaust,
    MemDiag,
    Chkdsk,
    // Changes
    UpdateOk,
    UpdateFail,
    UpdateStart,
    DriverInstall,
    Msi,
    Servicing,
}

fn p_is(p: &str, names: &[&str]) -> bool {
    names.iter().any(|n| p.eq_ignore_ascii_case(n))
}

pub const STORAGE_PROVIDERS: &[&str] = &[
    "stornvme",
    "storahci",
    "StorPort",
    "Microsoft-Windows-StorPort",
    "iaStorAC",
    "iaStorA",
    "iaStorAVC",
    "iaStorV",
    "amd_sata",
    "amdsata",
    "rcraid",
    "nvstor",
    "secnvme",
    "Microsoft-Windows-Disk",
];

/// What `e` is, if the analysis uses it.
pub fn kind(e: &Ev) -> Option<Kind> {
    let p: &str = &e.provider;
    let id = e.id;
    use Kind::*;
    Some(match (p, id) {
        _ if p_is(p, &["Microsoft-Windows-Kernel-General"]) => match id {
            12 => OsStart,
            13 => OsShutdown,
            1 => TimeChange,
            _ => return None,
        },
        _ if p_is(p, &["EventLog"]) => match id {
            6005 => LogStart,
            6006 => LogStop,
            6008 => Unexpected6008,
            6009 => OsVersion,
            _ => return None,
        },
        _ if p_is(p, &["Microsoft-Windows-Kernel-Power"]) => match id {
            41 => Kp41,
            109 => PowerTransition,
            42 => Sleep,
            107 => Wake,
            506 => StandbyEnter,
            507 => StandbyExit,
            86 | 125 | 137 => Thermal,
            _ if e.channel.to_ascii_lowercase().contains("thermal") && e.level <= 3 => Thermal,
            _ => return None,
        },
        _ if p_is(p, &["Microsoft-Windows-Power-Troubleshooter"]) && id == 1 => Wake,
        _ if p_is(p, &["User32"]) && id == 1074 => UserShutdown,
        _ if p_is(p, &["Microsoft-Windows-Kernel-Boot"]) => match id {
            20 | 27 | 153 => BootInfo,
            _ => return None,
        },
        _ if p_is(p, &["Microsoft-Windows-Kernel-Processor-Power"]) && id == 37 => CpuThrottle,
        _ if p_is(
            p,
            &["Microsoft-Windows-WER-SystemErrorReporting", "BugCheck"],
        ) && id == 1001 =>
        {
            BugCheck
        }
        _ if p_is(p, &["Windows Error Reporting"]) && id == 1001 => Wer,
        _ if p_is(p, &["Display"]) && id == 4101 => Tdr,
        _ if p_is(p, &["nvlddmkm", "amdkmdag", "amdwddmg", "igfx", "igfxn"]) && e.level <= 3 => {
            GpuDriver
        }
        _ if p_is(p, &["Application Error"]) && id == 1000 => AppError,
        _ if p_is(p, &["Application Hang"]) && id == 1002 => AppHang,
        _ if p_is(p, &[".NET Runtime"]) && id == 1026 => DotNet,
        _ if p_is(
            p,
            &[
                "Microsoft-Windows-WHEA-Logger",
                "Microsoft-Windows-Kernel-WHEA",
            ],
        ) =>
        {
            // Informational WHEA events (e.g. 16 "error source initialised") are only counted.
            if e.level == 4 && !matches!(id, 1 | 17 | 18 | 19 | 20 | 46 | 47) {
                return None;
            }
            Whea
        }
        _ if p_is(p, &["disk"]) && matches!(id, 7 | 11 | 51 | 52 | 153 | 154 | 157) => Disk,
        _ if p_is(p, STORAGE_PROVIDERS) && e.level <= 3 && e.level != 0 => Disk,
        _ if p_is(p, &["Ntfs", "Microsoft-Windows-Ntfs"]) => {
            if matches!(id, 55 | 137 | 140 | 130 | 50) || (e.level <= 3 && e.level != 0) {
                Ntfs
            } else {
                return None;
            }
        }
        _ if p_is(p, &["volmgr"]) && matches!(id, 45 | 46 | 49 | 161) => VolMgr,
        _ if p_is(p, &["Microsoft-Windows-Kernel-PnP"]) => match id {
            219 | 411 => PnpFail,
            400 if e
                .get("DeviceUpdated")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1") =>
            {
                DriverInstall
            }
            _ => return None,
        },
        _ if p_is(p, &["Microsoft-Windows-UserPnp"]) && matches!(id, 20001 | 20003) => {
            DriverInstall
        }
        _ if p_is(p, &["Microsoft-Windows-DeviceSetupManager"]) && id == 112 => DriverInstall,
        _ if p_is(p, &["Service Control Manager"]) => match id {
            7000 | 7001 | 7009 | 7011 | 7022 | 7023 | 7024 | 7026 | 7031 | 7032 | 7034 | 7043 => {
                Scm
            }
            _ => return None,
        },
        _ if p_is(p, &["Microsoft-Windows-Resource-Exhaustion-Detector"]) && id == 2004 => {
            ResExhaust
        }
        _ if p_is(p, &["Microsoft-Windows-MemoryDiagnostics-Results"]) => MemDiag,
        _ if p_is(p, &["Microsoft-Windows-Wininit", "Wininit"]) && id == 1001 => Chkdsk,
        _ if p_is(p, &["Chkdsk"]) => Chkdsk,
        _ if p_is(p, &["Microsoft-Windows-WindowsUpdateClient"]) => match id {
            19 => UpdateOk,
            20 => UpdateFail,
            43 | 44 => UpdateStart,
            _ => return None,
        },
        _ if p_is(p, &["MsiInstaller"]) && matches!(id, 1022 | 1033 | 1034 | 11707 | 11724) => Msi,
        _ if p_is(p, &["Microsoft-Windows-Servicing"]) && matches!(id, 1..=4) => Servicing,
        _ => return None,
    })
}

/// Should the loader keep this event (not just count it)?
pub fn wanted(e: &Ev) -> bool {
    kind(e).is_some()
}

// =============================================================================================
// Number helpers
// =============================================================================================

/// `0x1A`, `26`, `0000001a` (with `hex_default`) → number.
pub fn num(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).ok();
    }
    t.parse::<u64>()
        .ok()
        .or_else(|| t.parse::<i64>().ok().map(|v| v as u64))
}

pub fn hex_code(code: u32) -> String {
    format!("0x{code:X}")
}

/// `0x124 WHEA_UNCORRECTABLE_ERROR` (name if known).
pub fn code_name(code: u32) -> String {
    match crate::analysis::stop_code(code) {
        Some(s) => format!("{} {}", hex_code(code), s.name),
        None => hex_code(code),
    }
}

pub fn code_hint(code: u32) -> Option<&'static str> {
    crate::analysis::stop_code(code).map(|s| s.hint)
}

pub fn truthy(v: Option<&str>) -> bool {
    v.is_some_and(|s| {
        let t = s.trim();
        t.eq_ignore_ascii_case("true") || num(t).is_some_and(|n| n != 0)
    })
}

// =============================================================================================
// Extractors
// =============================================================================================

/// A bugcheck from BugCheck 1001 or WER BlueScreen.
#[derive(Debug, Clone)]
pub struct Bugcheck {
    pub code: u32,
    pub params: Vec<String>,
    pub dump: Option<String>,
}

pub fn bugcheck_from_1001(e: &Ev) -> Option<Bugcheck> {
    let from_data = e
        .get_any(&["param1", "BugcheckCode"])
        .or_else(|| e.pos(0))
        .and_then(crate::analysis::parse_bugcheck_text);
    let from_msg = || {
        let low = e.message.to_ascii_lowercase();
        let p = low.find("bugcheck was:")? + "bugcheck was:".len();
        crate::analysis::parse_bugcheck_text(e.message.get(p..)?)
    };
    let (code, mut params) = from_data.or_else(from_msg)?;
    if params.is_empty() {
        // Older "BugCheck" provider: BugcheckParameter1..4.
        for k in [
            "BugcheckParameter1",
            "BugcheckParameter2",
            "BugcheckParameter3",
            "BugcheckParameter4",
        ] {
            if let Some(v) = e.get(k) {
                params.push(v.to_string());
            }
        }
    }
    let dump = e
        .get_any(&["param2", "DumpPath"])
        .or_else(|| e.pos(1))
        .filter(|s| s.to_ascii_lowercase().contains(".dmp"))
        .map(str::to_string);
    Some(Bugcheck { code, params, dump })
}

/// WER 1001 (Application): event name and P1..P10.
#[derive(Debug, Clone, Default)]
pub struct WerReport {
    pub event_name: String,
    pub p: Vec<String>,
    /// The first `.dmp` among the attached files, if any.
    pub attached_dump: Option<String>,
}

const WER_NAMES: &[&str] = &[
    "APPCRASH",
    "BlueScreen",
    "LiveKernelEvent",
    "AppHangB1",
    "AppHangXProcB1",
    "MoAppCrash",
    "MoAppHang",
    "CLR20r3",
    "BEX",
    "BEX64",
    "Windows Error Reporting",
    "WindowsWcpOtherFailure3",
    "StoreAgentScanForUpdatesFailure0",
];

pub fn wer_report(e: &Ev) -> WerReport {
    let mut w = wer_report_fields(e);
    w.attached_dump = e
        .get("AttachedFiles")
        .and_then(crate::analysis::wer_attached_dump)
        .or_else(|| {
            let low = e.message.to_ascii_lowercase();
            let at = low.find("attached files:")?;
            crate::analysis::wer_attached_dump(e.message.get(at..)?)
        });
    w
}

fn wer_report_fields(e: &Ev) -> WerReport {
    // Named form (newer builds): EventName, P1..P10.
    if let Some(n) = e.get("EventName") {
        let p = (1..=10)
            .map(|i| e.get(&format!("P{i}")).unwrap_or("").to_string())
            .collect();
        return WerReport {
            event_name: n.to_string(),
            p,
            ..WerReport::default()
        };
    }
    // Positional: bucket, bucket type, event name, response, cab id, P1..P10.
    let idx = (0..6).find(|&i| {
        e.pos(i).is_some_and(|v| {
            let v = v.trim();
            WER_NAMES.iter().any(|n| v.eq_ignore_ascii_case(n))
        })
    });
    match idx {
        Some(i) => WerReport {
            event_name: e.pos(i).unwrap_or("").trim().to_string(),
            p: (0..10)
                .map(|k| e.pos(i + 3 + k).unwrap_or("").to_string())
                .collect(),
            ..WerReport::default()
        },
        None => {
            let name = e
                .msg_after("Event Name")
                .unwrap_or_else(|| e.pos(2).unwrap_or("").to_string());
            let p = (1..=10)
                .map(|i| e.msg_after(&format!("P{i}:")).unwrap_or_default())
                .collect();
            WerReport {
                event_name: name,
                p,
                ..WerReport::default()
            }
        }
    }
}

impl WerReport {
    pub fn p(&self, i: usize) -> &str {
        self.p
            .get(i.wrapping_sub(1))
            .map(String::as_str)
            .unwrap_or("")
    }
    pub fn is(&self, n: &str) -> bool {
        self.event_name.eq_ignore_ascii_case(n)
    }
}

/// LiveKernelEvent code (P1, hex without 0x).
pub fn lke_code(w: &WerReport) -> Option<u32> {
    let t = w.p(1).trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    u32::from_str_radix(t, 16).ok().filter(|&c| c != 0)
}

/// BlueScreen via WER (either signature layout, see
/// [`wer_bluescreen_sig`](crate::analysis::wer_bluescreen_sig)).
pub fn wer_bluescreen(w: &WerReport) -> Option<Bugcheck> {
    let p: Vec<&str> = (1..=8).map(|i| w.p(i)).collect();
    let (code, params) = crate::analysis::wer_bluescreen_sig(&p)?;
    let params = params.into_iter().filter(|s| !s.is_empty()).collect();
    Some(Bugcheck {
        code,
        params,
        dump: w.attached_dump.clone(),
    })
}

/// Kernel-Power 41 fields.
#[derive(Debug, Clone, Default)]
pub struct Kp41 {
    pub bugcheck: Option<u32>,
    pub params: Vec<String>,
    pub sleep_in_progress: u64,
    pub power_button: bool,
    pub long_press: bool,
    pub standby: bool,
}

pub fn kp41(e: &Ev) -> Kp41 {
    let n = |k: &str| e.get(k).and_then(num);
    let params = (1..=4)
        .filter_map(|i| e.get(&format!("BugcheckParameter{i}")))
        .map(str::to_string)
        .collect();
    Kp41 {
        bugcheck: n("BugcheckCode").map(|c| (c & 0xFFFF_FFFF) as u32),
        params,
        sleep_in_progress: n("SleepInProgress").unwrap_or(0),
        power_button: n("PowerButtonTimestamp").is_some_and(|v| v != 0),
        long_press: truthy(e.get("LongPowerButtonPressDetected")),
        standby: truthy(e.get("ConnectedStandbyInProgress")),
    }
}

/// User32 1074: who shut down / restarted and why.
#[derive(Debug, Clone, Default)]
pub struct Shutdown1074 {
    pub process: String,
    pub reason: String,
    pub reason_code: String,
    pub kind: String,
    pub comment: String,
    pub user: String,
}

pub fn shutdown_1074(e: &Ev) -> Shutdown1074 {
    let f = |name: &str, i: usize| e.field(name, i).unwrap_or("").trim().to_string();
    Shutdown1074 {
        process: f("param1", 0),
        reason: f("param3", 2),
        reason_code: f("param4", 3),
        kind: f("param5", 4),
        comment: f("param6", 5),
        user: f("param7", 6),
    }
}

impl Shutdown1074 {
    /// Short process name (`C:\...\x.exe (HOST)` → `x.exe`).
    pub fn process_name(&self) -> String {
        let p = self.process.split(" (").next().unwrap_or(&self.process);
        p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
    }
    /// Initiated by Windows Update / servicing?
    pub fn by_updates(&self) -> bool {
        let low = format!("{} {}", self.process, self.reason).to_ascii_lowercase();
        [
            "musnotification",
            "trustedinstaller",
            "wuauclt",
            "usoclient",
            "moUsoCoreWorker",
            "update",
            "servicing",
            "tiworker",
        ]
        .iter()
        .any(|k| low.contains(&k.to_ascii_lowercase()))
    }
    pub fn is_restart(&self) -> bool {
        self.kind.to_ascii_lowercase().contains("restart")
    }
}

/// `Faulting application` crash (Application Error 1000).
#[derive(Debug, Clone, Default)]
pub struct AppCrash {
    pub app: String,
    pub module: String,
    pub exception: String,
}

pub fn app_error(e: &Ev) -> AppCrash {
    let pick = |name: &str, i: usize, label: &str| {
        e.field(name, i)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| e.msg_after(label))
            .unwrap_or_else(|| "?".into())
    };
    AppCrash {
        app: pick("AppName", 0, "Faulting application name"),
        module: pick("ModuleName", 3, "Faulting module name"),
        exception: normalize_exc(&pick("ExceptionCode", 6, "Exception code")),
    }
}

fn normalize_exc(s: &str) -> String {
    let t = s.trim().trim_end_matches(',');
    if t.len() == 8 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return format!("0x{}", t.to_ascii_lowercase());
    }
    match num(t) {
        Some(n) if t.starts_with("0x") || t.starts_with("0X") => {
            format!("0x{:08x}", n & 0xFFFF_FFFF)
        }
        _ => t.to_string(),
    }
}

pub fn app_hang(e: &Ev) -> AppCrash {
    AppCrash {
        app: e
            .field("AppName", 0)
            .map(str::to_string)
            .or_else(|| {
                let m = e.msg_after("The program")?;
                Some(m.split(" version").next().unwrap_or(&m).to_string())
            })
            .unwrap_or_else(|| "?".into()),
        module: "(hang)".into(),
        exception: String::new(),
    }
}

/// .NET Runtime 1026: `Application: x.exe` / `Exception Info: System.Foo` in one text.
pub fn dotnet(e: &Ev) -> AppCrash {
    let text: String = if e.message.is_empty() {
        e.data
            .iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        e.message.clone()
    };
    let after = |label: &str| {
        let p = text.find(label)? + label.len();
        let rest = text.get(p..)?;
        Some(rest.lines().next().unwrap_or("").trim().to_string())
    };
    AppCrash {
        app: after("Application:").unwrap_or_else(|| "?".into()),
        module: ".NET".into(),
        exception: after("Exception Info:")
            .map(|s| s.split(':').next().unwrap_or(&s).trim().to_string())
            .unwrap_or_default(),
    }
}

/// TDR driver name (Display 4101: first value).
pub fn tdr_driver(e: &Ev) -> String {
    e.pos(0)
        .or_else(|| e.data.first().map(|(_, v)| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let m = e.msg_after("Display driver")?;
            Some(m.split_whitespace().next()?.to_string())
        })
        .unwrap_or_else(|| e.provider.to_string())
}

// =============================================================================================
// WHEA
// =============================================================================================

#[derive(Debug, Clone, Default)]
pub struct Whea {
    pub fatal: bool,
    pub component: String,
    pub source: String,
    pub error_type: String,
    pub apic: Option<String>,
    pub bank: Option<String>,
    pub mci_stat: Option<u64>,
    pub mca: Option<McaDecode>,
    pub pcie: Option<String>,
}

pub fn whea_source_name(n: u64) -> &'static str {
    match n {
        0 => "Machine Check Exception",
        1 => "Corrected Machine Check",
        2 => "Corrected Platform Error",
        3 => "NMI",
        4 => "PCI Express",
        5 => "Generic",
        6 => "INIT",
        7 => "BOOT",
        8 => "SCI Generic",
        9 => "IPF MCA",
        10 => "IPF CMC",
        11 => "IPF CPE",
        12 => "Generic v2",
        13 => "SCI Generic v2",
        14 => "BMC",
        15 => "PMEM",
        16 => "Device Driver",
        _ => "other",
    }
}

pub fn whea_id_meaning(id: u32) -> &'static str {
    match id {
        1 => "fatal hardware error",
        17 => "corrected PCIe error",
        18 => "FATAL machine check (CPU)",
        19 => "corrected machine check (CPU)",
        20 => "FATAL PCIe error",
        46 => "FATAL memory error",
        47 => "corrected memory error",
        _ => "hardware error event",
    }
}

pub fn whea_is_fatal(e: &Ev) -> bool {
    matches!(e.id, 1 | 18 | 20 | 46)
        || (e.level != 0 && e.level <= 2 && !matches!(e.id, 17 | 19 | 47))
}

/// Decoded MCi_STATUS (Intel SDM vol. 3B ch. 16 / AMD PPR).
#[derive(Debug, Clone, Default)]
pub struct McaDecode {
    pub valid: bool,
    pub overflow: bool,
    pub uncorrected: bool,
    pub pcc: bool,
    pub code: u16,
    pub ext_code: u8,
    pub class: &'static str,
}

pub fn decode_mci_status(v: u64) -> McaDecode {
    let bit = |n: u32| v & (1u64 << n) != 0;
    let code = (v & 0xFFFF) as u16;
    let class = mca_class(code);
    McaDecode {
        valid: bit(63),
        overflow: bit(62),
        uncorrected: bit(61),
        pcc: bit(57),
        code,
        ext_code: ((v >> 16) & 0x3F) as u8,
        class,
    }
}

/// MCA compound error code class.
pub fn mca_class(code: u16) -> &'static str {
    let c = code & 0xEFFF; // bit 12 = filtering flag
    if c & 0xF800 == 0x0800 {
        "Bus/Interconnect"
    } else if c & 0xFF00 == 0x0100 {
        "Cache hierarchy"
    } else if c & 0xFF80 == 0x0080 {
        "Memory controller"
    } else if c & 0xFFF0 == 0x0010 {
        "TLB"
    } else if c & 0xFC00 == 0x0400 {
        "Internal (unclassified/timer)"
    } else {
        match c {
            0 => "No error",
            1 => "Unclassified",
            2 => "Microcode ROM parity",
            3 => "External error",
            4 => "FRC error",
            5 => "Internal parity",
            6 => "SMM handler code access violation",
            _ => "Other",
        }
    }
}

pub fn whea(e: &Ev) -> Whea {
    let source = e
        .get("ErrorSource")
        .map(|s| match num(s) {
            Some(n) => whea_source_name(n).to_string(),
            None => s.to_string(),
        })
        .or_else(|| e.msg_after("Error Source"))
        .unwrap_or_default();
    let mci_stat = e
        .get_any(&["MciStat", "MCiStatus", "MciStatus"])
        .and_then(num);
    let mca = mci_stat.map(decode_mci_status);
    let mut error_type = e
        .msg_after("Error Type")
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_string();
    if error_type.is_empty()
        && let Some(m) = &mca
    {
        error_type = m.class.to_string();
    }
    if error_type.is_empty()
        && let Some(t) = e.get("ErrorType")
    {
        error_type = format!("ErrorType {t}");
    }
    let pcie = match (e.get("Bus"), e.get("Device"), e.get("Function")) {
        (Some(b), Some(d), Some(f)) => {
            let mut s = format!("PCI {b}:{d}.{f}");
            if let (Some(v), Some(dv)) = (e.get("VendorID"), e.get("DeviceID")) {
                s.push_str(&format!(" ven {v} dev {dv}"));
            }
            Some(s)
        }
        _ => e
            .msg_after("Bus:Device:Function")
            .map(|s| format!("PCI {s}")),
    };
    let component = e.msg_after("Component").unwrap_or_else(|| {
        match e.id {
            17 | 20 => "PCI Express",
            18 | 19 => "Processor",
            46 | 47 => "Memory",
            _ => "",
        }
        .to_string()
    });
    Whea {
        fatal: whea_is_fatal(e),
        component,
        source,
        error_type,
        apic: e
            .get_any(&["ApicId", "ProcessorApicId"])
            .map(str::to_string)
            .or_else(|| e.msg_after("Processor APIC ID")),
        bank: e.get_any(&["MCABank", "BankNumber"]).map(str::to_string),
        mci_stat,
        mca,
        pcie,
    }
}

// =============================================================================================
// Misc extractors
// =============================================================================================

/// Kernel-General 12: (StartTime, build "26100.1234").
pub fn os_start(e: &Ev) -> (Option<Timestamp>, Option<String>) {
    let start = e
        .get("StartTime")
        .and_then(|s| s.trim().parse::<Timestamp>().ok());
    let build = e.get("BuildVersion").map(|b| match e.get("QfeVersion") {
        Some(q) if !q.trim().is_empty() => format!("{}.{}", b.trim(), q.trim()),
        _ => b.trim().to_string(),
    });
    (start, build)
}

/// Kernel-General 1: (old, new, reason).
pub fn time_change(e: &Ev) -> Option<(Timestamp, Timestamp, String)> {
    let old = e.get("OldTime")?.trim().parse::<Timestamp>().ok()?;
    let new = e.get("NewTime")?.trim().parse::<Timestamp>().ok()?;
    let reason = match e.get("Reason").and_then(num) {
        Some(1) => "changed by an application/system component".to_string(),
        Some(2) => "synchronised with the hardware clock (RTC)".to_string(),
        Some(3) => "time zone adjustment".to_string(),
        Some(n) => format!("reason {n}"),
        None => String::new(),
    };
    Some((old, new, reason))
}

/// Service name of a Service Control Manager event.
pub fn scm_service(e: &Ev) -> String {
    // 7009/7011: param1 is the timeout, param2 the service.
    let (name, i) = if matches!(e.id, 7009 | 7011) {
        ("param2", 1)
    } else {
        ("param1", 0)
    };
    e.field(name, i)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "?".into())
}

pub fn scm_meaning(id: u32) -> &'static str {
    match id {
        7000 => "failed to start",
        7001 => "dependency failed to start",
        7009 => "start timeout",
        7011 => "transaction timeout (hung)",
        7022 => "hung on starting",
        7023 => "terminated with an error",
        7024 => "terminated with a service-specific error",
        7026 => "boot/system-start driver(s) failed to load",
        7031 => "crashed (restart action taken)",
        7032 => "recovery action failed",
        7034 => "crashed",
        7043 => "did not shut down properly",
        _ => "service event",
    }
}

/// Device / volume named in a disk / storage / NTFS event.
pub fn device_of(e: &Ev) -> String {
    if let Some(d) = e.get_any(&["DriveName", "DeviceName", "VolumeName", "Device"]) {
        return d.to_string();
    }
    if let Some(d) = e.pos(0)
        && (d.starts_with('\\') || d.ends_with(':'))
    {
        return d.to_string();
    }
    let low = e.message.to_ascii_lowercase();
    if let Some(p) = low.find("\\device\\") {
        let rest = e.message.get(p..).unwrap_or("");
        let end = rest.find([',', ' ', '.']).unwrap_or(rest.len());
        return rest.get(..end).unwrap_or(rest).to_string();
    }
    String::new()
}

/// Driver install / update: a one-line description.
pub fn driver_install(e: &Ev) -> String {
    let g = |ks: &[&str]| e.get_any(ks).map(|s| s.trim().to_string());
    let desc = g(&["DriverDescription", "DeviceDescription"]);
    let inf = g(&["DriverName", "DriverInfName"]);
    let ver = g(&["DriverVersion"]);
    let prov = g(&["DriverProvider"]);
    let dev = g(&["DeviceInstanceId", "DeviceInstanceID", "ServiceName"]);
    // Bus and hardware id only ("PCI\VEN_1022&DEV_1483"), not the instance part.
    let dev_short = dev.as_ref().map(|d| {
        let mut it = d.split('\\');
        let bus = it.next().unwrap_or("");
        let hw = it.next().unwrap_or("");
        let hw = hw.split("&SUBSYS").next().unwrap_or(hw);
        if hw.is_empty() {
            bus.to_string()
        } else {
            format!("{bus}\\{hw}")
        }
    });
    let mut parts: Vec<String> = Vec::new();
    if let Some(d) = desc {
        parts.push(d);
    }
    if let Some(i) = inf {
        parts.push(i);
    }
    if let Some(v) = ver {
        parts.push(format!("v{v}"));
    }
    if let Some(p) = prov {
        parts.push(format!("({p})"));
    }
    if !parts.is_empty()
        && let Some(d) = &dev_short
    {
        parts.push(format!("for {d}"));
    }
    if parts.is_empty() {
        if let Some(d) = dev {
            parts.push(d);
        } else if let Some(m) = e.message.lines().next() {
            parts.push(m.trim().to_string());
        } else {
            parts.push(format!("{} {}", e.provider, e.id));
        }
    }
    parts.join(" ")
}

/// MsiInstaller: (installed?, product).
pub fn msi(e: &Ev) -> Option<(bool, String)> {
    match e.id {
        1033 | 1034 | 1022 => {
            let name = e.field("ProductName", 0)?.trim().to_string();
            let ver = e.pos(1).map(str::trim).unwrap_or("");
            let status = e.pos(3).and_then(num).unwrap_or(0);
            if status != 0 {
                return None;
            }
            let p = if ver.is_empty() || e.id == 1034 {
                name
            } else {
                format!("{name} {ver}")
            };
            Some((e.id != 1034, p))
        }
        11707 | 11724 => {
            let t = e.pos(0).unwrap_or("").trim();
            let t = t.strip_prefix("Product:").unwrap_or(t).trim();
            let name = t.split(" -- ").next().unwrap_or(t).trim().to_string();
            (!name.is_empty()).then_some((e.id == 11707, name))
        }
        _ => None,
    }
}

/// Windows Update title.
pub fn update_title(e: &Ev) -> String {
    e.get_any(&["updateTitle", "UpdateTitle"])
        .map(str::to_string)
        .or_else(|| e.pos(0).map(str::to_string))
        .or_else(|| e.msg_after("the following update"))
        .unwrap_or_else(|| "?".into())
        .trim()
        .to_string()
}

/// Routine, high-frequency updates (Defender signatures) that are not relevant as "changes".
pub fn is_routine_update(title: &str) -> bool {
    let l = title.to_ascii_lowercase();
    l.contains("security intelligence update")
        || l.contains("kb2267602")
        || l.contains("definition update")
        || l.contains("malicious software removal")
        || l.contains("kb890830")
}

/// Store app update (`9NBLGGH4NNS1-Microsoft.DesktopAppInstaller`).
pub fn is_store_app(title: &str) -> bool {
    let t = title.trim();
    let first = t.split('-').next().unwrap_or("");
    first.len() == 12 && first.chars().all(|c| c.is_ascii_alphanumeric()) && t.contains('.')
}

/// Servicing (Setup log): package and target state.
pub fn servicing(e: &Ev) -> Option<(String, String)> {
    let pkg = e
        .get_any(&["PackageIdentifier", "PackageName"])
        .or_else(|| e.pos(0))
        .map(|s| s.trim().to_string())?;
    let state = e
        .get_any(&["IntendedPackageState", "TargetState"])
        .or_else(|| e.pos(2))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Some((pkg, state))
}
