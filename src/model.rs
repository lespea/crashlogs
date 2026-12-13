//! Shared data contract between collectors and analysis.
//!
//! Every path below is relative to the staging dir (= the archive root), uses `/` separators,
//! and is passed to `Ctx::path` / `Ctx::write_*` as is. Each const says which module writes
//! the file and in what format; `analysis.rs` reads them. A collector that cannot produce a
//! file simply does not write it: readers must treat every file as optional.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::target::Detection;

// ---------------------------------------------------------------------------------------------
// Top level (written by main / runner / analysis)
// ---------------------------------------------------------------------------------------------

/// contract: analysis.rs writes it. Human-readable findings; always the first archive entry.
pub const SUMMARY_TXT: &str = "SUMMARY.txt";
/// contract: analysis.rs writes it. Machine-readable findings (schema owned by analysis.rs).
pub const SUMMARY_JSON: &str = "summary.json";
/// contract: main.rs writes it after analysis. [`Manifest`] as pretty JSON.
pub const MANIFEST_JSON: &str = "manifest.json";
/// contract: ctx.rs writes it (every `Ctx::log` line). UTF-8 text, one line per message:
/// `<RFC3339 UTC> [<scope>] <message>`.
pub const COLLECTOR_LOG: &str = "collector.log";

// ---------------------------------------------------------------------------------------------
// events/ (eventlog.rs)
// ---------------------------------------------------------------------------------------------

/// contract: eventlog.rs. Raw `.evtx` per channel, file name from [`evtx_file_name`].
/// Live: `EvtExportLog` limited to the last `--days`; offline: verbatim copy of the file.
pub const EVENTS_RAW_DIR: &str = "events/raw";
/// contract: eventlog.rs. One [`KeyEvent`] JSON object per line (JSON Lines, UTF-8, `\n`),
/// only events matching [`KEY_EVENT_FILTERS`] within `--days`, sorted by time ascending.
pub const KEY_EVENTS_JSONL: &str = "events/key_events.jsonl";
/// contract: eventlog.rs. Same events as text timeline, one event per line:
/// `<time>  <level>  <provider>/<event_id>  <message, or key=value data when there is none>`.
pub const KEY_EVENTS_TXT: &str = "events/key_events.txt";

/// File name Windows itself uses for a channel's .evtx (`/` becomes `%4`), e.g.
/// `Microsoft-Windows-Kernel-Power%4Thermal-Operational.evtx`. Offline copies keep their
/// original names, so this mapping makes live exports and offline copies look the same.
pub fn evtx_file_name(channel: &str) -> String {
    format!("{}.evtx", channel.replace('/', "%4"))
}

// ---------------------------------------------------------------------------------------------
// dumps/, wer/ (files.rs)
// ---------------------------------------------------------------------------------------------

/// contract: files.rs. Copies of `<windows>\Minidump\*.dmp` (all of them).
pub const MINIDUMP_DIR: &str = "dumps/minidump";
/// contract: files.rs. `<windows>\LiveKernelReports\**`, newest 10 files, each <= 512 MB.
pub const LIVE_KERNEL_REPORTS_DIR: &str = "dumps/LiveKernelReports";
/// contract: files.rs. `<windows>\MEMORY.DMP`, only with `--include-full-dump`.
pub const MEMORY_DMP: &str = "dumps/MEMORY.DMP";
/// contract: files.rs. JSON array of [`FileInventoryEntry`] for every dump file found
/// (minidumps, MEMORY.DMP, LiveKernelReports), whether or not it was copied.
pub const DUMP_INVENTORY_JSON: &str = "dumps/inventory.json";
/// contract: files.rs. JSON array of [`FileInventoryEntry`] for every WER dump found
/// (ReportArchive/ReportQueue dumps and every profile's CrashDumps), copied or not.
pub const WER_INVENTORY_JSON: &str = "wer/inventory.json";
/// contract: files.rs. `ProgramData\Microsoft\Windows\WER\ReportArchive\**`.
pub const WER_REPORT_ARCHIVE_DIR: &str = "wer/ReportArchive";
/// contract: files.rs. `ProgramData\Microsoft\Windows\WER\ReportQueue\**`.
pub const WER_REPORT_QUEUE_DIR: &str = "wer/ReportQueue";
/// contract: files.rs. `wer/CrashDumps/<profile>/*` from `%LOCALAPPDATA%\CrashDumps` of
/// every profile.
pub const WER_CRASHDUMPS_DIR: &str = "wer/CrashDumps";

// ---------------------------------------------------------------------------------------------
// logs/ (files.rs: setupapi/CBS/dism; boot.rs: srt, ntbtlog, Panther)
// ---------------------------------------------------------------------------------------------

/// contract: files.rs. Verbatim copy of `<windows>\INF\setupapi.dev.log` (tail if huge).
pub const SETUPAPI_DEV_LOG: &str = "logs/setupapi.dev.log";
/// contract: files.rs. Verbatim copy of `<windows>\INF\setupapi.app.log` (tail if huge).
pub const SETUPAPI_APP_LOG: &str = "logs/setupapi.app.log";
/// contract: files.rs. Last 50 MB of `<windows>\Logs\CBS\CBS.log`.
pub const CBS_LOG: &str = "logs/CBS.log";
/// contract: files.rs. Last 20 MB of `<windows>\Logs\DISM\dism.log`.
pub const DISM_LOG: &str = "logs/dism.log";
/// contract: boot.rs. Verbatim copy of `<system32>\LogFiles\Srt\*` (SrtTrail.txt is the
/// Startup Repair log, UTF-16LE or UTF-8 as Windows wrote it).
pub const SRT_DIR: &str = "logs/srt";
/// contract: boot.rs. `<windows>\ntbtlog.txt` if boot logging was on (UTF-16LE usually).
pub const NTBTLOG_TXT: &str = "logs/ntbtlog.txt";
/// contract: boot.rs. `<windows>\Panther\*.log` (and `UnattendGC`), each <= 20 MB.
pub const PANTHER_DIR: &str = "logs/Panther";

// ---------------------------------------------------------------------------------------------
// boot/ (boot.rs)
// ---------------------------------------------------------------------------------------------

/// contract: boot.rs. `bcdedit /enum all` stdout decoded to UTF-8, stderr section appended by
/// `run_cmd_to_file`. Offline the same command is run (WinRE sees the firmware's system
/// store); boot.rs may add extra `/store` dumps as `boot/bcdedit_*.txt`.
pub const BCDEDIT_ENUM_ALL_TXT: &str = "boot/bcdedit_enum_all.txt";
/// contract: boot.rs. `reagentc /info` (live only; offline see [`REAGENT_XML`]).
pub const REAGENTC_INFO_TXT: &str = "boot/reagentc_info.txt";
/// contract: boot.rs. JSON array of [`FileInventoryEntry`] (metadata only) for `bootstat.dat`
/// and the registry hive files (+ .LOG1/.LOG2, RegBack). `bytes == 0` means corruption only
/// when `note` doesn't start with "not found" / "metadata unavailable:"; 0-byte RegBack is
/// normal since Windows 10 1803.
pub const BOOTSTAT_JSON: &str = "boot/bootstat.json";
/// contract: boot.rs. `chkdsk <drive> /scan` output, only with `--deep`.
pub const CHKDSK_SCAN_TXT: &str = "boot/chkdsk_scan.txt";
/// contract: boot.rs. `collectors::boot::SrtTrail` as pretty JSON: `SrtTrail.txt` parsed into
/// sessions. Only written when an SrtTrail file was copied (zero sessions if non-English).
pub const SRT_SESSIONS_JSON: &str = "boot/srt_sessions.json";
/// contract: boot.rs. Verbatim copy of the target's `<system32>\Recovery\ReAgent.xml`
/// (WinRE configuration), both modes.
pub const REAGENT_XML: &str = "boot/ReAgent.xml";
/// contract: boot.rs (offline only). `bcdedit /store <root>\Boot\BCD /enum all /v` when the
/// target volume has its own BCD store (legacy BIOS installs).
pub const BCDEDIT_TARGET_STORE_TXT: &str = "boot/bcdedit_store_target_root.txt";

// ---------------------------------------------------------------------------------------------
// system/ (sysinfo.rs)
// ---------------------------------------------------------------------------------------------

/// contract: sysinfo.rs. `systeminfo` (live only).
pub const SYSTEMINFO_TXT: &str = "system/systeminfo.txt";
/// contract: sysinfo.rs. `msinfo32 /nfo` (live only, slow).
pub const MSINFO32_NFO: &str = "system/msinfo32.nfo";
/// contract: sysinfo.rs. `dxdiag /t` (live only, slow).
pub const DXDIAG_TXT: &str = "system/dxdiag.txt";
/// contract: sysinfo.rs. `driverquery /v /fo csv` (live only).
pub const DRIVERQUERY_CSV: &str = "system/driverquery.csv";
/// contract: sysinfo.rs. `pnputil /enum-drivers`.
pub const PNPUTIL_DRIVERS_TXT: &str = "system/pnputil_drivers.txt";
/// contract: sysinfo.rs. `pnputil /enum-devices /problem` (live only).
pub const PNPUTIL_PROBLEM_DEVICES_TXT: &str = "system/pnputil_problem_devices.txt";
/// contract: sysinfo.rs. `tasklist /v` (live only).
pub const TASKLIST_TXT: &str = "system/tasklist.txt";
/// contract: sysinfo.rs. JSON array of [`ServiceEntry`] (services AND kernel drivers);
/// live from the registry/SCM, offline from the SYSTEM hive copy.
pub const SERVICES_JSON: &str = "system/services.json";
/// contract: sysinfo.rs. JSON array of [`InstalledProgram`] (Uninstall keys, both views).
pub const INSTALLED_PROGRAMS_JSON: &str = "system/installed_programs.json";
/// contract: sysinfo.rs. JSON array from `Get-HotFix` (live) or `dism /get-packages` parse.
pub const HOTFIXES_JSON: &str = "system/hotfixes.json";
/// contract: sysinfo.rs. `dism /image:<root> /get-packages` (offline only).
pub const DISM_PACKAGES_TXT: &str = "system/dism_packages.txt";
/// contract: sysinfo.rs. `verifier /querysettings` (live only).
pub const VERIFIER_TXT: &str = "system/verifier.txt";
/// contract: sysinfo.rs. `powercfg /a` (live only). Other `system/powercfg_*` files are free-form.
pub const POWERCFG_A_TXT: &str = "system/powercfg_a.txt";
/// contract: sysinfo.rs. `ipconfig /all` (live only).
pub const IPCONFIG_TXT: &str = "system/ipconfig.txt";
/// contract: sysinfo.rs. Environment variables of this process, `NAME=value` per line.
pub const ENV_TXT: &str = "system/env.txt";
/// contract: sysinfo.rs. JSON object: pending-reboot indicators found
/// (`{"RebootPending": true, "PendingFileRenameOperations": [...], ...}`), live and offline.
pub const PENDING_REBOOT_JSON: &str = "system/pending_reboot.json";
/// contract: sysinfo.rs. `system/cim/<Class>.json` (live only), see [`cim_path`].
pub const CIM_DIR: &str = "system/cim";

/// CIM classes sysinfo.rs queries (file name = class name). Content of each file is the
/// JSON array produced by `Ctx::powershell_json` (always an array, `-Depth 4`).
/// `Win32_PnPEntity` only holds devices with `ConfigManagerErrorCode != 0`.
pub const CIM_CLASSES: &[&str] = &[
    "Win32_BIOS",
    "Win32_BaseBoard",
    "Win32_Processor",
    "Win32_PhysicalMemory",
    "Win32_VideoController",
    "Win32_DiskDrive",
    "MSFT_PhysicalDisk",
    "MSFT_StorageReliabilityCounter",
    "Win32_Volume",
    "Win32_PnPEntity",
    "Win32_ReliabilityRecords",
    "Win32_OperatingSystem",
    "Win32_ComputerSystem",
    "Win32_PageFileUsage",
    "MSFT_MpComputerStatus",
    "MSAcpi_ThermalZoneTemperature",
];

/// `system/cim/<class>.json`.
pub fn cim_path(class: &str) -> String {
    format!("{CIM_DIR}/{class}.json")
}

// ---------------------------------------------------------------------------------------------
// registry/ (sysinfo.rs)
// ---------------------------------------------------------------------------------------------

/// contract: sysinfo.rs. Raw `reg export` dumps (`registry/<Name>.reg`, UTF-16LE as written
/// by reg.exe), live only: CrashControl, MemoryManagement, GraphicsDrivers, WER, Uninstall,
/// Run, BIOS.
pub const REGISTRY_DIR: &str = "registry";
/// contract: sysinfo.rs. [`RegistryValues`] of `SYSTEM\CurrentControlSet\Control\CrashControl`
/// (offline: from the hive copy, `ControlSet00N` resolved via `Select\Current`).
pub const REG_CRASH_CONTROL_JSON: &str = "registry/CrashControl.json";
/// contract: sysinfo.rs. [`RegistryValues`] of `...\Session Manager\Memory Management`
/// (PagingFiles etc.).
pub const REG_MEMORY_MANAGEMENT_JSON: &str = "registry/MemoryManagement.json";
/// contract: sysinfo.rs. [`RegistryValues`] of `...\Control\GraphicsDrivers` (TDR settings).
pub const REG_GRAPHICS_DRIVERS_JSON: &str = "registry/GraphicsDrivers.json";
/// contract: sysinfo.rs. [`RegistryValues`] of `HARDWARE\DESCRIPTION\System\BIOS` (live) or
/// `SYSTEM\HardwareConfig\Current` (offline).
pub const REG_BIOS_JSON: &str = "registry/BIOS.json";
/// contract: sysinfo.rs. [`RegistryValues`] of
/// `SOFTWARE\Microsoft\Windows NT\CurrentVersion` (ProductName, CurrentBuild, UBR, ...).
pub const REG_OS_VERSION_JSON: &str = "registry/CurrentVersion.json";
/// contract: sysinfo.rs. [`RegistryValues`] of the target's ComputerName key (`ComputerName`).
pub const REG_COMPUTER_NAME_JSON: &str = "registry/ComputerName.json";

// ---------------------------------------------------------------------------------------------
// Shared record types
// ---------------------------------------------------------------------------------------------

/// One rendered event, one line of [`KEY_EVENTS_JSONL`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEvent {
    /// `TimeCreated/@SystemTime` as RFC3339 UTC, e.g. `2026-12-01T08:15:30.123Z`.
    pub time: String,
    /// Channel name, e.g. `System`, `Microsoft-Windows-Kernel-WHEA/Errors`.
    pub channel: String,
    /// `Provider/@Name`, e.g. `Microsoft-Windows-Kernel-Power`.
    pub provider: String,
    pub event_id: u32,
    /// `Critical` | `Error` | `Warning` | `Information` | `Verbose`, or the raw number.
    pub level: String,
    pub record_id: u64,
    pub computer: String,
    /// `EvtFormatMessage` text; empty offline (the evtx crate has no message tables).
    #[serde(default)]
    pub message: String,
    /// `EventData/Data` (or `UserData` leaves) as name → value. Unnamed values are keyed
    /// `Data0`, `Data1`, ... Numbers keep the textual form Windows renders (`0x...` for hex).
    #[serde(default)]
    pub data: BTreeMap<String, String>,
}

/// One row of [`KEY_EVENT_FILTERS`]: events of `provider` in `channel` whose id is in
/// `event_ids` (empty slice = every id of that provider). Provider match is
/// case-insensitive and exact.
#[derive(Debug, Clone, Copy)]
pub struct KeyEventFilter {
    pub channel: &'static str,
    pub provider: &'static str,
    pub event_ids: &'static [u32],
    pub meaning: &'static str,
}

impl KeyEventFilter {
    pub fn matches(&self, channel: &str, provider: &str, event_id: u32) -> bool {
        self.channel.eq_ignore_ascii_case(channel)
            && self.provider.eq_ignore_ascii_case(provider)
            && (self.event_ids.is_empty() || self.event_ids.contains(&event_id))
    }
}

/// Is this event one of the key events? (any row of [`KEY_EVENT_FILTERS`] matches)
pub fn is_key_event(channel: &str, provider: &str, event_id: u32) -> bool {
    KEY_EVENT_FILTERS
        .iter()
        .any(|f| f.matches(channel, provider, event_id))
}

/// Rows of [`KEY_EVENT_FILTERS`] for one channel (to build a per-channel XPath query).
pub fn key_event_filters_for(channel: &str) -> impl Iterator<Item = &'static KeyEventFilter> + '_ {
    KEY_EVENT_FILTERS
        .iter()
        .filter(move |f| f.channel.eq_ignore_ascii_case(channel))
}

const fn kf(
    channel: &'static str,
    provider: &'static str,
    event_ids: &'static [u32],
    meaning: &'static str,
) -> KeyEventFilter {
    KeyEventFilter {
        channel,
        provider,
        event_ids,
        meaning,
    }
}

/// The key-events table of PLAN.md as data. Providers that changed names across Windows
/// versions are listed once per name.
#[rustfmt::skip]
pub const KEY_EVENT_FILTERS: &[KeyEventFilter] = &[
    kf("System", "Microsoft-Windows-Kernel-Power", &[41], "unexpected reboot (BugcheckCode 0 = power loss/hang)"),
    kf("System", "Microsoft-Windows-Kernel-Power", &[125, 137], "thermal event"),
    kf("Microsoft-Windows-Kernel-Power/Thermal-Operational", "Microsoft-Windows-Kernel-Power", &[], "thermal event"),
    kf("System", "EventLog", &[6008], "previous shutdown was unexpected"),
    kf("System", "Microsoft-Windows-WER-SystemErrorReporting", &[1001], "BugCheck: BSOD with code and dump path"),
    kf("Application", "Windows Error Reporting", &[1001], "WER report (BlueScreen and app crashes)"),
    kf("System", "Microsoft-Windows-WHEA-Logger", &[1, 17, 18, 19, 47], "hardware error (CPU/cache/RAM/PCIe)"),
    kf("Microsoft-Windows-Kernel-WHEA/Errors", "Microsoft-Windows-WHEA-Logger", &[], "hardware error"),
    kf("Microsoft-Windows-Kernel-WHEA/Operational", "Microsoft-Windows-WHEA-Logger", &[], "hardware error"),
    kf("System", "Display", &[4101], "GPU driver timeout/reset (TDR)"),
    kf("System", "nvlddmkm", &[13, 14, 153], "NVIDIA driver error/TDR"),
    kf("System", "amdkmdag", &[], "AMD driver error/TDR"),
    kf("System", "disk", &[7, 51, 153], "disk error (bad block / paging error / retried IO)"),
    kf("System", "Ntfs", &[55, 98, 137], "NTFS corruption/error"),
    kf("System", "Microsoft-Windows-Ntfs", &[55, 98, 137], "NTFS corruption/error"),
    kf("System", "volmgr", &[45, 46, 161], "volmgr: dump device problem (161 = dump creation failed)"),
    kf("Application", "Application Error", &[1000], "application crash"),
    kf("Application", "Application Hang", &[1002], "application hang"),
    kf("System", "Service Control Manager", &[7031, 7034], "service crashed"),
    kf("System", "Microsoft-Windows-Kernel-General", &[12, 13], "OS start / shutdown time"),
    kf("System", "Microsoft-Windows-Kernel-Boot", &[20, 27, 30, 153], "boot phase / boot type"),
    kf("Microsoft-Windows-Kernel-Boot/Operational", "Microsoft-Windows-Kernel-Boot", &[20, 27, 30, 153], "boot phase / boot type"),
    kf("System", "Microsoft-Windows-Kernel-PnP", &[219], "driver failed to load at boot"),
    kf("System", "Microsoft-Windows-MemoryDiagnostics-Results", &[1101, 1201], "Windows Memory Diagnostic result"),
    kf("Microsoft-Windows-MemoryDiagnostics-Results/Debug", "Microsoft-Windows-MemoryDiagnostics-Results", &[1101, 1201], "Windows Memory Diagnostic result"),
    kf("System", "Microsoft-Windows-Resource-Exhaustion-Detector", &[2004], "low virtual memory"),
    kf("Application", "Microsoft-Windows-Wininit", &[1001], "boot-time chkdsk result"),
    kf("Application", "Wininit", &[1001], "boot-time chkdsk result"),
    kf("Application", "Chkdsk", &[26212, 26214, 26226], "chkdsk result"),
    kf("System", "User32", &[1074], "clean restart/shutdown (who initiated it)"),
    kf("System", "Microsoft-Windows-WindowsUpdateClient", &[19, 20], "update installed (19) / failed (20)"),
    kf("Setup", "Microsoft-Windows-Servicing", &[2, 4], "package install state change / reboot required"),
];

/// Metadata of a file the tool saw (copied or not). Used by [`DUMP_INVENTORY_JSON`] and
/// [`BOOTSTAT_JSON`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInventoryEntry {
    /// Original path on the target system.
    pub source: String,
    pub bytes: u64,
    /// Last write time, RFC3339 UTC (empty if unknown).
    pub modified: String,
    /// Archive-relative path if copied, `None` if skipped.
    pub copied_to: Option<String>,
    /// Why it was skipped/truncated, if it was.
    #[serde(default)]
    pub note: String,
}

/// One service or driver of [`SERVICES_JSON`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEntry {
    /// Key name under `Services`.
    pub name: String,
    pub display_name: String,
    /// `kernel_driver` | `fs_driver` | `own_process` | `share_process` | `other:<n>`.
    pub kind: String,
    /// `boot` | `system` | `auto` | `manual` | `disabled` | `other:<n>`.
    pub start: String,
    /// `running` | `stopped` | ... live; `None` offline.
    pub state: Option<String>,
    /// `ImagePath` as stored (may contain `\SystemRoot\` or `system32\...`).
    pub image_path: String,
    /// Resolved binary on the target if found.
    pub binary: Option<String>,
    /// Binary's CompanyName / FileVersion / last write time if read; empty otherwise.
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub file_version: String,
    #[serde(default)]
    pub file_modified: String,
}

/// One entry of [`INSTALLED_PROGRAMS_JSON`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledProgram {
    pub name: String,
    pub version: String,
    pub publisher: String,
    /// `InstallDate` as stored (usually `YYYYMMDD`), empty if missing.
    pub install_date: String,
    /// `HKLM64` | `HKLM32` | `HKU\<sid>`.
    pub scope: String,
}

/// Registry key dump for the `registry/*.json` files: value name → value.
/// REG_DWORD/QWORD → number, REG_SZ/EXPAND_SZ → string, REG_MULTI_SZ → array of strings,
/// REG_BINARY → lowercase hex string. The default value is keyed `(Default)`.
pub type RegistryValues = BTreeMap<String, serde_json::Value>;

// ---------------------------------------------------------------------------------------------
// Manifest (main.rs + runner.rs write; analysis.rs reads)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Archive-relative path with `/` separators.
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorEntry {
    pub name: String,
    pub status: Status,
    pub duration_ms: u64,
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Error text (fail), panic message, skip reason, or timeout description.
    pub error: Option<String>,
    /// Files this collector created (via `Ctx::path`/`Ctx::dir` and the helpers on top).
    #[serde(default)]
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Options {
    pub days: u32,
    pub level: i32,
    pub include_full_dump: bool,
    pub include_security: bool,
    pub deep: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Totals {
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub tool: String,
    pub version: String,
    pub args: Vec<String>,
    /// Host name of the machine running the tool (WinPE's `MININT-...` when offline).
    pub host: String,
    pub elevated: bool,
    /// RFC3339 UTC.
    pub started: String,
    pub finished: String,
    pub duration_ms: u64,
    pub detection: Detection,
    pub options: Options,
    pub output_dir: String,
    pub output_dir_reason: String,
    pub collectors: Vec<CollectorEntry>,
    /// Status of the analysis step (`name` = "analysis"), filled in after it ran.
    pub analysis: Option<CollectorEntry>,
    /// Size of the staging dir when the manifest was written (excludes manifest.json).
    pub totals: Totals,
}
