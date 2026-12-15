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

/// contract: analysis.rs writes it. Human-readable findings. Archived near the END (see
/// [`FINAL_ENTRIES`]): the archive is streamed while collectors run, so it can't be first.
pub const SUMMARY_TXT: &str = "SUMMARY.txt";
/// contract: analysis.rs writes it. Machine-readable findings (schema owned by analysis.rs).
pub const SUMMARY_JSON: &str = "summary.json";
/// contract: main.rs writes it after analysis: [`Manifest`] as pretty JSON, plus the extra
/// top-level keys of [`RunInfo`] (flattened in by [`ManifestFile`]).
pub const MANIFEST_JSON: &str = "manifest.json";
/// contract: ctx.rs writes it (every `Ctx::log` line). UTF-8 text, one line per message:
/// `<RFC3339 UTC> [<scope>] <message>`.
pub const COLLECTOR_LOG: &str = "collector.log";

/// Archive order. The `.tar.zst` is written by a streaming writer thread while collectors run:
/// 1. each collector's files, appended as soon as that collector finishes (ok/warn/fail), in
///    finishing order; then deleted from staging unless [`is_analysis_input`];
/// 2. files of collectors that timed out (best effort, marked "possibly incomplete" in the
///    manifest), then any unattributed leftovers in staging;
/// 3. these four, in this order, as the LAST entries.
///
/// The same path is never added twice. On FAT/FAT32 output volumes the archive is split into
/// parts (`<name>.tar.zst`, `<name>-part2.tar.zst`, ...), each a complete tar.zst.
pub const FINAL_ENTRIES: [&str; 4] = [SUMMARY_TXT, SUMMARY_JSON, MANIFEST_JSON, COLLECTOR_LOG];

/// Files analysis.rs reads. They are archived as soon as their collector finishes like
/// everything else, but only deleted from staging after analysis has run (at the very end).
/// Syntax: an entry ending in `/` matches everything below that directory; `*` matches any
/// characters except `/`; anything else must match exactly. See [`is_analysis_input`].
pub const ANALYSIS_INPUTS: &[&str] = &[
    "events/key_events.*",
    "system/cim/",
    "system/*.json",
    "system/*.error.txt",
    "system/verifier.txt",
    "registry/*.json",
    "registry/*.error.txt",
    "boot/",
    "dumps/inventory.json",
    "wer/inventory.json",
    "logs/srt/",
    "logs/setupapi.dev.log",
    "stress/",
];

/// Does `rel` (archive-relative, `/` separators) match [`ANALYSIS_INPUTS`]? Case-insensitive.
pub fn is_analysis_input(rel: &str) -> bool {
    let rel = rel.to_ascii_lowercase();
    ANALYSIS_INPUTS.iter().any(|pat| {
        let pat = pat.to_ascii_lowercase();
        if pat.ends_with('/') {
            rel.starts_with(&pat)
        } else {
            glob_match(&pat, &rel)
        }
    })
}

/// `*` = any run of characters except `/`.
fn glob_match(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((head, tail)) => {
            let Some(rest) = s.strip_prefix(head) else {
                return false;
            };
            // Try every split point that doesn't cross a '/'.
            let mut i = 0;
            loop {
                if glob_match(tail, &rest[i..]) {
                    return true;
                }
                match rest[i..].chars().next() {
                    Some('/') | None => return false,
                    Some(c) => i += c.len_utf8(),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// stress/ (collectors/stress_prev.rs)
// ---------------------------------------------------------------------------------------------

/// contract: collectors/stress_prev.rs. Copies of the `crashlogs-*-stress.txt` files that
/// earlier runs left in the output locations (format: see `crate::formats::stress`), newest 5 by
/// modification time, each <= 1 MiB (head), under their original file names.
pub const STRESS_DIR: &str = "stress";
/// contract: collectors/stress_prev.rs. JSON array of the file names copied into
/// [`STRESS_DIR`], newest first; `[]` when no earlier stability test was found.
pub const STRESS_INDEX_JSON: &str = "stress/index.json";

// ---------------------------------------------------------------------------------------------
// events/ (eventlog.rs)
// ---------------------------------------------------------------------------------------------

/// contract: eventlog.rs. Raw `.evtx` per channel, file name from [`evtx_file_name`].
/// Live: `EvtExportLog` limited to the last `--days`; offline: verbatim copy of the file
/// (files > 1 GiB are not copied; key events are still parsed from the original).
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

/// contract: files.rs. Copies of `<windows>\Minidump\*.dmp`, newest 50, each <= 64 MB.
pub const MINIDUMP_DIR: &str = "dumps/minidump";
/// contract: files.rs. `<windows>\LiveKernelReports\**`, newest 10 files, each <= 512 MB.
pub const LIVE_KERNEL_REPORTS_DIR: &str = "dumps/LiveKernelReports";
/// contract: files.rs. `<windows>\MEMORY.DMP`, not with `--lite`.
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
/// every profile: newest 20 per profile, 40 total across profiles.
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
/// contract: boot.rs, not with `--lite`. Read-only disk check of the target volume in
/// `===== <command> =====` sections: `fsutil dirty query X:`, `fsutil repair state X:`, then
/// plain `chkdsk X:` (no switches, i.e. read-only). Collector "Disk check (read-only chkdsk,
/// fsutil)".
pub const CHKDSK_SCAN_TXT: &str = "boot/chkdsk_scan.txt";
/// contract: boot.rs. `collectors::boot::SrtTrail` as pretty JSON: `SrtTrail.txt` parsed into
/// sessions. Only written when an SrtTrail file was copied (zero sessions if non-English).
pub const SRT_SESSIONS_JSON: &str = "boot/srt_sessions.json";
/// contract: boot.rs. Verbatim copy of the target's `<system32>\Recovery\ReAgent.xml`
/// (WinRE configuration), both modes.
pub const REAGENT_XML: &str = "boot/ReAgent.xml";
/// contract: boot.rs (offline only). `bcdedit /store <copy> /enum all /v` when the target
/// volume has its own BCD store (legacy BIOS installs); `<copy>` is a temporary COPY of
/// `<root>\Boot\BCD`, the original is never opened by bcdedit.
pub const BCDEDIT_TARGET_STORE_TXT: &str = "boot/bcdedit_store_target_root.txt";

// ---------------------------------------------------------------------------------------------
// system/ (sysinfo.rs)
// ---------------------------------------------------------------------------------------------

/// contract: sysinfo.rs. `systeminfo` (live only).
pub const SYSTEMINFO_TXT: &str = "system/systeminfo.txt";
/// contract: sysinfo.rs. `msinfo32 /nfo` (live, not with `--lite`, slow).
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
/// contract: sysinfo.rs. JSON array. Live: `Get-HotFix`; offline: CBS packages from the
/// SOFTWARE hive copy (default) or a `dism /get-packages` parse (default; `--lite` uses the hive).
pub const HOTFIXES_JSON: &str = "system/hotfixes.json";
/// contract: sysinfo.rs. `dism /image:<root> /get-packages` (offline, not with `--lite`).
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
/// contract: smart.rs (live and offline). JSON array, one object per `\\.\PhysicalDriveN`
/// that opened: `{"disk":"PhysicalDrive0","model","serial","firmware","bus","size_bytes"?,
/// "method":"nvme-log"|"ata-smart"|"ata-passthrough"|null,"error"?,"nvme"?:{..},"ata"?:[..]}`.
/// `error` (why SMART was not read; starts with `access denied` when admin rights are
/// missing) is set when neither `nvme` nor `ata` is. See `collectors::smart::SmartDisk`.
pub const SMART_JSON: &str = "system/smart.json";
/// contract: sysinfo.rs. `system/cim/<Class>.json` (live only), see [`cim_path`].
pub const CIM_DIR: &str = "system/cim";

/// contract: main.rs via `sensors::Sampler` (scope [`SENSORS_SCOPE`]), both modes. CSV
/// (UTF-8, `\n`), one row every 2 s while the collectors run: `time,t_ms,cpu_util_pct,
/// cpu_perf_pct,effective_mhz,max_mhz,min_core_mhz,max_core_mhz,avail_mem_mb,commit_pct`
/// then `thermal_<zone>_c` per ACPI thermal zone; empty cell = source unavailable.
pub const SENSORS_CSV: &str = "system/sensors.csv";
/// contract: main.rs. `sensors::SamplerSummary` as pretty JSON (written when the sampler
/// stops, right after the collectors finished).
pub const SENSORS_SUMMARY_JSON: &str = "system/sensors_summary.json";
/// Manifest/log scope (and manifest collector name) of the background sensor sampler.
pub const SENSORS_SCOPE: &str = "Sensors (background sampler)";
/// contract: collectors/smbios.rs, both modes (same hardware). `collectors::smbios::SmbiosInfo`
/// as pretty JSON: BIOS (type 0), system (1), baseboard (2) and every memory device (17) of
/// the raw SMBIOS table (`GetSystemFirmwareTable('RSMB')`).
pub const SMBIOS_MEMORY_JSON: &str = "system/smbios_memory.json";
/// contract: collectors/hwinfo.rs. HWiNFO sensor-log CSVs the user saved (exe dir, profiles'
/// Desktop/Downloads/Documents, HWiNFO's install dir): newest 3 within `--days`, each the
/// last 64 MB (`<name>.header.csv` holds the header line when the copy was cut).
pub const HWINFO_DIR: &str = "logs/hwinfo";
/// contract: collectors/hwinfo.rs. `collectors::hwinfo::HwinfoSummary` as pretty JSON;
/// written even when no log was found (`files` empty).
pub const HWINFO_SUMMARY_JSON: &str = "system/hwinfo_summary.json";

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
    kf("System", "Microsoft-Windows-MemoryDiagnostics-Results", &[1101, 1102, 1201, 1202], "Windows Memory Diagnostic result"),
    kf("Microsoft-Windows-MemoryDiagnostics-Results/Debug", "Microsoft-Windows-MemoryDiagnostics-Results", &[1101, 1102, 1201, 1202], "Windows Memory Diagnostic result"),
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
    /// Set when something is off with this file: `truncated: <read error>` (zero-filled to
    /// its declared size in the archive), `possibly incomplete: ...` (collector timed out),
    /// `not archived: <why>`, `split into N pieces ...`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
    /// --lite: the three below are off.
    #[serde(default)]
    pub lite: bool,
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
    /// Files and uncompressed bytes archived before manifest.json (everything except
    /// manifest.json and collector.log; SUMMARY.txt/summary.json included).
    pub totals: Totals,
}

/// Extra top-level keys of manifest.json, kept out of [`Manifest`] so struct literals of it
/// elsewhere keep compiling. Written via [`ManifestFile`]; readers may ignore them.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunInfo {
    pub staging: StagingInfo,
    pub archive: ArchiveMeta,
    /// `--jobs`: how many collectors may run at once.
    pub jobs: u32,
    /// Files found in staging that no collector claimed (archived anyway).
    #[serde(default)]
    pub unattributed_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StagingInfo {
    pub dir: String,
    /// Why this location; set to a warning when staging had to go on the offline target.
    pub reason: String,
    pub warning: Option<String>,
    /// Byte budget for copies into staging (bytes present at once, not total archived).
    pub budget_bytes: u64,
    /// Free space kept on the staging volume.
    pub reserve_bytes: u64,
    /// Highest number of budgeted bytes present in staging at once.
    pub peak_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveMeta {
    pub level: i32,
    /// Part size limit (set on FAT/FAT32 output volumes), `None` = one file.
    pub max_part_bytes: Option<u64>,
    pub max_total_bytes: u64,
    /// File system of the output volume (`NTFS`, `FAT32`, ...), if known.
    pub output_fs: Option<String>,
    /// Parts written so far (file names), when manifest.json was written.
    pub parts: Vec<String>,
    /// See [`FINAL_ENTRIES`].
    pub order: String,
    /// Files that could not be archived (path, why).
    #[serde(default)]
    pub skipped: Vec<(String, String)>,
}

/// What main.rs serializes to manifest.json: [`Manifest`] with [`RunInfo`] flattened in.
#[derive(Debug, Serialize)]
pub struct ManifestFile<'a> {
    #[serde(flatten)]
    pub manifest: &'a Manifest,
    #[serde(flatten)]
    pub run: &'a RunInfo,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_inputs() {
        for yes in [
            "events/key_events.jsonl",
            "events/key_events.txt",
            "system/cim/Win32_BIOS.json",
            "system/services.json",
            "system/sensors_summary.json",
            "system/smbios_memory.json",
            "system/hwinfo_summary.json",
            "system/hotfixes.json.error.txt",
            "system/verifier.txt",
            "registry/CrashControl.json",
            "boot/bcdedit_enum_all.txt",
            "dumps/inventory.json",
            "wer/inventory.json",
            "logs/srt/SrtTrail.txt",
            "logs/setupapi.dev.log",
        ] {
            assert!(is_analysis_input(yes), "{yes}");
        }
        for no in [
            "events/raw/System.evtx",
            "system/msinfo32.nfo",
            "system/sensors.csv",
            "logs/hwinfo/HWiNFO64.CSV",
            "system/sub/x.json",
            "registry/Run.reg",
            "dumps/minidump/a.dmp",
            "logs/CBS.log",
            "SUMMARY.txt",
        ] {
            assert!(!is_analysis_input(no), "{no}");
        }
    }

    #[test]
    fn memory_diagnostic_ids() {
        for id in [1101, 1102, 1201, 1202] {
            assert!(is_key_event(
                "System",
                "Microsoft-Windows-MemoryDiagnostics-Results",
                id
            ));
        }
    }
}
