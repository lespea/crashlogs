//! Embedded knowledge: kernel drivers and programs that are known BSOD sources, known
//! vulnerable drivers, or tools that change hardware settings (overclock, fan/RGB control).
//!
//! One line of reason per entry; the reason is shown in REPORT.md as is. "vulnerable" marks
//! drivers listed by LOLDrivers / Microsoft's recommended vulnerable driver block rules (at
//! least for some versions; the archive has no hashes, so the exact version is not checked).
//!
//! Matching:
//! - [`KNOWN_DRIVERS`]: exact service name or binary file stem, lowercase; a trailing `*`
//!   makes it a prefix match.
//! - [`KNOWN_SOFTWARE`]: substring of the *normalized* text (lowercase ASCII letters and
//!   digits only) of program names, Run entries, service names and process names; a leading
//!   `=` requires the whole normalized text to be equal.

use serde::Serialize;

use crate::report::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    AntiCheat,
    Overclocking,
    MonitoringRgb,
    Virtualization,
    Network,
    Antivirus,
    Storage,
    Audio,
    Peripheral,
    Optimizer,
    LowLevelIo,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::AntiCheat => "anti-cheat",
            Category::Overclocking => "overclocking/tuning",
            Category::MonitoringRgb => "monitoring/fan/RGB",
            Category::Virtualization => "virtualization/emulator",
            Category::Network => "VPN/network filter",
            Category::Antivirus => "antivirus",
            Category::Storage => "storage",
            Category::Audio => "audio",
            Category::Peripheral => "peripheral software",
            Category::Optimizer => "optimizer/driver updater",
            Category::LowLevelIo => "low-level I/O driver",
        }
    }
}

#[derive(Debug)]
pub struct KnownDriver {
    pub names: &'static [&'static str],
    pub product: &'static str,
    pub category: Category,
    pub vulnerable: bool,
    pub severity: Severity,
    pub score: u32,
    pub reason: &'static str,
}

#[derive(Debug)]
pub struct KnownSoftware {
    pub patterns: &'static [&'static str],
    pub product: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub score: u32,
    pub reason: &'static str,
}

use Category::*;
use Severity::{Note, Warn};

const fn d(
    names: &'static [&'static str],
    product: &'static str,
    category: Category,
    vulnerable: bool,
    severity: Severity,
    score: u32,
    reason: &'static str,
) -> KnownDriver {
    KnownDriver {
        names,
        product,
        category,
        vulnerable,
        severity,
        score,
        reason,
    }
}

const fn s(
    patterns: &'static [&'static str],
    product: &'static str,
    category: Category,
    severity: Severity,
    score: u32,
    reason: &'static str,
) -> KnownSoftware {
    KnownSoftware {
        patterns,
        product,
        category,
        severity,
        score,
        reason,
    }
}

/// Company name of WinRing0 builds (often renamed by the tools that bundle them).
pub const WINRING0_COMPANY: &str = "openlibsys";

#[rustfmt::skip]
pub const KNOWN_DRIVERS: &[KnownDriver] = &[
    // --- anti-cheat ---
    d(&["vgk"], "Riot Vanguard", AntiCheat, false, Warn, 4, "boot-start kernel anti-cheat; a frequent name in BSODs, and it turns marginal RAM/CPU overclocks (EXPO, Curve Optimizer) into crashes"),
    d(&["faceit"], "FACEIT anti-cheat", AntiCheat, false, Note, 2, "boot-start kernel anti-cheat with a history of BSOD/compatibility issues"),
    d(&["easyanticheat*"], "EasyAntiCheat", AntiCheat, false, Note, 1, "kernel anti-cheat loaded while games run; occasionally named in game-time BSODs"),
    d(&["bedaisy"], "BattlEye", AntiCheat, false, Note, 1, "kernel anti-cheat loaded while games run; occasionally named in game-time BSODs"),
    d(&["eaanticheat*"], "EA Javelin anti-cheat", AntiCheat, false, Note, 1, "kernel anti-cheat loaded while EA games run"),
    d(&["atvi-randgrid*"], "Activision Ricochet anti-cheat", AntiCheat, false, Note, 1, "kernel anti-cheat loaded while Call of Duty runs"),
    d(&["ace-base*", "ace-game*", "ace-core*", "acebase*"], "Tencent ACE anti-cheat", AntiCheat, false, Note, 2, "kernel anti-cheat with reports of BSODs and performance issues"),
    d(&["npptnt*", "dump_wmimmc", "npggnt*"], "nProtect GameGuard", AntiCheat, false, Note, 2, "old-style kernel anti-cheat with a long BSOD history"),
    d(&["xhunter*"], "XIGNCODE3 anti-cheat", AntiCheat, false, Note, 2, "kernel anti-cheat with a BSOD history"),
    d(&["mhyprot*"], "miHoYo anti-cheat (mhyprot)", AntiCheat, true, Note, 2, "known-vulnerable anti-cheat driver (abused by malware)"),
    d(&["pnkbstrk"], "PunkBuster", AntiCheat, false, Note, 1, "legacy anti-cheat kernel component"),
    // --- overclocking / tuning ---
    d(&["amdryzenmasterdriver*"], "AMD Ryzen Master", Overclocking, false, Note, 2, "Ryzen Master is installed: it can apply CPU/memory overclocks (PBO, Curve Optimizer) from Windows; old versions are vulnerable (CVE-2020-12928)"),
    d(&["rtcore64", "rtcore32"], "MSI Afterburner / RivaTuner", Overclocking, true, Warn, 2, "known-vulnerable driver (CVE-2019-16098, on the Microsoft blocklist); Afterburner also applies GPU overclocks/undervolts"),
    d(&["throttlestop"], "ThrottleStop", Overclocking, true, Note, 2, "CPU undervolt/limit tool; its driver is known-vulnerable (abused by malware 2025)"),
    d(&["xtu3service*", "xtucomponent*", "iocbios*"], "Intel XTU", Overclocking, false, Note, 2, "Intel Extreme Tuning Utility can apply CPU overclocks/undervolts at boot"),
    d(&["pdfwkrnl"], "AMD PDFW kernel driver", Overclocking, true, Note, 1, "known-vulnerable AMD utility driver"),
    d(&["amifldrv*"], "AMI BIOS flash driver", LowLevelIo, true, Note, 1, "BIOS flashing driver left behind by a flash tool; known-vulnerable"),
    // --- monitoring / fan / RGB ---
    d(&["winring0*"], "WinRing0", MonitoringRgb, true, Warn, 3, "unmaintained raw hardware access driver (CVE-2020-14979, detected by Defender); used by fan/RGB/monitoring tools that poke SMBus/EC registers"),
    d(&["cpuz*"], "CPUID CPU-Z/HWMonitor driver", MonitoringRgb, true, Note, 1, "old CPUID driver versions are known-vulnerable (CVE-2017-15303)"),
    d(&["asio", "asio2", "asio3", "asio64", "asupio*"], "ASUS AsIO (Armoury Crate / AI Suite)", MonitoringRgb, true, Warn, 3, "ASUS low-level I/O driver: known-vulnerable, and AI Suite/Armoury Crate have a long BSOD history"),
    d(&["glckio*"], "ASUS GPU Tweak", MonitoringRgb, true, Warn, 2, "ASUS low-level I/O driver, known-vulnerable"),
    d(&["gdrv"], "Gigabyte gdrv.sys", MonitoringRgb, true, Warn, 3, "Gigabyte App Center/RGB Fusion/EasyTune driver: known-vulnerable (CVE-2018-19320, Microsoft blocklist)"),
    d(&["gdrv2", "gdrv3", "gvcidrv*"], "Gigabyte low-level driver", MonitoringRgb, false, Note, 2, "Gigabyte control center/RGB/tuning driver; Gigabyte utilities are frequent instability sources"),
    d(&["kerneld*", "aida64driver*"], "AIDA64", MonitoringRgb, true, Note, 1, "AIDA64 sensor driver; old versions known-vulnerable, polling conflicts with other monitoring tools"),
    d(&["hwinfo*"], "HWiNFO", MonitoringRgb, false, Note, 0, "sensor driver; fine alone, but several monitoring/RGB tools polling SMBus at once can hang or crash"),
    d(&["pawnio"], "PawnIO", MonitoringRgb, false, Note, 0, "signed low-level I/O driver used by FanControl/LibreHardwareMonitor (WinRing0 successor)"),
    d(&["corsairllaccess*", "cpuidsdk*"], "Corsair iCUE", MonitoringRgb, true, Note, 2, "iCUE hardware access driver: old versions known-vulnerable, SMBus polling conflicts with other RGB/monitoring tools"),
    d(&["msio64", "msio32"], "MsIo (RGB utilities)", MonitoringRgb, true, Warn, 2, "known-vulnerable I/O driver bundled with RGB tools (CVE-2019-18845, Microsoft blocklist)"),
    d(&["ntiolib*"], "MSI Center / Dragon Center / Mystic Light", MonitoringRgb, true, Warn, 2, "MSI utility driver: known-vulnerable (Microsoft blocklist); MSI Center has a BSOD history"),
    d(&["ene", "enetechio*"], "ENE RGB driver", MonitoringRgb, true, Warn, 2, "RGB controller access driver used by several RGB tools; known-vulnerable"),
    d(&["rzpnk"], "Razer Synapse (old rzpnk)", Peripheral, true, Note, 2, "old Razer driver, known-vulnerable (CVE-2017-9769)"),
    d(&["speedfan"], "SpeedFan", MonitoringRgb, true, Note, 1, "unmaintained fan control driver, known-vulnerable"),
    // --- generic low-level I/O ---
    d(&["inpoutx64", "inpout32", "inpout*"], "InpOut (port I/O)", LowLevelIo, true, Warn, 2, "arbitrary port/memory access driver (LOLDrivers); used by old RGB/fan/hardware tools"),
    d(&["winio64", "winio32", "winio"], "WinIo", LowLevelIo, true, Warn, 2, "arbitrary hardware access driver, known-vulnerable (Microsoft blocklist)"),
    d(&["phymem*", "phymemx64"], "PhyMem", LowLevelIo, true, Warn, 2, "physical memory access driver, known-vulnerable"),
    d(&["atillk64"], "ATI diagnostic driver", LowLevelIo, true, Note, 1, "old ATI tool driver, known-vulnerable"),
    d(&["dbutil_2_3", "dbutildrv2"], "Dell dbutil", LowLevelIo, true, Note, 1, "Dell BIOS update driver, known-vulnerable (CVE-2021-21551)"),
    d(&["iqvw64e", "iqvw64"], "Intel NIC diagnostics (iqvw64e)", LowLevelIo, true, Note, 1, "Intel network diagnostics driver, known-vulnerable (CVE-2015-2291)"),
    d(&["kprocesshacker"], "Process Hacker driver", LowLevelIo, true, Note, 0, "old Process Hacker kernel driver (blocklisted versions)"),
    d(&["zam64", "zamguard64"], "Zemana anti-malware driver", Antivirus, true, Note, 1, "known-vulnerable anti-malware driver"),
    // --- virtualization / emulators ---
    d(&["vboxdrv", "vboxsup", "vboxnetlwf", "vboxusbmon", "vboxnetadp"], "VirtualBox", Virtualization, false, Note, 1, "VirtualBox kernel drivers; conflicts with Hyper-V/VBS have caused BSODs"),
    d(&["vmx86", "hcmon", "vmnetbridge", "vmnetuserif"], "VMware Workstation", Virtualization, false, Note, 1, "VMware kernel drivers (hypervisor, USB, network bridge)"),
    d(&["bstk*", "bluestacks*"], "BlueStacks", Virtualization, false, Note, 2, "Android emulator hypervisor driver with a BSOD history"),
    d(&["ldplayer*", "ldvbox*", "ld9box*"], "LDPlayer", Virtualization, false, Note, 2, "Android emulator with its own VirtualBox-based kernel drivers"),
    d(&["noxvbox*", "nox*vbox*"], "NoxPlayer", Virtualization, false, Note, 2, "Android emulator with its own VirtualBox-based kernel drivers"),
    // --- VPN / network filters ---
    d(&["npf"], "WinPcap", Network, false, Warn, 2, "WinPcap is unmaintained since 2013; its NDIS driver is a known BSOD source on Windows 10/11 (use Npcap)"),
    d(&["npcap*"], "Npcap", Network, false, Note, 1, "packet capture filter driver; old Npcap versions had BSOD bugs"),
    d(&["hamachi"], "LogMeIn Hamachi", Network, false, Note, 2, "virtual network adapter driver with a BSOD history"),
    d(&["nordlwf*", "nordvpn*"], "NordVPN", Network, false, Note, 1, "VPN network filter driver"),
    d(&["tap0901", "tapwindows*", "tapoas"], "OpenVPN TAP adapter", Network, false, Note, 1, "legacy TAP virtual adapter (old NDIS 5 style)"),
    d(&["netfilter2", "netfilter*"], "NetFilter SDK", Network, false, Note, 2, "traffic interception driver used by 'game boosters', adware and some VPNs; BSOD history"),
    d(&["kfeco*", "kfe*"], "Killer Networking", Network, false, Note, 2, "Killer Performance Suite traffic-shaping filter: known for BSODs/network drops; install the driver-only package"),
    d(&["bwcw10x64", "bwcw*"], "Killer Networking", Network, false, Note, 2, "Killer bandwidth control filter driver with a BSOD history"),
    d(&["wsimd"], "Windscribe / WireGuard", Network, false, Note, 0, "VPN driver"),
    // --- antivirus (third-party, counted for 'multiple AV products') ---
    d(&["klif", "klhk", "kneps", "klwfp", "klflt"], "Kaspersky", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["aswsp", "aswsnx", "aswvmm", "aswmonflt", "aswarpot", "aswbidsdriver", "aswstm"], "Avast", Antivirus, false, Note, 1, "third-party antivirus filter drivers (aswArPot is known-vulnerable in old versions)"),
    d(&["avgsp", "avgsnx", "avgmonflt", "avgarpot"], "AVG", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["symefasi*", "srtsp*", "bhdrvx64", "symnets", "symevnt*", "symelam"], "Norton/Symantec", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["mfehidk", "mfewfpk", "mfefirek", "mfeavfk", "mfencbdc"], "McAfee", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["ehdrv", "epfwwfp", "eamonm", "edevmon", "epfw"], "ESET", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["trufos", "gzflt", "bdvedisk", "avc3", "avckf", "bddci", "atc"], "Bitdefender", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["mbamswissarmy", "mbamchameleon", "farflt", "mbam", "mbae*", "mwac"], "Malwarebytes", Antivirus, false, Note, 1, "anti-malware filter drivers (real-time protection)"),
    d(&["tmcomm", "tmactmon", "tmevtmgr", "tmel"], "Trend Micro", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["wrkrn", "wrcore"], "Webroot", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["avgntflt", "avipbb", "avkmgr", "avnetflt"], "Avira", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["360fsflt", "360netmon", "360qpesv*", "bapidrv*"], "360 Total Security", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["sophosed", "savonaccess", "sntp"], "Sophos", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    d(&["cmdguard", "cmdhlp"], "Comodo", Antivirus, false, Note, 1, "third-party antivirus filter drivers"),
    // --- storage ---
    d(&["iastora", "iastorac", "iastoravc", "iastorvd", "iastora*"], "Intel Rapid Storage Technology", Storage, false, Note, 1, "Intel RST/Optane driver: older versions are known for storage BSODs (0x133/0x9F/0xEF); update or use the inbox driver if no RAID"),
    d(&["amdraid", "rcraid", "rccfg", "rcbottom"], "AMD RAID (RAIDXpert)", Storage, false, Note, 1, "AMD RAID driver stack: only needed for RAID arrays, old versions had BSOD bugs"),
    // --- audio ---
    d(&["rtkvhd64", "rtkvhdx64"], "Realtek HD Audio (legacy HDA driver)", Audio, false, Note, 1, "old non-UAD Realtek audio driver; prefer the board vendor's current UAD driver"),
    d(&["nahimicservice*", "nahimic*", "ss3svc*"], "Nahimic / Sonic Studio audio effects", Audio, false, Note, 1, "audio effect components bundled with MSI/ASUS boards; known for crashes and high DPC latency"),
    // --- peripherals ---
    d(&["logi_joy_*", "lgbusenum", "lgvirhid", "lgjoyxlcore", "lgsjoy*"], "Logitech G HUB / Gaming Software", Peripheral, false, Note, 0, "Logitech virtual HID/joystick drivers (old Logitech Gaming Software had BSOD reports)"),
    d(&["sssdrv*", "steelseries*"], "SteelSeries GG/Engine", Peripheral, false, Note, 0, "SteelSeries virtual device drivers"),
    d(&["rzudd", "rzendpoint", "rzdev_*", "rzcontrol"], "Razer Synapse", Peripheral, false, Note, 0, "Razer device filter drivers"),
];

#[rustfmt::skip]
pub const KNOWN_SOFTWARE: &[KnownSoftware] = &[
    // --- anti-cheat ---
    s(&["riotvanguard", "=vgc", "=vgcexe", "=vgtrayexe"], "Riot Vanguard", AntiCheat, Warn, 4, "boot-start kernel anti-cheat; a frequent name in BSODs, and it turns marginal RAM/CPU overclocks into crashes"),
    s(&["faceit"], "FACEIT anti-cheat", AntiCheat, Note, 2, "boot-start kernel anti-cheat with a history of BSOD/compatibility issues"),
    s(&["easyanticheat"], "EasyAntiCheat", AntiCheat, Note, 0, "kernel anti-cheat loaded while games run"),
    s(&["battleye"], "BattlEye", AntiCheat, Note, 0, "kernel anti-cheat loaded while games run"),
    // --- overclocking / tuning ---
    s(&["ryzenmaster"], "AMD Ryzen Master", Overclocking, Note, 3, "can apply CPU/memory overclocks (PBO, Curve Optimizer, memory profiles) from Windows: check it is not running a profile on top of EXPO"),
    s(&["extremetuningutility", "=xtu3serviceexe", "xtuservice"], "Intel XTU", Overclocking, Note, 3, "can apply CPU overclocks/undervolts at boot"),
    s(&["throttlestop"], "ThrottleStop", Overclocking, Note, 3, "CPU undervolt/power-limit tool that applies settings at startup: undervolts are a classic cause of random BSODs"),
    s(&["pbo2tuner", "pbo2tune"], "PBO2 Tuner", Overclocking, Note, 3, "applies Curve Optimizer undervolts at logon: unstable per-core offsets cause random BSODs/WHEA errors"),
    s(&["zentimings"], "ZenTimings", Overclocking, Note, 1, "read-only memory timing viewer: suggests memory tuning was done"),
    s(&["clocktuner", "ctrforryzen", "=ctrexe", "hydra1usmus", "dramcalculator"], "1usmus ClockTuner / Hydra / DRAM Calculator", Overclocking, Note, 3, "CPU/RAM tuning tools: suggests manual overclocking/undervolting"),
    s(&["msiafterburner", "rtssexe", "rivatuner"], "MSI Afterburner / RivaTuner", Overclocking, Note, 2, "GPU overclock/undervolt tool: an unstable GPU curve causes TDRs (0x116/0x117) and game crashes"),
    s(&["evgaprecision", "precisionx"], "EVGA Precision", Overclocking, Note, 2, "GPU overclock tool"),
    s(&["gputweak"], "ASUS GPU Tweak", Overclocking, Note, 2, "GPU overclock tool (GLCKIO driver)"),
    s(&["aisuite", "asusaisuite"], "ASUS AI Suite", Overclocking, Warn, 3, "ASUS tuning suite with a long history of BSODs and driver conflicts: uninstall it"),
    s(&["easytune", "gigabyteappcenter", "appcenter gigabyte", "gigabytecontrolcenter"], "Gigabyte App Center / EasyTune / GCC", Overclocking, Note, 2, "Gigabyte utilities (gdrv driver); frequent instability sources"),
    s(&["processlasso"], "Process Lasso", Optimizer, Note, 0, "process priority/affinity tuning"),
    // --- monitoring / fan / RGB ---
    s(&["armourycrate", "armoury crate"], "ASUS Armoury Crate", MonitoringRgb, Note, 2, "ASUS RGB/fan/tuning suite: many low-level drivers and services, a common source of crashes"),
    s(&["aurasync", "asusaura", "lightingservice"], "ASUS Aura / LightingService", MonitoringRgb, Note, 2, "ASUS RGB service polling SMBus; known for crashes and conflicts with other RGB tools"),
    s(&["msicenter", "dragoncenter", "mysticlight", "msisdk"], "MSI Center / Dragon Center / Mystic Light", MonitoringRgb, Note, 2, "MSI utility suite (NTIOLib drivers); history of BSODs and high DPC latency"),
    s(&["rgbfusion"], "Gigabyte RGB Fusion", MonitoringRgb, Note, 2, "Gigabyte RGB tool (gdrv driver)"),
    s(&["nzxtcam"], "NZXT CAM", MonitoringRgb, Note, 2, "monitoring/RGB tool that used the WinRing0 driver"),
    s(&["corsairicue", "=icue", "=icueexe", "icue4", "icue5"], "Corsair iCUE", MonitoringRgb, Note, 2, "RGB/fan suite with a low-level SMBus driver; conflicts with other RGB/monitoring tools"),
    s(&["signalrgb"], "SignalRGB", MonitoringRgb, Note, 2, "RGB tool that accesses RAM/motherboard RGB over SMBus"),
    s(&["openrgb"], "OpenRGB", MonitoringRgb, Note, 2, "RGB tool that accesses RAM/motherboard RGB over SMBus (WinRing0/PawnIO)"),
    s(&["aida64"], "AIDA64", MonitoringRgb, Note, 1, "monitoring/stress tool with a kernel driver"),
    s(&["hwinfo"], "HWiNFO", MonitoringRgb, Note, 0, "monitoring tool (useful for diagnosis; avoid running several monitoring tools at once)"),
    s(&["hwmonitor"], "CPUID HWMonitor", MonitoringRgb, Note, 0, "monitoring tool with a kernel driver"),
    s(&["fancontrol"], "FanControl", MonitoringRgb, Note, 1, "fan control tool (WinRing0 in old versions, PawnIO in new ones)"),
    s(&["librehardwaremonitor", "openhardwaremonitor"], "Libre/Open Hardware Monitor", MonitoringRgb, Note, 1, "monitoring tool (WinRing0 in old versions)"),
    s(&["speedfan"], "SpeedFan", MonitoringRgb, Note, 1, "unmaintained fan control tool with a vulnerable driver"),
    s(&["argusmonitor"], "Argus Monitor", MonitoringRgb, Note, 1, "monitoring/fan tool with a kernel driver"),
    s(&["aquasuite"], "Aquacomputer aquasuite", MonitoringRgb, Note, 1, "monitoring/fan tool (WinRing0-based driver)"),
    s(&["razersynapse", "razercentral"], "Razer Synapse", Peripheral, Note, 1, "peripheral/RGB suite"),
    s(&["steelseriesgg", "steelseriesengine"], "SteelSeries GG/Engine", Peripheral, Note, 0, "peripheral/RGB suite"),
    s(&["logitechghub", "=lghub", "=lghubexe", "logitechgamingsoftware"], "Logitech G HUB / Gaming Software", Peripheral, Note, 0, "peripheral/RGB suite"),
    // --- optimizers / driver updaters ---
    s(&["driverbooster"], "IObit Driver Booster", Optimizer, Warn, 3, "installs drivers from its own database (wrong/beta/old versions): a known cause of driver BSODs"),
    s(&["advancedsystemcare", "iobit"], "IObit tools", Optimizer, Note, 2, "system 'optimizer' that changes services/registry and installs drivers"),
    s(&["drivereasy", "drivermax", "driverreviver", "=driversupport", "driversupportone", "driverupdater", "drivergenius", "drivertalent", "driverpack", "snappydriver", "outbyte"], "Third-party driver updater", Optimizer, Warn, 3, "installs drivers from its own database (wrong/old versions): a known cause of driver BSODs"),
    s(&["ccleaner"], "CCleaner", Optimizer, Note, 1, "cleaner with a driver updater and registry cleaner; registry cleaning can break drivers"),
    s(&["razercortex", "wisegamebooster", "gamefire", "gamebooster"], "Game booster", Optimizer, Note, 2, "'game boosters' stop services and change system settings"),
    s(&["auslogics", "glaryutilities", "winoptimizer", "avgtuneup", "avastcleanup", "restoro", "reimage", "pccleaner", "totalpcclean", "systemmechanic"], "PC optimizer", Optimizer, Note, 2, "'PC optimizer' that changes services/registry/drivers"),
    // --- antivirus (third-party) ---
    s(&["kaspersky"], "Kaspersky", Antivirus, Note, 1, "third-party antivirus"),
    s(&["avastantivirus", "avastfreeantivirus", "avastpremium", "avastonesecurity"], "Avast", Antivirus, Note, 1, "third-party antivirus"),
    s(&["avgantivirus", "avginternetsecurity", "avgfree"], "AVG", Antivirus, Note, 1, "third-party antivirus"),
    s(&["norton", "symantecendpoint"], "Norton/Symantec", Antivirus, Note, 1, "third-party antivirus"),
    s(&["mcafeelivesafe", "mcafeetotalprotection", "mcafeeantivirus", "mcafeesecurity", "mcafeeendpoint"], "McAfee", Antivirus, Note, 1, "third-party antivirus (often preinstalled trial)"),
    s(&["esetsecurity", "esetnod32", "esetinternet", "esetsmart", "esetendpoint"], "ESET", Antivirus, Note, 1, "third-party antivirus"),
    s(&["bitdefender"], "Bitdefender", Antivirus, Note, 1, "third-party antivirus"),
    s(&["malwarebytes"], "Malwarebytes", Antivirus, Note, 1, "anti-malware with real-time protection"),
    s(&["trendmicro"], "Trend Micro", Antivirus, Note, 1, "third-party antivirus"),
    s(&["webroot"], "Webroot", Antivirus, Note, 1, "third-party antivirus"),
    s(&["avirasecurity", "aviraantivirus", "=avira"], "Avira", Antivirus, Note, 1, "third-party antivirus"),
    s(&["360totalsecurity"], "360 Total Security", Antivirus, Note, 1, "third-party antivirus"),
    s(&["totalav"], "TotalAV", Antivirus, Note, 1, "third-party antivirus"),
    s(&["sophos"], "Sophos", Antivirus, Note, 1, "third-party antivirus"),
    s(&["comodointernet", "comodoantivirus"], "Comodo", Antivirus, Note, 1, "third-party antivirus"),
    s(&["pandadome", "pandafree"], "Panda", Antivirus, Note, 1, "third-party antivirus"),
    s(&["fsecure"], "F-Secure", Antivirus, Note, 1, "third-party antivirus"),
    s(&["gdatatotal", "gdataantivirus", "gdatainternet"], "G DATA", Antivirus, Note, 1, "third-party antivirus"),
    s(&["emsisoft"], "Emsisoft", Antivirus, Note, 1, "third-party antivirus"),
    // --- VPN / network ---
    s(&["nordvpn"], "NordVPN", Network, Note, 1, "VPN with network filter drivers"),
    s(&["hamachi"], "LogMeIn Hamachi", Network, Note, 2, "virtual network adapter with a BSOD history"),
    s(&["expressvpn", "protonvpn", "surfshark", "cyberghost", "windscribe", "privateinternetaccess"], "VPN client", Network, Note, 1, "VPN with network filter drivers"),
    s(&["winpcap"], "WinPcap", Network, Warn, 2, "unmaintained since 2013; its NDIS driver is a known BSOD source (use Npcap)"),
    s(&["npcap"], "Npcap", Network, Note, 0, "packet capture driver (installed with Wireshark etc.)"),
    s(&["killerperformance", "killercontrolcenter", "killerintelligence", "killernetwork"], "Killer Networking", Network, Note, 2, "Killer traffic-shaping suite: known for BSODs/network drops; use the driver-only package"),
    s(&["radminvpn", "zerotier", "softether"], "Virtual LAN / VPN", Network, Note, 1, "virtual network adapter driver"),
    // --- virtualization / emulators ---
    s(&["bluestacks"], "BlueStacks", Virtualization, Note, 2, "Android emulator with a hypervisor driver"),
    s(&["virtualbox"], "VirtualBox", Virtualization, Note, 1, "hypervisor kernel drivers"),
    s(&["vmwareworkstation", "vmwareplayer"], "VMware Workstation", Virtualization, Note, 1, "hypervisor kernel drivers"),
    s(&["ldplayer", "noxplayer", "bignox", "memuplay", "gameloop"], "Android emulator", Virtualization, Note, 2, "Android emulator with its own hypervisor drivers"),
];

/// Lowercase ASCII letters and digits only.
pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Glob match where `*` matches any run of characters (no `*`: exact match).
fn name_matches(pat: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let (first, last) = match parts.as_slice() {
        [only] => return name == *only,
        [first, .., last] => (*first, *last),
        [] => return false,
    };
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Known driver by service name and/or binary file stem (any case), or `company` (WinRing0
/// copies renamed by the tool that ships them).
pub fn match_driver(service: &str, file_stem: &str, company: &str) -> Option<&'static KnownDriver> {
    let service = service.to_ascii_lowercase();
    let stem = file_stem.to_ascii_lowercase();
    let hit = KNOWN_DRIVERS.iter().find(|k| {
        k.names
            .iter()
            .any(|p| name_matches(p, &service) || name_matches(p, &stem))
    });
    if hit.is_some() {
        return hit;
    }
    if company.to_ascii_lowercase().contains(WINRING0_COMPANY) {
        return KNOWN_DRIVERS
            .iter()
            .find(|k| k.names.first() == Some(&"winring0*"));
    }
    None
}

/// Known programs whose patterns match `text` (any form: display name, exe, command line).
pub fn match_software(text: &str) -> Vec<&'static KnownSoftware> {
    let n = normalize(text);
    if n.is_empty() {
        return Vec::new();
    }
    KNOWN_SOFTWARE
        .iter()
        .filter(|k| {
            k.patterns.iter().any(|p| match p.strip_prefix('=') {
                Some(exact) => n == normalize(exact),
                None => {
                    let p = normalize(p);
                    !p.is_empty() && n.contains(&p)
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_matching() {
        assert_eq!(
            match_driver("vgk", "vgk", "").unwrap().product,
            "Riot Vanguard"
        );
        assert!(match_driver("vgkx", "", "").is_none());
        assert!(
            match_driver("cpuz152", "cpuz152_x64", "")
                .unwrap()
                .vulnerable
        );
        assert_eq!(
            match_driver("SomeFanThing", "SomeFanThing", "OpenLibSys.org")
                .unwrap()
                .product,
            "WinRing0"
        );
        assert!(match_driver("RTCore64", "RTCore64", "").unwrap().vulnerable);
        assert!(match_driver("noxvboxdrv", "", "").is_some());
        assert!(match_driver("acpi", "acpi", "Microsoft Corporation").is_none());
        // Exact names must not prefix-match.
        assert!(match_driver("npfs", "npfs", "Microsoft Corporation").is_none());
        assert!(match_driver("atcx", "", "").is_none());
    }

    #[test]
    fn software_matching() {
        let m = match_software("AMD Ryzen Master");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].category, Category::Overclocking);
        assert!(
            match_software("IObit Driver Booster 12")
                .iter()
                .any(|k| k.product == "IObit Driver Booster")
        );
        assert!(
            match_software("iCUE.exe")
                .iter()
                .any(|k| k.product == "Corsair iCUE")
        );
        assert!(match_software("Picture Editor").is_empty());
        assert!(match_software("").is_empty());
        assert!(match_software("Riot Vanguard").iter().any(|k| k.score >= 4));
    }

    #[test]
    fn every_entry_has_a_reason() {
        for k in KNOWN_DRIVERS {
            assert!(!k.reason.is_empty() && !k.names.is_empty(), "{}", k.product);
            for n in k.names {
                assert_eq!(*n, n.to_ascii_lowercase(), "{}", k.product);
            }
        }
        for k in KNOWN_SOFTWARE {
            assert!(
                !k.reason.is_empty() && !k.patterns.is_empty(),
                "{}",
                k.product
            );
        }
    }
}
