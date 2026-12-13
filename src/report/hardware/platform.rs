//! Platform identity (CPU, board, BIOS, RAM kit, GPU) and the CPU/RAM stability knowledge:
//! Intel 13th/14th gen Raptor Lake instability, AMD AM5 + EXPO with big/many DIMMs, Ryzen
//! 5000 FCLK, X3D + PBO/VSOC, BIOS age.

use std::fmt::Write as _;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};

use super::Out;
use super::util::{gs, gu, json_rows, parse_time, table};
use crate::collectors::smbios::SmbiosInfo;
use crate::model::{REG_BIOS_JSON, SMBIOS_MEMORY_JSON, SYSTEMINFO_TXT, cim_path};
use crate::report::{Archive, Finding, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Vendor {
    Amd,
    Intel,
    Unknown,
}

/// What the CPU model means for the stability rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CpuClass {
    /// Intel 13th/14th gen desktop. `affected`: inside Intel's Vmin-shift scope (65 W+ Raptor
    /// Lake silicon); `maybe`: SKUs that ship with either Raptor or Alder Lake silicon.
    RaptorLake {
        generation: u32,
        affected: bool,
        maybe: bool,
    },
    /// Intel 12th gen desktop (Alder Lake): same DDR5 IMC limits, no degradation issue.
    AlderLake,
    /// AMD AM5 desktop: Ryzen 7000 / 8000G / 9000.
    Am5 {
        series: u32,
        x3d: bool,
    },
    /// AMD AM4 desktop Zen 2 / Zen 3 (Ryzen 3000 / 5000).
    Am4 {
        series: u32,
        x3d: bool,
    },
    Mobile,
    Other,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Dimm {
    pub slot: String,
    pub size_mb: Option<u64>,
    pub ddr: String,
    pub manufacturer: String,
    pub part: String,
    pub rank: Option<u8>,
    pub rated_mts: Option<u32>,
    pub configured_mts: Option<u32>,
    pub configured_mv: Option<u16>,
    pub min_mv: Option<u16>,
    pub max_mv: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Platform {
    pub cpu: Option<String>,
    pub cpu_vendor: Vendor,
    pub cpu_class: CpuClass,
    pub cores: Option<u64>,
    pub threads: Option<u64>,
    pub socket: Option<String>,
    pub board: Option<String>,
    pub system: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<Timestamp>,
    pub bios_date_raw: Option<String>,
    pub gpus: Vec<String>,
    pub dimms: Vec<Dimm>,
    pub ram_total_gb: Option<f64>,
    /// configured > rated on any DIMM (EXPO/XMP/manual).
    pub memory_oc: bool,
    pub mem_configured_mts: Option<u32>,
    pub mem_rated_mts: Option<u32>,
    pub mixed_kits: bool,
    pub laptop: bool,
}

impl Platform {
    pub fn is_am5(&self) -> bool {
        matches!(self.cpu_class, CpuClass::Am5 { .. })
    }
    pub fn is_raptor_affected(&self) -> bool {
        matches!(self.cpu_class, CpuClass::RaptorLake { affected: true, .. })
    }
    pub fn ddr5(&self) -> bool {
        self.dimms.iter().any(|d| d.ddr == "DDR5")
    }
    /// e.g. "2x48 GB DDR5 dual-rank, rated 5200, running 6200 MT/s".
    pub fn ram_line(&self) -> String {
        if self.dimms.is_empty() {
            return "RAM modules unknown".into();
        }
        let sizes: Vec<u64> = self.dimms.iter().filter_map(|d| d.size_mb).collect();
        let same = sizes.windows(2).all(|w| w[0] == w[1]);
        let size = if same && !sizes.is_empty() {
            format!("{}x{} GB", self.dimms.len(), sizes[0] / 1024)
        } else {
            format!(
                "{} DIMMs ({})",
                self.dimms.len(),
                sizes
                    .iter()
                    .map(|s| format!("{} GB", s / 1024))
                    .collect::<Vec<_>>()
                    .join(" + ")
            )
        };
        let ddr = self
            .dimms
            .iter()
            .map(|d| d.ddr.as_str())
            .find(|d| !d.is_empty() && *d != "Unknown")
            .unwrap_or("");
        let rank = match self.dimms.iter().filter_map(|d| d.rank).max() {
            Some(1) => " single-rank",
            Some(2) => " dual-rank",
            Some(4) => " quad-rank",
            _ => "",
        };
        let speeds = match (self.mem_rated_mts, self.mem_configured_mts) {
            (Some(r), Some(c)) if c != r => format!(", rated {r}, running {c} MT/s"),
            (_, Some(c)) => format!(", {c} MT/s"),
            (Some(r), None) => format!(", rated {r} MT/s"),
            _ => String::new(),
        };
        format!("{size} {ddr}{rank}{speeds}")
            .replace("  ", " ")
            .trim()
            .to_string()
    }
}

/// Parse a CPU brand string into vendor + class.
pub fn classify_cpu(name: &str) -> (Vendor, CpuClass) {
    let n = name.trim();
    let l = n.to_ascii_lowercase();
    if l.contains("amd") || l.contains("ryzen") {
        return (Vendor::Amd, classify_amd(&l));
    }
    if l.contains("intel") || l.contains("core(tm)") || l.contains("core i") {
        return (Vendor::Intel, classify_intel(&l));
    }
    (Vendor::Unknown, CpuClass::Other)
}

/// Model token after `prefix` (e.g. `ryzen 9 ` → `9950x3d`).
fn token_after<'a>(l: &'a str, prefix: &str) -> Option<&'a str> {
    let p = l.find(prefix)? + prefix.len();
    let rest = l.get(p..)?;
    rest.split_whitespace().next()
}

fn split_model(tok: &str) -> Option<(u32, String)> {
    let digits: String = tok.chars().take_while(char::is_ascii_digit).collect();
    if digits.len() < 4 {
        return None;
    }
    let n = digits.get(..digits.len().min(5))?.parse().ok()?;
    Some((n, tok[digits.len()..].to_string()))
}

fn classify_amd(l: &str) -> CpuClass {
    let tok = ["ryzen 9 ", "ryzen 7 ", "ryzen 5 ", "ryzen 3 "]
        .iter()
        .find_map(|p| {
            // "Ryzen 7 PRO 7745" → skip "pro".
            let t = token_after(l, p)?;
            if t == "pro" {
                token_after(l, &format!("{p}pro "))
            } else {
                Some(t)
            }
        });
    let Some((num, suffix)) = tok.and_then(split_model) else {
        return CpuClass::Other;
    };
    if suffix.contains('u') || suffix.contains('h') {
        return CpuClass::Mobile;
    }
    let x3d = suffix.contains("x3d");
    let series = (num / 1000) * 1000;
    match series {
        7000 | 9000 => CpuClass::Am5 { series, x3d },
        8000 if suffix.starts_with('g') || suffix.contains('f') => CpuClass::Am5 { series, x3d },
        3000 | 5000 => CpuClass::Am4 { series, x3d },
        _ => CpuClass::Other,
    }
}

fn classify_intel(l: &str) -> CpuClass {
    // "i9-13900K", "i5-14600KF", "i7-13700".
    let Some(p) = ["i9-", "i7-", "i5-", "i3-"].iter().find_map(|p| l.find(p)) else {
        return CpuClass::Other;
    };
    let tier = l.as_bytes().get(p + 1).map_or(0, |c| c - b'0');
    let Some(tok) = l.get(p + 3..).and_then(|s| s.split_whitespace().next()) else {
        return CpuClass::Other;
    };
    let Some((num, suffix)) = split_model(tok) else {
        return CpuClass::Other;
    };
    if suffix.contains('h') || suffix.contains('u') || suffix.contains('p') {
        return CpuClass::Mobile;
    }
    let generation = num / 1000;
    let sku = num % 1000;
    match generation {
        13 | 14 => {
            // 35 W T models are outside Intel's stated scope (65 W+ desktop).
            let t_model = suffix.starts_with('t');
            let big = tier >= 7 || (tier == 5 && sku >= 600);
            let maybe = tier == 5 && (400..600).contains(&sku);
            CpuClass::RaptorLake {
                generation,
                affected: big && !t_model,
                maybe: maybe && !t_model,
            }
        }
        12 => CpuClass::AlderLake,
        _ => CpuClass::Other,
    }
}

/// When the platform section was collected (BIOS age etc. are measured against this).
pub fn reference_time(a: &Archive) -> Timestamp {
    a.manifest
        .as_ref()
        .and_then(|m| parse_time(&m.started))
        .unwrap_or_else(Timestamp::now)
}

fn days_between(a: Timestamp, b: Timestamp) -> i64 {
    (b.as_second() - a.as_second()) / 86_400
}

fn ts(y: i16, m: i8, d: i8) -> Option<Timestamp> {
    super::util::civil_ts(y.into(), m.into(), d.into())
}

fn dimms_from_smbios(s: &SmbiosInfo) -> Vec<Dimm> {
    s.memory_devices
        .iter()
        .filter(|d| d.populated)
        .map(|d| Dimm {
            slot: d.label(),
            size_mb: d.size_mb,
            ddr: d.memory_type.clone(),
            manufacturer: d.manufacturer.trim().to_string(),
            part: d.part_number.trim().to_string(),
            rank: d.rank,
            rated_mts: d.speed_mts,
            configured_mts: d.configured_speed_mts,
            configured_mv: d.configured_voltage_mv,
            min_mv: d.min_voltage_mv,
            max_mv: d.max_voltage_mv,
        })
        .collect()
}

fn ddr_name(code: u64) -> &'static str {
    match code {
        20 => "DDR",
        21 => "DDR2",
        24 => "DDR3",
        26 => "DDR4",
        27 => "LPDDR",
        28 => "LPDDR2",
        29 => "LPDDR3",
        30 => "LPDDR4",
        34 => "DDR5",
        35 => "LPDDR5",
        _ => "",
    }
}

fn dimms_from_cim(rows: &[Value]) -> Vec<Dimm> {
    rows.iter()
        .filter(|r| gu(r, "Capacity").unwrap_or(0) > 0)
        .map(|r| {
            let slot = match (gs(r, "DeviceLocator"), gs(r, "BankLabel")) {
                (Some(d), Some(b)) => format!("{d} ({b})"),
                (Some(d), None) => d,
                (None, Some(b)) => b,
                (None, None) => "?".into(),
            };
            let mv = |k: &str| gu(r, k).filter(|v| *v > 0).map(|v| v.min(65_535) as u16);
            Dimm {
                slot,
                size_mb: gu(r, "Capacity").map(|b| b / (1024 * 1024)),
                ddr: ddr_name(gu(r, "SMBIOSMemoryType").unwrap_or(0)).to_string(),
                manufacturer: gs(r, "Manufacturer").unwrap_or_default(),
                part: gs(r, "PartNumber").unwrap_or_default(),
                rank: gu(r, "Attributes")
                    .filter(|v| (1..=8).contains(v))
                    .map(|v| v as u8),
                rated_mts: gu(r, "Speed").filter(|v| *v > 0).map(|v| v as u32),
                configured_mts: gu(r, "ConfiguredClockSpeed")
                    .filter(|v| *v > 0)
                    .map(|v| v as u32),
                configured_mv: mv("ConfiguredVoltage"),
                min_mv: mv("MinVoltage"),
                max_mv: mv("MaxVoltage"),
            }
        })
        .collect()
}

/// systeminfo.txt `label: value` (first line only).
fn systeminfo_value(text: &str, label: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim().eq_ignore_ascii_case(label))
            .then(|| v.trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

pub fn gather(a: &Archive) -> Platform {
    let cpu_rows = json_rows(a, &cim_path("Win32_Processor"));
    let cpu0 = cpu_rows.first();
    let mut cpu = cpu0.and_then(|c| gs(c, "Name"));
    let sysinfo = a.text(SYSTEMINFO_TXT).unwrap_or_default();
    let msinfo_cpu = || -> Option<String> {
        // systeminfo only has "AMD64 Family 26 Model 68 ..." - no brand string.
        let s = systeminfo_value(&sysinfo, "Processor(s)")?;
        Some(s)
    };
    if cpu.is_none() {
        // systeminfo's "[01]: ..." line holds the family/model only; still better than nothing.
        cpu = sysinfo
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("[01]:") && (l.contains("Family") || l.contains("Intel")))
            .map(|l| l.trim_start_matches("[01]:").trim().to_string())
            .or_else(msinfo_cpu);
    }
    let cpu = cpu.map(|c| c.split_whitespace().collect::<Vec<_>>().join(" "));
    let (cpu_vendor, cpu_class) = cpu
        .as_deref()
        .map(classify_cpu)
        .unwrap_or((Vendor::Unknown, CpuClass::Other));
    let smb: Option<SmbiosInfo> = a.json(SMBIOS_MEMORY_JSON);
    let bios_rows = json_rows(a, &cim_path("Win32_BIOS"));
    let reg_bios: Value = a.json(REG_BIOS_JSON).unwrap_or(Value::Null);
    let board_rows = json_rows(a, &cim_path("Win32_BaseBoard"));
    let board = smb
        .as_ref()
        .and_then(|s| s.baseboard.as_ref())
        .map(|b| format!("{} {}", b.manufacturer.trim(), b.product.trim()))
        .or_else(|| {
            let b = board_rows.first()?;
            Some(format!(
                "{} {}",
                gs(b, "Manufacturer").unwrap_or_default(),
                gs(b, "Product").unwrap_or_default()
            ))
        })
        .or_else(|| {
            Some(format!(
                "{} {}",
                gs(&reg_bios, "BaseBoardManufacturer")?,
                gs(&reg_bios, "BaseBoardProduct").unwrap_or_default()
            ))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let system = smb
        .as_ref()
        .and_then(|s| s.system.as_ref())
        .map(|s| format!("{} {}", s.manufacturer.trim(), s.product.trim()))
        .or_else(|| {
            Some(format!(
                "{} {}",
                gs(&reg_bios, "SystemManufacturer")?,
                gs(&reg_bios, "SystemProductName").unwrap_or_default()
            ))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains("To be filled"));
    let bios_version = smb
        .as_ref()
        .and_then(|s| s.bios.as_ref())
        .map(|b| b.version.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| bios_rows.first().and_then(|b| gs(b, "SMBIOSBIOSVersion")))
        .or_else(|| gs(&reg_bios, "BIOSVersion"));
    let bios_date_raw = smb
        .as_ref()
        .and_then(|s| s.bios.as_ref())
        .map(|b| b.release_date.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| bios_rows.first().and_then(|b| gs(b, "ReleaseDate")))
        .or_else(|| gs(&reg_bios, "BIOSReleaseDate"));
    let bios_date = bios_date_raw.as_deref().and_then(parse_time);
    let gpus = json_rows(a, &cim_path("Win32_VideoController"))
        .iter()
        .filter_map(|g| {
            let name = gs(g, "Name")?;
            if name.to_ascii_lowercase().contains("basic display")
                || name.to_ascii_lowercase().contains("remote")
            {
                return None;
            }
            Some(match gs(g, "DriverVersion") {
                Some(v) => format!("{name} (driver {v})"),
                None => name,
            })
        })
        .collect();
    let mut dimms = smb.as_ref().map(dimms_from_smbios).unwrap_or_default();
    if dimms.is_empty() {
        dimms = dimms_from_cim(&json_rows(a, &cim_path("Win32_PhysicalMemory")));
    }
    let total_mb: u64 = dimms.iter().filter_map(|d| d.size_mb).sum();
    let rated = dimms.iter().filter_map(|d| d.rated_mts).min();
    let configured = dimms.iter().filter_map(|d| d.configured_mts).max();
    let memory_oc = dimms
        .iter()
        .any(|d| matches!((d.rated_mts, d.configured_mts), (Some(r), Some(c)) if c > r + 50));
    let mixed_kits = {
        let key = |d: &Dimm| {
            (
                d.part.to_ascii_lowercase(),
                d.size_mb,
                d.manufacturer.to_ascii_lowercase(),
            )
        };
        let first = dimms.first().map(key);
        dimms.iter().any(|d| Some(key(d)) != first)
    };
    let chassis_laptop = json_rows(a, &cim_path("Win32_ComputerSystem"))
        .first()
        .and_then(|c| gu(c, "PCSystemType"))
        .is_some_and(|t| t == 2);
    let laptop = chassis_laptop || matches!(cpu_class, CpuClass::Mobile);
    Platform {
        cores: cpu0.and_then(|c| gu(c, "NumberOfCores")),
        threads: cpu0.and_then(|c| gu(c, "NumberOfLogicalProcessors")),
        socket: cpu0.and_then(|c| gs(c, "SocketDesignation")),
        cpu,
        cpu_vendor,
        cpu_class,
        board,
        system,
        bios_version,
        bios_date,
        bios_date_raw,
        gpus,
        ram_total_gb: (total_mb > 0).then(|| total_mb as f64 / 1024.0),
        memory_oc,
        mem_configured_mts: configured,
        mem_rated_mts: rated,
        mixed_kits,
        dimms,
        laptop,
    }
}

fn volts(mv: Option<u16>) -> String {
    mv.map_or("?".into(), |v| format!("{:.2} V", f64::from(v) / 1000.0))
}

/// Raptor Lake microcode fixes and roughly when board vendors shipped them in BIOS updates.
/// The microcode revision itself is not in the archive (Windows only exposes it in the
/// registry key `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, `Update Revision`, which
/// is not collected), so the BIOS date is the proxy.
const RAPTOR_MICROCODE: &[(&str, (i16, i8, i8), &str)] = &[
    ("0x125", (2024, 6, 1), "eTVB fix (boost above 70 C)"),
    (
        "0x129",
        (2024, 8, 1),
        "caps voltage requests above 1.55 V (main Vmin-shift fix)",
    ),
    (
        "0x12B",
        (2024, 9, 25),
        "also covers elevated voltage at idle/light load",
    ),
    (
        "0x12F",
        (2025, 5, 15),
        "further fix for rare Vmin shift on long-running systems",
    ),
];

pub fn run(a: &Archive, p: &Platform, now: Timestamp, out: &mut Out) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "### Platform\n");
    let bios = match (&p.bios_version, &p.bios_date) {
        (Some(v), Some(d)) => format!(
            "{v}, dated {} ({} days before collection)",
            super::util::fmt_day(*d),
            days_between(*d, now)
        ),
        (Some(v), None) => format!(
            "{v}, date {}",
            p.bios_date_raw.as_deref().unwrap_or("unknown")
        ),
        _ => "unknown".into(),
    };
    let cpu_extra = match (p.cores, p.threads, &p.socket) {
        (Some(c), Some(t), Some(s)) => format!(" ({c} cores / {t} threads, socket {s})"),
        (Some(c), Some(t), None) => format!(" ({c} cores / {t} threads)"),
        _ => String::new(),
    };
    let mut rows = vec![
        vec![
            "CPU".into(),
            format!(
                "{}{cpu_extra}",
                p.cpu.as_deref().unwrap_or("unknown (no Win32_Processor data)")
            ),
        ],
        vec![
            "CPU microcode".into(),
            "not in the archive (check HWiNFO \"Microcode Update Revision\" or the BIOS release notes)"
                .into(),
        ],
        vec!["Motherboard".into(), p.board.clone().unwrap_or("unknown".into())],
    ];
    if let Some(s) = &p.system {
        rows.push(vec!["System".into(), s.clone()]);
    }
    rows.push(vec!["BIOS".into(), bios]);
    rows.push(vec![
        "RAM".into(),
        match p.ram_total_gb {
            Some(t) => format!("{t:.0} GB total: {}", p.ram_line()),
            None => p.ram_line(),
        },
    ]);
    for g in &p.gpus {
        rows.push(vec!["GPU".into(), g.clone()]);
    }
    rows.push(vec![
        "PSU".into(),
        "unknown (not visible to software: note model, wattage and age by hand)".into(),
    ]);
    table(&mut md, &["", ""], &rows);

    if !p.dimms.is_empty() {
        let _ = writeln!(md, "### Memory modules\n");
        let rows: Vec<Vec<String>> = p
            .dimms
            .iter()
            .map(|d| {
                vec![
                    d.slot.clone(),
                    d.size_mb.map_or("?".into(), |s| format!("{} GB", s / 1024)),
                    d.ddr.clone(),
                    format!("{} {}", d.manufacturer, d.part).trim().to_string(),
                    d.rank.map_or("?".into(), |r| r.to_string()),
                    d.rated_mts.map_or("?".into(), |v| v.to_string()),
                    d.configured_mts.map_or("?".into(), |v| v.to_string()),
                    format!(
                        "{} (min {}, max {})",
                        volts(d.configured_mv),
                        volts(d.min_mv),
                        volts(d.max_mv)
                    ),
                ]
            })
            .collect();
        table(
            &mut md,
            &[
                "slot",
                "size",
                "type",
                "module",
                "ranks",
                "rated MT/s",
                "configured MT/s",
                "voltage",
            ],
            &rows,
        );
        let _ = writeln!(
            md,
            "_SMBIOS \"rated\" is the JEDEC (SPD default) speed; a higher configured speed means EXPO/XMP or a manual overclock. SMBIOS voltages often stay at the JEDEC value even with EXPO/XMP active._\n"
        );
    } else {
        let _ = writeln!(
            md,
            "_No memory module data (smbios_memory.json and Win32_PhysicalMemory missing)._\n"
        );
    }

    out.findings.push(
        Finding::new(
            Severity::Info,
            format!(
                "Platform: {} on {}; {}",
                p.cpu.as_deref().unwrap_or("CPU unknown"),
                p.board.as_deref().unwrap_or("board unknown"),
                p.ram_line()
            ),
        )
        .detail(format!(
            "BIOS {} {}",
            p.bios_version.as_deref().unwrap_or("?"),
            p.bios_date_raw.as_deref().unwrap_or("")
        )),
    );

    bios_rules(p, now, out);
    memory_rules(p, out);
    cpu_rules(p, now, out, &mut md);

    out.data.insert("platform".into(), json!(p));
    let _ = a;
    md
}

fn bios_rules(p: &Platform, now: Timestamp, out: &mut Out) {
    let Some(d) = p.bios_date else { return };
    let age = days_between(d, now);
    if age <= 365 {
        return;
    }
    let mut f = Finding::new(
        Severity::Warn,
        format!(
            "BIOS {} is {:.1} years old ({}): update it",
            p.bios_version.as_deref().unwrap_or("?"),
            age as f64 / 365.0,
            super::util::fmt_day(d)
        ),
    )
    .score(if p.is_am5() || p.is_raptor_affected() {
        5
    } else {
        3
    });
    match &p.cpu_class {
        CpuClass::Am5 { .. } => {
            f = f.detail("AM5: newer AGESA releases fixed DDR5 training/EXPO stability, VSOC limits and boot loops; update to the newest non-beta BIOS from the board vendor");
        }
        CpuClass::Am4 { .. } => {
            f = f.detail(
                "AM4: AGESA 1.2.0.x fixed USB dropouts and improved FCLK stability on Ryzen 5000",
            );
        }
        CpuClass::RaptorLake { .. } => {
            f = f.detail("Intel 13th/14th gen: the BIOS carries the CPU microcode (0x129/0x12B/0x12F fix the voltage degradation); update first");
        }
        CpuClass::AlderLake => {
            f = f.detail("Intel 600/700 boards: newer BIOS versions improve DDR5 memory training");
        }
        _ => {}
    }
    out.findings
        .push(f.detail("updating the BIOS resets settings: re-check RAM speed afterwards"));
}

fn memory_rules(p: &Platform, out: &mut Out) {
    let n = p.dimms.len();
    if n == 0 {
        return;
    }
    if p.mixed_kits {
        let kinds: Vec<String> = p
            .dimms
            .iter()
            .map(|d| {
                format!(
                    "{}: {} {} {}",
                    d.slot,
                    d.size_mb.map_or("?".into(), |s| format!("{} GB", s / 1024)),
                    d.manufacturer,
                    d.part
                )
            })
            .collect();
        let mut f = Finding::new(
            Severity::Warn,
            "Mixed memory modules (different part numbers/sizes/vendors): a classic cause of memory errors",
        )
        .score(if p.memory_oc { 7 } else { 5 });
        for k in kinds {
            f = f.detail(k);
        }
        out.findings.push(f.detail(
            "modules are only validated as a kit: test each kit alone, or run at JEDEC speed",
        ));
    }
    if n == 3 || (n == 1 && !p.laptop) {
        out.findings.push(
            Finding::new(
                Severity::Note,
                format!("{n} memory module(s) installed: not a matched dual-channel pair"),
            )
            .detail("works, but uneven population makes memory training harder"),
        );
    }
    let (Some(rated), Some(cfg)) = (p.mem_rated_mts, p.mem_configured_mts) else {
        return;
    };
    if !p.memory_oc {
        return;
    }
    let max_gb = p.dimms.iter().filter_map(|d| d.size_mb).max().unwrap_or(0) / 1024;
    let dual_rank = p.dimms.iter().any(|d| d.rank.unwrap_or(1) >= 2);
    let ddr5 = p.ddr5();
    let profile = match p.cpu_vendor {
        Vendor::Amd if ddr5 => "EXPO",
        Vendor::Amd => "DOCP/XMP",
        Vendor::Intel => "XMP",
        Vendor::Unknown => "EXPO/XMP",
    };
    let mut sev = Severity::Note;
    let mut score = 4;
    let mut why: Vec<String> = Vec::new();
    match (&p.cpu_class, ddr5) {
        (CpuClass::Am5 { series, .. }, true) => {
            if n >= 4 {
                sev = Severity::Warn;
                score = 9;
                why.push(format!(
                    "4 DIMMs (2 per channel) on AM5: AMD only specifies 2DPC at about 3600-{} MT/s; {cfg} MT/s with 4 modules is frequently unstable",
                    if *series >= 9000 { 4400 } else { 3600 }
                ));
            }
            if dual_rank && max_gb >= 32 && cfg >= 6000 {
                sev = Severity::Warn;
                score = score.max(if cfg > 6000 { 8 } else { 7 });
                why.push(format!(
                    "high-capacity dual-rank modules ({max_gb} GB each) at {cfg} MT/s stress the memory controller much more than 2x16 GB single-rank kits; 6000 is already at the edge for 2x48 GB"
                ));
            }
            if cfg > 6000 {
                score = score.max(6);
                if sev < Severity::Warn {
                    sev = Severity::Warn;
                }
                why.push("above 6000 MT/s, UCLK=MEMCLK (1:1) needs a strong memory controller (6200-6400 1:1 is silicon lottery) and FCLK/VSOC tuning; the safe sweet spot is 6000 1:1 with FCLK 2000".to_string());
            }
            if why.is_empty() {
                why.push(format!(
                    "{cfg} MT/s with 2 modules on AM5 is usually fine, but EXPO is still an overclock of the memory controller (VSOC raised); rule it out when crashes are random"
                ));
            }
        }
        (CpuClass::RaptorLake { .. } | CpuClass::AlderLake, true) => {
            if n >= 4 && cfg > 5200 {
                sev = Severity::Warn;
                score = 8;
                why.push(format!(
                    "4 DDR5 DIMMs at {cfg} MT/s on Intel 12th-14th gen: 2DPC usually tops out around 4800-5600"
                ));
            }
            if dual_rank && max_gb >= 32 && cfg > 6000 {
                sev = Severity::Warn;
                score = score.max(7);
                why.push(format!(
                    "dual-rank {max_gb} GB modules at {cfg} MT/s need a strong memory controller"
                ));
            }
            if cfg >= 7000 {
                sev = Severity::Warn;
                score = score.max(7);
                why.push(format!(
                    "{cfg} MT/s needs a top memory controller and a 2-slot-class board"
                ));
            }
            if why.is_empty() {
                why.push(format!(
                    "XMP at {cfg} MT/s is an overclock of the memory controller"
                ));
            }
        }
        (CpuClass::Am4 { series, .. }, false) => {
            let fclk = cfg / 2;
            if cfg > 3600 {
                sev = Severity::Warn;
                score = 7;
                why.push(format!(
                    "DDR4-{cfg} needs FCLK {fclk} MHz for 1:1; Ryzen {series} is commonly unstable above FCLK 1800-1900 (WHEA 19 bus/interconnect errors, USB dropouts)"
                ));
            }
            if n >= 4 && dual_rank && cfg >= 3600 {
                sev = Severity::Warn;
                score = score.max(7);
                why.push(
                    "4 dual-rank DDR4 modules at 3600+ is hard for the AM4 memory controller"
                        .into(),
                );
            }
            if why.is_empty() {
                why.push(format!("DOCP/XMP DDR4-{cfg} on AM4 (FCLK {fclk} MHz)"));
            }
        }
        _ => {
            if n >= 4 {
                sev = Severity::Warn;
                score = 6;
                why.push(format!("4 modules at an overclocked {cfg} MT/s"));
            } else {
                why.push(format!(
                    "memory runs at {cfg} MT/s instead of the rated {rated}"
                ));
            }
        }
    }
    let mut f = Finding::new(
        sev,
        format!(
            "RAM overclocked by {profile}: {} on {}",
            p.ram_line(),
            p.cpu.as_deref().unwrap_or("this CPU")
        ),
    )
    .score(score);
    for w in why {
        f = f.detail(w);
    }
    f = f.detail(format!(
        "try: set memory to JEDEC/Auto ({rated} MT/s, {profile} off) for a week of normal use; if the crashes stop, the memory overclock is the cause"
    ));
    out.findings.push(f);
}

fn cpu_rules(p: &Platform, now: Timestamp, out: &mut Out, md: &mut String) {
    match &p.cpu_class {
        CpuClass::RaptorLake {
            generation,
            affected,
            maybe,
        } => {
            if !affected && !maybe {
                return;
            }
            let cpu = p.cpu.as_deref().unwrap_or("Intel 13th/14th gen");
            let shipped: Vec<&str> = match p.bios_date {
                Some(d) => RAPTOR_MICROCODE
                    .iter()
                    .filter(|(_, (y, m, dd), _)| ts(*y, *m, *dd).is_some_and(|t| d >= t))
                    .map(|(v, _, _)| *v)
                    .collect(),
                None => Vec::new(),
            };
            let (sev, score, mc) = match (p.bios_date, shipped.last()) {
                (None, _) => (
                    Severity::Warn,
                    7,
                    "BIOS date unknown: check the microcode revision in HWiNFO (must be 0x12B or newer, ideally 0x12F)".to_string(),
                ),
                (Some(_), None) => (
                    Severity::Bad,
                    9,
                    "the BIOS predates every fix (0x125/0x129/0x12B/0x12F): the CPU has been running with the voltage bug that degrades it".to_string(),
                ),
                (Some(_), Some(&"0x12F")) => (
                    Severity::Warn,
                    6,
                    "the BIOS date suggests microcode 0x12F (latest fix) may be included; verify in HWiNFO".to_string(),
                ),
                (Some(_), Some(&v)) => (
                    Severity::Warn,
                    8,
                    format!("the BIOS date suggests microcode {v} at best: not the latest fix (0x12F)"),
                ),
            };
            let sev = if *maybe && !affected {
                Severity::Note
            } else {
                sev
            };
            let score = if *maybe && !affected { 3 } else { score };
            let mut f = Finding::new(
                sev,
                format!(
                    "{cpu}: Intel {generation}th gen desktop CPU {} the Raptor Lake instability/degradation issue (Vmin shift)",
                    if *affected { "affected by" } else { "possibly affected by (depends on silicon stepping)" }
                ),
            )
            .score(score)
            .detail(mc)
            .detail("symptoms: random BSODs (0x124 / 0x9C / 0x139 / 0x3B), WHEA 18/19 on single cores, game/shader-compile crashes, 'out of video memory' errors, decompression (Oodle) errors")
            .detail("try: 1) update the BIOS to the newest version with microcode 0x12F and load 'Intel Default Settings' (no unlimited power limits, no undervolt/overclock); 2) if crashes continue after the update, the CPU is probably already degraded: Intel extended the warranty to 5 years for these CPUs - RMA it");
            if let Some(d) = p.bios_date {
                f = f.detail(format!(
                    "BIOS date {} ({} days before collection)",
                    super::util::fmt_day(d),
                    days_between(d, now)
                ));
            }
            out.findings.push(f);
            let _ = writeln!(
                md,
                "**Intel Raptor Lake note:** 13th/14th gen desktop CPUs (65 W and up) degrade when the CPU requests too high voltages. Fixes come only as microcode in BIOS updates: 0x125 (Jun 2024), 0x129 (Aug 2024), 0x12B (Sep 2024), 0x12F (2025). Damage already done is not reversed by the update.\n"
            );
        }
        CpuClass::Am5 { series, x3d } => {
            let mut f = Finding::new(
                Severity::Info,
                format!(
                    "AMD Ryzen {series} series on AM5{}",
                    if *x3d { " (X3D)" } else { "" }
                ),
            );
            if *x3d {
                f = f
                    .detail("X3D: PBO / Curve Optimizer undervolts are a frequent cause of idle/light-load crashes and WHEA 18/19 on single cores; run CoreCycler to test each core, or reset CO to 0")
                    .detail("SoC voltage (VSOC) must stay at or below 1.30 V (EXPO raises it; BIOSes since AGESA 1.0.0.7b cap it)");
                if *series == 7000
                    && p.bios_date
                        .is_some_and(|d| ts(2023, 5, 1).is_some_and(|t| d < t))
                {
                    out.findings.push(
                        Finding::new(
                            Severity::Bad,
                            "Ryzen 7000X3D with a BIOS from before May 2023: no VSOC limit (the 2023 burn-out issue); update the BIOS immediately",
                        )
                        .score(7),
                    );
                }
            }
            out.findings.push(f);
        }
        CpuClass::Am4 { series, x3d } => {
            let mut f = Finding::new(
                Severity::Info,
                format!("AMD Ryzen {series} series on AM4{}", if *x3d { " (X3D)" } else { "" }),
            )
            .detail("Ryzen 3000/5000: WHEA 19 'Bus/Interconnect' errors usually mean FCLK (Infinity Fabric) too high: lower RAM to 3600 / FCLK 1800 or raise VSOC slightly");
            if *x3d {
                f = f.detail("5800X3D/5700X3D: Curve Optimizer (via PBO2 Tuner) undervolts can cause crashes; reset to 0 when testing");
            }
            out.findings.push(f);
        }
        _ => {}
    }
}

/// A platform with just a CPU (other submodules' tests).
#[cfg(test)]
pub fn tests_platform(cpu: &str) -> Platform {
    let (cpu_vendor, cpu_class) = classify_cpu(cpu);
    Platform {
        cpu: Some(cpu.into()),
        cpu_vendor,
        cpu_class,
        cores: None,
        threads: None,
        socket: None,
        board: None,
        system: None,
        bios_version: None,
        bios_date: None,
        bios_date_raw: None,
        gpus: vec![],
        dimms: vec![],
        ram_total_gb: None,
        memory_oc: false,
        mem_configured_mts: None,
        mem_rated_mts: None,
        mixed_kits: false,
        laptop: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_classes() {
        let c = |s: &str| classify_cpu(s).1;
        assert_eq!(
            c("13th Gen Intel(R) Core(TM) i9-13900K"),
            CpuClass::RaptorLake {
                generation: 13,
                affected: true,
                maybe: false
            }
        );
        assert_eq!(
            c("Intel(R) Core(TM) i5-14600KF"),
            CpuClass::RaptorLake {
                generation: 14,
                affected: true,
                maybe: false
            }
        );
        assert_eq!(
            c("13th Gen Intel(R) Core(TM) i5-13400F"),
            CpuClass::RaptorLake {
                generation: 13,
                affected: false,
                maybe: true
            }
        );
        assert_eq!(c("13th Gen Intel(R) Core(TM) i7-13700H"), CpuClass::Mobile);
        assert_eq!(
            c("12th Gen Intel(R) Core(TM) i7-12700K"),
            CpuClass::AlderLake
        );
        assert_eq!(
            c("AMD Ryzen 7 7800X3D 8-Core Processor"),
            CpuClass::Am5 {
                series: 7000,
                x3d: true
            }
        );
        assert_eq!(
            c("AMD Ryzen 9 9950X 16-Core Processor"),
            CpuClass::Am5 {
                series: 9000,
                x3d: false
            }
        );
        assert_eq!(
            c("AMD Ryzen 7 8700G w/ Radeon 780M Graphics"),
            CpuClass::Am5 {
                series: 8000,
                x3d: false
            }
        );
        assert_eq!(
            c("AMD Ryzen 5 5600X 6-Core Processor"),
            CpuClass::Am4 {
                series: 5000,
                x3d: false
            }
        );
        assert_eq!(c("AMD Ryzen 7 7840HS w/ Radeon 780M"), CpuClass::Mobile);
        assert_eq!(
            c("AMD Ryzen 7 PRO 7745 8-Core"),
            CpuClass::Am5 {
                series: 7000,
                x3d: false
            }
        );
        assert_eq!(c("Intel(R) Core(TM) Ultra 9 285K"), CpuClass::Other);
        assert_eq!(c(""), CpuClass::Other);
        assert_eq!(c("i9-"), CpuClass::Other);
    }

    fn dimm(slot: &str, gb: u64, part: &str, rank: u8, rated: u32, cfg: u32) -> Dimm {
        Dimm {
            slot: slot.into(),
            size_mb: Some(gb * 1024),
            ddr: "DDR5".into(),
            manufacturer: "Vendor".into(),
            part: part.into(),
            rank: Some(rank),
            rated_mts: Some(rated),
            configured_mts: Some(cfg),
            ..Default::default()
        }
    }

    fn platform(cpu: &str, dimms: Vec<Dimm>) -> Platform {
        let (v, c) = classify_cpu(cpu);
        let rated = dimms.iter().filter_map(|d| d.rated_mts).min();
        let cfg = dimms.iter().filter_map(|d| d.configured_mts).max();
        let first = dimms.first().map(|d| (d.part.clone(), d.size_mb));
        Platform {
            cpu: Some(cpu.into()),
            cpu_vendor: v,
            cpu_class: c,
            cores: None,
            threads: None,
            socket: None,
            board: None,
            system: None,
            bios_version: Some("1.0".into()),
            bios_date: ts(2023, 1, 1),
            bios_date_raw: None,
            gpus: vec![],
            ram_total_gb: None,
            memory_oc: rated < cfg,
            mem_configured_mts: cfg,
            mem_rated_mts: rated,
            mixed_kits: dimms
                .iter()
                .any(|d| Some((d.part.clone(), d.size_mb)) != first),
            dimms,
            laptop: false,
        }
    }

    #[test]
    fn am5_big_dual_rank_expo() {
        let p = platform(
            "AMD Ryzen 9 9950X 16-Core Processor",
            vec![
                dimm("A2", 48, "KIT-6400", 2, 5200, 6200),
                dimm("B2", 48, "KIT-6400", 2, 5200, 6200),
            ],
        );
        let mut out = Out::default();
        memory_rules(&p, &mut out);
        let f = &out.findings[0];
        assert_eq!(f.severity, Severity::Warn);
        assert_eq!(f.score, 8);
        assert!(
            f.title
                .contains("2x48 GB DDR5 dual-rank, rated 5200, running 6200"),
            "{}",
            f.title
        );
        assert!(f.title.contains("EXPO"));
        assert!(f.details.iter().any(|d| d.contains("JEDEC")));
    }

    #[test]
    fn four_dimms_and_mixed() {
        let p = platform(
            "AMD Ryzen 7 7800X3D 8-Core Processor",
            vec![
                dimm("A1", 16, "X", 1, 4800, 6000),
                dimm("A2", 16, "X", 1, 4800, 6000),
                dimm("B1", 32, "Y", 2, 4800, 6000),
                dimm("B2", 32, "Y", 2, 4800, 6000),
            ],
        );
        let mut out = Out::default();
        memory_rules(&p, &mut out);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.starts_with("Mixed memory"))
        );
        let oc = out
            .findings
            .iter()
            .find(|f| f.title.starts_with("RAM overclocked"))
            .unwrap();
        assert_eq!(oc.score, 9);
        let mut md = String::new();
        cpu_rules(&p, Timestamp::now(), &mut out, &mut md);
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("VSOC") || f.details.iter().any(|d| d.contains("VSOC")))
        );
    }

    #[test]
    fn raptor_old_bios_is_bad() {
        let p = platform("13th Gen Intel(R) Core(TM) i9-13900K", vec![]);
        let mut out = Out::default();
        let mut md = String::new();
        cpu_rules(&p, Timestamp::now(), &mut out, &mut md);
        assert_eq!(out.findings[0].severity, Severity::Bad);
        assert!(out.findings[0].details[0].contains("predates"));
        let mut p2 = p.clone();
        p2.bios_date = ts(2024, 10, 1);
        let mut out = Out::default();
        cpu_rules(&p2, Timestamp::now(), &mut out, &mut md);
        assert!(
            out.findings[0].details[0].contains("0x12B"),
            "{:?}",
            out.findings[0]
        );
        bios_rules(&p, ts(2026, 12, 1).unwrap(), &mut out);
        assert!(out.findings.iter().any(|f| f.title.starts_with("BIOS")));
    }
}
