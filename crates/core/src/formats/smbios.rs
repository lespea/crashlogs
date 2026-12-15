//! SMBIOS memory info: `GetSystemFirmwareTable('RSMB')` → BIOS (type 0), system (type 1),
//! baseboard (type 2) and every memory device (type 17) with configured speed and voltage.
//! Live and offline (it describes the hardware the tool runs on, which offline is the same
//! PC booted into WinRE). Writes [`model::SMBIOS_MEMORY_JSON`].

use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows::Win32::System::SystemInformation::{FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable};

use crate::ctx::Ctx;
use crate::model;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(SmbiosMemory)]
}

pub struct SmbiosMemory;

impl Collector for SmbiosMemory {
    fn name(&self) -> &'static str {
        "SMBIOS memory"
    }
    fn expected(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(30)
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let raw = read_raw_smbios()?;
        let info = parse_raw_smbios(&raw)?;
        let populated: Vec<&MemoryDevice> =
            info.memory_devices.iter().filter(|d| d.populated).collect();
        r.note(format!(
            "SMBIOS {}, {} memory device(s), {} populated",
            info.smbios_version,
            info.memory_devices.len(),
            populated.len()
        ));
        for d in &populated {
            r.note(d.describe());
        }
        if info.memory_devices.is_empty() {
            r.warn("no memory device (type 17) structures in the SMBIOS table");
        }
        ctx.write_json(model::SMBIOS_MEMORY_JSON, &info)?;
        Ok(r)
    }
}

/// `'RSMB'` as the provider signature (big-endian ASCII).
const RSMB: u32 = u32::from_be_bytes(*b"RSMB");

fn read_raw_smbios() -> anyhow::Result<Vec<u8>> {
    let provider = FIRMWARE_TABLE_PROVIDER(RSMB);
    // SAFETY: size query with no buffer.
    let size = unsafe { GetSystemFirmwareTable(provider, 0, None) };
    if size == 0 {
        anyhow::bail!(
            "GetSystemFirmwareTable('RSMB') failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is a valid writable slice of the requested size.
    let got = unsafe { GetSystemFirmwareTable(provider, 0, Some(&mut buf)) };
    if got == 0 || got as usize > buf.len() {
        anyhow::bail!(
            "GetSystemFirmwareTable('RSMB') read failed: {}",
            std::io::Error::last_os_error()
        );
    }
    buf.truncate(got as usize);
    Ok(buf)
}

// ---------------------------------------------------------------------------------------------
// Data (system/smbios_memory.json)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SmbiosInfo {
    /// `major.minor` from the RawSMBIOSData header.
    pub smbios_version: String,
    pub bios: Option<BiosInfo>,
    pub system: Option<SystemInfo>,
    pub baseboard: Option<Baseboard>,
    /// Every type 17 structure, empty slots included (`populated: false`).
    pub memory_devices: Vec<MemoryDevice>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BiosInfo {
    pub vendor: String,
    pub version: String,
    pub release_date: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemInfo {
    pub manufacturer: String,
    pub product: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Baseboard {
    pub manufacturer: String,
    pub product: String,
    pub version: String,
}

/// One SMBIOS type 17 structure. Optional fields are `None` when the structure is too short
/// for them (older SMBIOS) or the firmware reports "unknown".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryDevice {
    pub handle: u16,
    /// Device locator, e.g. `DIMM_A1` / `ChannelA-DIMM1`.
    pub locator: String,
    /// Bank locator, e.g. `BANK 0` / `P0 CHANNEL A`.
    pub bank_locator: String,
    /// A module is installed (size not 0).
    pub populated: bool,
    pub size_mb: Option<u64>,
    /// `DIMM`, `SODIMM`, ... (raw code in `form_factor_code`).
    pub form_factor: String,
    pub form_factor_code: u8,
    /// `DDR4`, `DDR5`, ... (raw SMBIOS code in `memory_type_code`, the same number as
    /// CIM's `SMBIOSMemoryType`: DDR4 = 26 = 0x1A, DDR5 = 34 = 0x22).
    pub memory_type: String,
    pub memory_type_code: u8,
    /// Module's rated (SPD default) speed in MT/s.
    pub speed_mts: Option<u32>,
    /// Speed the firmware configured, MT/s (above `speed_mts` = XMP/EXPO/manual OC).
    pub configured_speed_mts: Option<u32>,
    pub manufacturer: String,
    pub part_number: String,
    /// Ranks (attributes bits 0-3), `None` if unknown.
    pub rank: Option<u8>,
    /// Millivolts (SMBIOS 2.8+), `None` if unknown.
    pub min_voltage_mv: Option<u16>,
    pub max_voltage_mv: Option<u16>,
    pub configured_voltage_mv: Option<u16>,
    pub data_width_bits: Option<u16>,
}

impl MemoryDevice {
    /// Locator for display: `A1`-style device locator, with the bank when it adds anything.
    pub fn label(&self) -> String {
        let loc = self.locator.trim();
        let bank = self.bank_locator.trim();
        match (loc.is_empty(), bank.is_empty()) {
            (true, true) => format!("handle 0x{:04X}", self.handle),
            (false, true) => loc.to_string(),
            (true, false) => bank.to_string(),
            (false, false) => format!("{loc} ({bank})"),
        }
    }

    /// One line, e.g. `DIMM_A1 (BANK 0): 16 GB DDR5 DIMM G.Skill F5-6000J3038F16G, rated 4800
    /// MT/s, configured 6000 MT/s @ 1.35 V (min 1.1 V, max 1.35 V), 1 rank(s)`.
    pub fn describe(&self) -> String {
        let mut s = format!("{}: ", self.label());
        if !self.populated {
            s.push_str("empty");
            return s;
        }
        if let Some(mb) = self.size_mb {
            if mb >= 1024 && mb % 1024 == 0 {
                s.push_str(&format!("{} GB ", mb / 1024));
            } else {
                s.push_str(&format!("{mb} MB "));
            }
        }
        s.push_str(&format!("{} {}", self.memory_type, self.form_factor));
        let vendor = [self.manufacturer.trim(), self.part_number.trim()]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        if !vendor.is_empty() {
            s.push_str(&format!(" {vendor}"));
        }
        s.push_str(&format!(
            ", rated {} MT/s, configured {} MT/s",
            opt(self.speed_mts),
            opt(self.configured_speed_mts)
        ));
        if let Some(v) = self.configured_voltage_mv {
            s.push_str(&format!(" @ {}", volts(v)));
        }
        if self.min_voltage_mv.is_some() || self.max_voltage_mv.is_some() {
            s.push_str(&format!(
                " (min {}, max {})",
                self.min_voltage_mv.map_or("?".into(), volts),
                self.max_voltage_mv.map_or("?".into(), volts)
            ));
        }
        if let Some(r) = self.rank {
            s.push_str(&format!(", {r} rank(s)"));
        }
        s
    }
}

fn opt(v: Option<u32>) -> String {
    v.map_or("?".into(), |v| v.to_string())
}

/// `1350` → `1.35 V`.
pub fn volts(mv: u16) -> String {
    let v = format!("{:.3}", f64::from(mv) / 1000.0);
    let v = v.trim_end_matches('0').trim_end_matches('.');
    format!("{v} V")
}

pub fn memory_type_name(code: u8) -> String {
    match code {
        0x01 => "Other",
        0x02 => "Unknown",
        0x03 => "DRAM",
        0x0F => "SDRAM",
        0x12 => "DDR",
        0x13 => "DDR2",
        0x14 => "DDR2 FB-DIMM",
        0x18 => "DDR3",
        0x1A => "DDR4",
        0x1B => "LPDDR",
        0x1C => "LPDDR2",
        0x1D => "LPDDR3",
        0x1E => "LPDDR4",
        0x1F => "Logical non-volatile device",
        0x20 => "HBM",
        0x21 => "HBM2",
        0x22 => "DDR5",
        0x23 => "LPDDR5",
        0x24 => "HBM3",
        _ => return format!("type 0x{code:02X}"),
    }
    .to_string()
}

pub fn form_factor_name(code: u8) -> String {
    match code {
        0x01 => "Other",
        0x02 => "Unknown",
        0x03 => "SIMM",
        0x04 => "SIP",
        0x05 => "Chip",
        0x06 => "DIP",
        0x07 => "ZIP",
        0x08 => "Proprietary Card",
        0x09 => "DIMM",
        0x0A => "TSOP",
        0x0B => "Row of chips",
        0x0C => "RIMM",
        0x0D => "SODIMM",
        0x0E => "SRIMM",
        0x0F => "FB-DIMM",
        0x10 => "Die",
        0x11 => "CAMM",
        _ => return format!("form factor 0x{code:02X}"),
    }
    .to_string()
}

// ---------------------------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------------------------

/// One raw SMBIOS structure: formatted area (header included) and its strings.
struct Structure<'a> {
    ty: u8,
    data: &'a [u8],
    strings: Vec<String>,
}

impl Structure<'_> {
    fn u8_at(&self, off: usize) -> Option<u8> {
        self.data.get(off).copied()
    }
    fn u16_at(&self, off: usize) -> Option<u16> {
        let b = self.data.get(off..off + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32_at(&self, off: usize) -> Option<u32> {
        let b = self.data.get(off..off + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    /// String referenced by the byte at `off` (1-based index; 0 = none).
    fn str_at(&self, off: usize) -> String {
        match self.u8_at(off) {
            Some(i) if i > 0 => self
                .strings
                .get(i as usize - 1)
                .cloned()
                .unwrap_or_default(),
            _ => String::new(),
        }
    }
}

/// Split the structure table into structures. Stops at type 127 (end of table) or at the
/// first malformed structure (what was parsed so far is kept).
fn structures(table: &[u8]) -> Vec<Structure<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= table.len() {
        let ty = table[off];
        let len = table[off + 1] as usize;
        if len < 4 || off + len > table.len() {
            break;
        }
        let data = &table[off..off + len];
        // String set: NUL-terminated strings, ended by an extra NUL ("\0\0" when empty).
        let mut strings = Vec::new();
        let mut p = off + len;
        let mut ended = false;
        if table.get(p..p + 2) == Some(&[0, 0]) {
            p += 2;
            ended = true;
        } else {
            while p < table.len() {
                let start = p;
                while p < table.len() && table[p] != 0 {
                    p += 1;
                }
                strings.push(String::from_utf8_lossy(&table[start..p]).trim().to_string());
                p += 1; // the string's NUL
                if table.get(p) == Some(&0) {
                    p += 1;
                    ended = true;
                    break;
                }
            }
        }
        out.push(Structure { ty, data, strings });
        if ty == 127 || !ended {
            break;
        }
        off = p;
    }
    out
}

/// Parse `GetSystemFirmwareTable('RSMB')` output: the 8-byte RawSMBIOSData header
/// (`Used20CallingMethod, MajorVersion, MinorVersion, DmiRevision, u32 Length`), then the
/// structure table.
pub fn parse_raw_smbios(raw: &[u8]) -> anyhow::Result<SmbiosInfo> {
    if raw.len() < 8 {
        anyhow::bail!("SMBIOS data too short ({} bytes)", raw.len());
    }
    let (major, minor) = (raw[1], raw[2]);
    let len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let table = &raw[8..(8 + len).min(raw.len())];
    let mut info = SmbiosInfo {
        smbios_version: format!("{major}.{minor}"),
        ..Default::default()
    };
    for s in structures(table) {
        match s.ty {
            0 if info.bios.is_none() => {
                info.bios = Some(BiosInfo {
                    vendor: s.str_at(0x04),
                    version: s.str_at(0x05),
                    release_date: s.str_at(0x08),
                });
            }
            1 if info.system.is_none() => {
                info.system = Some(SystemInfo {
                    manufacturer: s.str_at(0x04),
                    product: s.str_at(0x05),
                    version: s.str_at(0x06),
                });
            }
            2 if info.baseboard.is_none() => {
                info.baseboard = Some(Baseboard {
                    manufacturer: s.str_at(0x04),
                    product: s.str_at(0x05),
                    version: s.str_at(0x06),
                });
            }
            17 => info.memory_devices.push(memory_device(&s)),
            _ => {}
        }
    }
    Ok(info)
}

/// A speed field: 0 = unknown, 0xFFFF = see the 32-bit extended field (bits 0-30).
fn speed(s: &Structure<'_>, off: usize, ext_off: usize) -> Option<u32> {
    match s.u16_at(off)? {
        0 => None,
        0xFFFF => s
            .u32_at(ext_off)
            .map(|v| v & 0x7FFF_FFFF)
            .filter(|v| *v > 0),
        v => Some(u32::from(v)),
    }
}

fn memory_device(s: &Structure<'_>) -> MemoryDevice {
    let size_raw = s.u16_at(0x0C);
    let size_mb = match size_raw {
        None | Some(0) | Some(0xFFFF) => None,
        // Extended Size (2.7+): MB in bits 0-30.
        Some(0x7FFF) => s.u32_at(0x1C).map(|v| u64::from(v & 0x7FFF_FFFF)),
        // Bit 15 set: the value is in KB.
        Some(v) if v & 0x8000 != 0 => Some(u64::from(v & 0x7FFF) / 1024),
        Some(v) => Some(u64::from(v)),
    };
    let ff = s.u8_at(0x0E).unwrap_or(0);
    let ty = s.u8_at(0x12).unwrap_or(0);
    let mv = |off| s.u16_at(off).filter(|v| *v > 0);
    MemoryDevice {
        handle: s.u16_at(0x02).unwrap_or(0),
        locator: s.str_at(0x10),
        bank_locator: s.str_at(0x11),
        populated: !matches!(size_raw, None | Some(0)),
        size_mb,
        form_factor: form_factor_name(ff),
        form_factor_code: ff,
        memory_type: memory_type_name(ty),
        memory_type_code: ty,
        speed_mts: speed(s, 0x15, 0x54),
        configured_speed_mts: speed(s, 0x20, 0x58),
        manufacturer: s.str_at(0x17),
        part_number: s.str_at(0x1A),
        rank: s.u8_at(0x1B).map(|a| a & 0x0F).filter(|r| *r > 0),
        min_voltage_mv: mv(0x22),
        max_voltage_mv: mv(0x24),
        configured_voltage_mv: mv(0x26),
        data_width_bits: s.u16_at(0x0A).filter(|w| *w != 0 && *w != 0xFFFF),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Append one structure (formatted area + strings) to a table.
    fn push(table: &mut Vec<u8>, ty: u8, handle: u16, body: &[u8], strings: &[&str]) {
        table.push(ty);
        table.push((4 + body.len()) as u8);
        table.extend_from_slice(&handle.to_le_bytes());
        table.extend_from_slice(body);
        if strings.is_empty() {
            table.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                table.extend_from_slice(s.as_bytes());
                table.push(0);
            }
            table.push(0);
        }
    }

    /// Type 17 body (offset 4 onwards) of an SMBIOS 3.3+ memory device.
    #[allow(clippy::too_many_arguments)]
    fn type17(
        size: u16,
        ext_size: u32,
        ty: u8,
        speed: u16,
        conf: u16,
        ext_speed: u32,
        ext_conf: u32,
        volts: (u16, u16, u16),
    ) -> Vec<u8> {
        let mut d = vec![0u8; 0x5C];
        let put16 = |d: &mut Vec<u8>, off: usize, v: u16| {
            d[off..off + 2].copy_from_slice(&v.to_le_bytes());
        };
        put16(&mut d, 0x08, 64); // total width
        put16(&mut d, 0x0A, 64); // data width
        put16(&mut d, 0x0C, size);
        d[0x0E] = 0x09; // DIMM
        d[0x10] = 1; // locator
        d[0x11] = 2; // bank locator
        d[0x12] = ty;
        put16(&mut d, 0x15, speed);
        d[0x17] = 3; // manufacturer
        d[0x1A] = 4; // part number
        d[0x1B] = 0x02; // 2 ranks
        d[0x1C..0x20].copy_from_slice(&ext_size.to_le_bytes());
        put16(&mut d, 0x20, conf);
        put16(&mut d, 0x22, volts.0);
        put16(&mut d, 0x24, volts.1);
        put16(&mut d, 0x26, volts.2);
        d[0x54..0x58].copy_from_slice(&ext_speed.to_le_bytes());
        d[0x58..0x5C].copy_from_slice(&ext_conf.to_le_bytes());
        d[4..].to_vec()
    }

    /// A hand-built RawSMBIOSData buffer: BIOS, baseboard, two populated DDR5 DIMMs (one with
    /// extended speed/size fields), one empty slot, an unknown type, end of table.
    pub(crate) fn sample_raw() -> Vec<u8> {
        let mut t = Vec::new();
        let mut bios = vec![0u8; 0x18 - 4];
        bios[0] = 1; // vendor (offset 4)
        bios[1] = 2; // version (offset 5)
        bios[4] = 3; // date (offset 8)
        push(
            &mut t,
            0,
            0x0000,
            &bios,
            &[
                "American Megatrends International, LLC.",
                "1.A0",
                "11/05/2026",
            ],
        );
        let mut bb = vec![0u8; 0x0F - 4];
        bb[0] = 1;
        bb[1] = 2;
        bb[2] = 3;
        push(
            &mut t,
            2,
            0x0002,
            &bb,
            &["Micro-Star International Co., Ltd.", "MAG B650", "1.0"],
        );
        push(
            &mut t,
            17,
            0x0040,
            &type17(16384, 0, 0x22, 5200, 6200, 0, 0, (1100, 1350, 1350)),
            &["DIMM_A1", "P0 CHANNEL A", "Unifosa", "UD5-6400"],
        );
        // 32 GB via Extended Size, speeds via the extended fields.
        push(
            &mut t,
            17,
            0x0041,
            &type17(
                0x7FFF,
                32768,
                0x22,
                0xFFFF,
                0xFFFF,
                70000,
                66000,
                (1100, 1450, 1400),
            ),
            &["DIMM_B1", "P0 CHANNEL B", "Unifosa", "UD5-7000"],
        );
        // Empty slot: size 0, no strings.
        push(
            &mut t,
            17,
            0x0042,
            &type17(0, 0, 0x02, 0, 0, 0, 0, (0, 0, 0)),
            &[],
        );
        push(&mut t, 200, 0x0050, &[1, 2, 3], &["vendor junk"]);
        push(&mut t, 127, 0xFEFF, &[], &[]);
        let mut raw = vec![0, 3, 6, 0];
        raw.extend_from_slice(&(t.len() as u32).to_le_bytes());
        raw.extend_from_slice(&t);
        raw
    }

    #[test]
    fn parses_hand_built_table() {
        let info = parse_raw_smbios(&sample_raw()).unwrap();
        assert_eq!(info.smbios_version, "3.6");
        let bios = info.bios.as_ref().unwrap();
        assert_eq!(bios.vendor, "American Megatrends International, LLC.");
        assert_eq!(bios.version, "1.A0");
        assert_eq!(bios.release_date, "11/05/2026");
        assert_eq!(info.baseboard.as_ref().unwrap().product, "MAG B650");
        assert!(info.system.is_none());
        assert_eq!(info.memory_devices.len(), 3);

        let a1 = &info.memory_devices[0];
        assert!(a1.populated);
        assert_eq!(a1.locator, "DIMM_A1");
        assert_eq!(a1.bank_locator, "P0 CHANNEL A");
        assert_eq!(a1.size_mb, Some(16384));
        assert_eq!(a1.memory_type, "DDR5");
        assert_eq!(a1.memory_type_code, 34);
        assert_eq!(a1.form_factor, "DIMM");
        assert_eq!(a1.speed_mts, Some(5200));
        assert_eq!(a1.configured_speed_mts, Some(6200));
        assert_eq!(a1.manufacturer, "Unifosa");
        assert_eq!(a1.part_number, "UD5-6400");
        assert_eq!(a1.rank, Some(2));
        assert_eq!(a1.configured_voltage_mv, Some(1350));
        assert_eq!(a1.min_voltage_mv, Some(1100));
        assert_eq!(a1.data_width_bits, Some(64));
        assert_eq!(
            a1.describe(),
            "DIMM_A1 (P0 CHANNEL A): 16 GB DDR5 DIMM Unifosa UD5-6400, rated 5200 MT/s, \
             configured 6200 MT/s @ 1.35 V (min 1.1 V, max 1.35 V), 2 rank(s)"
        );

        let b1 = &info.memory_devices[1];
        assert_eq!(b1.size_mb, Some(32768));
        assert_eq!(b1.speed_mts, Some(70000));
        assert_eq!(b1.configured_speed_mts, Some(66000));
        assert_eq!(b1.configured_voltage_mv, Some(1400));

        let empty = &info.memory_devices[2];
        assert!(!empty.populated);
        assert_eq!(empty.size_mb, None);
        assert_eq!(empty.locator, "");
        assert_eq!(empty.speed_mts, None);
        assert_eq!(empty.configured_voltage_mv, None);
        assert_eq!(empty.describe(), "handle 0x0042: empty");
    }

    #[test]
    fn old_and_truncated_tables_do_not_panic() {
        // SMBIOS 2.3-style type 17 (0x1B bytes): no voltages, no configured speed.
        let mut t = Vec::new();
        let mut d = vec![0u8; 0x1B - 4];
        d[0x0C - 4..0x0E - 4].copy_from_slice(&(0x8000u16 | 512).to_le_bytes()); // 512 KB
        d[0x12 - 4] = 0x12;
        d[0x15 - 4..0x17 - 4].copy_from_slice(&400u16.to_le_bytes());
        push(&mut t, 17, 1, &d, &[]);
        let mut raw = vec![0, 2, 3, 0];
        raw.extend_from_slice(&(t.len() as u32).to_le_bytes());
        raw.extend_from_slice(&t);
        let info = parse_raw_smbios(&raw).unwrap();
        let m = &info.memory_devices[0];
        assert_eq!(m.size_mb, Some(0));
        assert_eq!(m.memory_type, "DDR");
        assert_eq!(m.speed_mts, Some(400));
        assert_eq!(m.configured_speed_mts, None);
        assert_eq!(m.configured_voltage_mv, None);

        // Every truncation of a real table parses without panicking.
        let full = sample_raw();
        for n in 0..full.len() {
            let _ = parse_raw_smbios(&full[..n]);
        }
        // A bogus length byte stops parsing.
        let mut bad = full.clone();
        bad[9] = 2;
        assert!(parse_raw_smbios(&bad).unwrap().memory_devices.is_empty());
    }

    #[test]
    fn volts_format() {
        assert_eq!(volts(1350), "1.35 V");
        assert_eq!(volts(1100), "1.1 V");
        assert_eq!(volts(1200), "1.2 V");
        assert_eq!(volts(1000), "1 V");
    }

    /// The real table of the machine running the tests (no admin needed).
    #[test]
    fn reads_this_machine() {
        if let Ok(raw) = read_raw_smbios() {
            let info = parse_raw_smbios(&raw).unwrap();
            assert!(!info.smbios_version.is_empty());
        }
    }
}
