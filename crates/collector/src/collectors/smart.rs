//! SMART / disk health read natively, like CrystalDiskInfo, from every `\\.\PhysicalDriveN`
//! (N = 0..31) → [`SMART_JSON`] (`system/smart.json`). Works live and offline (WinRE): the
//! physical disks are the same hardware either way.
//!
//! Per disk:
//! - `IOCTL_STORAGE_QUERY_PROPERTY` / `StorageDeviceProperty` → bus type, model, serial,
//!   firmware (NVMe: serial/model/firmware from Identify Controller when available);
//!   `IOCTL_DISK_GET_LENGTH_INFO` (fallback `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`) → size.
//! - NVMe: `IOCTL_STORAGE_QUERY_PROPERTY` with `StorageDeviceProtocolSpecificProperty`
//!   (fallback `StorageAdapterProtocolSpecificProperty`), NVMe log page 0x02 (SMART / Health
//!   Information, 512 bytes) → [`NvmeHealth`]. Method `nvme-log`.
//! - SATA/ATA: `SMART_RCV_DRIVE_DATA` READ ATTRIBUTES (0xD0) + READ THRESHOLDS (0xD1)
//!   (method `ata-smart`), fallback `IOCTL_ATA_PASS_THROUGH` with the same commands (method
//!   `ata-passthrough`) → [`AtaAttr`] list.
//! - USB bridges, RAID/RST, SCSI/SAS, virtual disks, SD cards: `error` says why there is no
//!   SMART (no SAT pass-through in this version).
//!
//! Every disk is probed on its own worker thread with a time limit ([`PER_DISK_TIMEOUT`]),
//! so a dying disk that hangs an IOCTL can't stall the collector. Nothing is written to any
//! disk: only read/identify commands are sent.
//!
//! JSON shape (array, one object per disk that exists):
//! ```text
//! {"disk":"PhysicalDrive0","model":"..","serial":"..","firmware":"..","bus":"NVMe",
//!  "size_bytes":1000204886016,            (omitted when unknown)
//!  "method":"nvme-log"|"ata-smart"|"ata-passthrough"|null,
//!  "error":"..",                          (omitted when SMART was read)
//!  "nvme":{"critical_warning":0,"critical_warning_bits":["available_spare_low",..],
//!          "temperature_c":41,"available_spare":100,"available_spare_threshold":10,
//!          "percentage_used":3,"data_units_read":..,"data_units_written":..,
//!          "power_cycles":..,"power_on_hours":..,"unsafe_shutdowns":..,"media_errors":..,
//!          "error_log_entries":..,"warning_temp_time_min":0,"critical_temp_time_min":0},
//!  "ata":[{"id":5,"name":"Reallocated Sectors Count","value":100,"worst":100,
//!          "threshold":10,"raw":0}, ..]}
//! ```
//! `error` starts with `access denied` when admin rights are missing.

use std::ffi::c_void;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::ctx::Ctx;
use crate::runner::{Collector, CollectorReport, THREAD_PREFIX};

pub use crate::model::SMART_JSON;

/// `\\.\PhysicalDrive0` .. `\\.\PhysicalDrive31`.
const MAX_DRIVES: u32 = 32;
/// Time limit for one disk (open + all queries).
pub const PER_DISK_TIMEOUT: Duration = Duration::from_secs(15);
const BUDGET: Duration = Duration::from_secs(60);
/// Size of the NVMe SMART / Health Information log page and of an ATA SMART data sector.
const PAGE: usize = 512;

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(Smart)]
}

// =============================================================================================
// JSON model
// =============================================================================================

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SmartDisk {
    pub disk: String,
    pub model: String,
    pub serial: String,
    pub firmware: String,
    pub bus: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub method: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvme: Option<NvmeHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ata: Option<Vec<AtaAttr>>,
}

/// NVMe SMART / Health Information log (log page 0x02). 128-bit counters saturate to u64.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct NvmeHealth {
    pub critical_warning: u8,
    pub critical_warning_bits: Vec<&'static str>,
    /// Composite temperature; `null` when the drive reports 0 K.
    pub temperature_c: Option<i64>,
    pub available_spare: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    /// In thousands of 512-byte units (as the NVMe spec counts them).
    pub data_units_read: u64,
    pub data_units_written: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
    pub warning_temp_time_min: u32,
    pub critical_temp_time_min: u32,
}

/// One ATA SMART attribute. `threshold` is 0 when the threshold sector was not readable.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AtaAttr {
    pub id: u8,
    pub name: &'static str,
    pub value: u8,
    pub worst: u8,
    pub threshold: u8,
    /// 48-bit raw value, little endian.
    pub raw: u64,
}

/// Names of the NVMe critical warning bits 0..5.
pub const NVME_WARNING_BITS: [&str; 6] = [
    "available_spare_low",
    "temperature",
    "reliability_degraded",
    "read_only",
    "volatile_backup_failed",
    "pmr_read_only",
];

/// Common ATA SMART attribute names (vendor meanings vary for some ids).
pub fn ata_attr_name(id: u8) -> &'static str {
    match id {
        1 => "Raw Read Error Rate",
        3 => "Spin-Up Time",
        4 => "Start/Stop Count",
        5 => "Reallocated Sectors Count",
        7 => "Seek Error Rate",
        9 => "Power-On Hours",
        10 => "Spin Retry Count",
        12 => "Power Cycle Count",
        177 => "Wear Leveling Count",
        179 => "Used Reserved Block Count",
        181 => "Program Fail Count",
        182 => "Erase Fail Count",
        183 => "Runtime Bad Block",
        184 => "End-to-End Error",
        187 => "Reported Uncorrectable Errors",
        188 => "Command Timeout",
        189 => "High Fly Writes",
        190 => "Airflow Temperature",
        191 => "G-Sense Error Rate",
        192 => "Power-off Retract Count",
        193 => "Load Cycle Count",
        194 => "Temperature",
        195 => "Hardware ECC Recovered",
        196 => "Reallocation Event Count",
        197 => "Current Pending Sector Count",
        198 => "Uncorrectable Sector Count",
        199 => "UltraDMA CRC Error Count",
        200 => "Write Error Rate",
        231 => "SSD Life Left",
        233 => "Media Wearout Indicator",
        241 => "Total LBAs Written",
        242 => "Total LBAs Read",
        _ => "Vendor specific",
    }
}

/// `STORAGE_BUS_TYPE` → display name.
pub fn bus_name(bus: u32) -> &'static str {
    match bus {
        0 => "Unknown",
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "1394",
        5 => "SSA",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "File-backed virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Other",
    }
}

// =============================================================================================
// Parsers (pure, unit-tested)
// =============================================================================================

fn u16_at(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0)
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

/// 16-byte little-endian NVMe counter, saturated to u64.
fn u128_sat(b: &[u8], off: usize) -> u64 {
    let Some(s) = b.get(off..off + 16) else {
        return 0;
    };
    let mut a = [0u8; 16];
    a.copy_from_slice(s);
    u64::try_from(u128::from_le_bytes(a)).unwrap_or(u64::MAX)
}

/// Parse an NVMe SMART / Health Information log page (512 bytes; at least 200 needed).
pub fn parse_nvme_health(b: &[u8]) -> Option<NvmeHealth> {
    if b.len() < 200 {
        return None;
    }
    let cw = b[0];
    let kelvin = u16_at(b, 1);
    Some(NvmeHealth {
        critical_warning: cw,
        critical_warning_bits: NVME_WARNING_BITS
            .iter()
            .enumerate()
            .filter(|(i, _)| cw & (1 << i) != 0)
            .map(|(_, n)| *n)
            .collect(),
        temperature_c: (kelvin > 0).then(|| i64::from(kelvin) - 273),
        available_spare: b[3],
        available_spare_threshold: b[4],
        percentage_used: b[5],
        data_units_read: u128_sat(b, 32),
        data_units_written: u128_sat(b, 48),
        power_cycles: u128_sat(b, 112),
        power_on_hours: u128_sat(b, 128),
        unsafe_shutdowns: u128_sat(b, 144),
        media_errors: u128_sat(b, 160),
        error_log_entries: u128_sat(b, 176),
        warning_temp_time_min: u32_at(b, 192),
        critical_temp_time_min: u32_at(b, 196),
    })
}

/// Parse ATA SMART READ DATA (attributes) and, if available, READ THRESHOLDS sectors: 30
/// 12-byte records from offset 2. Records with id 0 are unused.
pub fn parse_ata_smart(attrs: &[u8], thresholds: Option<&[u8]>) -> Vec<AtaAttr> {
    let threshold_of = |id: u8| -> u8 {
        let Some(t) = thresholds else { return 0 };
        (0..30)
            .filter_map(|i| t.get(2 + i * 12..2 + i * 12 + 2))
            .find(|r| r[0] == id)
            .map_or(0, |r| r[1])
    };
    let mut v = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        let Some(r) = attrs.get(off..off + 12) else {
            break;
        };
        let id = r[0];
        if id == 0 {
            continue;
        }
        let mut raw = [0u8; 8];
        raw[..6].copy_from_slice(&r[5..11]);
        v.push(AtaAttr {
            id,
            name: ata_attr_name(id),
            value: r[3],
            worst: r[4],
            threshold: threshold_of(id),
            raw: u64::from_le_bytes(raw),
        });
    }
    v
}

/// What `StorageDeviceProperty` says about a disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub serial: String,
    pub bus: u32,
}

impl DeviceInfo {
    /// Vendor + product, without a generic "ATA" vendor or a repeated vendor name.
    pub fn model(&self) -> String {
        let v = self.vendor.trim();
        let p = self.product.trim();
        if v.is_empty()
            || v.eq_ignore_ascii_case("ata")
            || v.eq_ignore_ascii_case("nvme")
            || p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase())
        {
            p.to_string()
        } else if p.is_empty() {
            v.to_string()
        } else {
            format!("{v} {p}")
        }
    }
}

/// NUL-terminated ASCII string at `off` (0 = absent), trimmed.
fn c_str_at(b: &[u8], off: u32) -> String {
    let off = off as usize;
    if off == 0 || off >= b.len() {
        return String::new();
    }
    let s = &b[off..];
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    s[..end]
        .iter()
        .map(|&c| {
            if c.is_ascii_graphic() || c == b' ' {
                c as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Parse a `STORAGE_DEVICE_DESCRIPTOR`.
pub fn parse_device_descriptor(b: &[u8]) -> Option<DeviceInfo> {
    if b.len() < 36 {
        return None;
    }
    Some(DeviceInfo {
        vendor: c_str_at(b, u32_at(b, 12)),
        product: c_str_at(b, u32_at(b, 16)),
        revision: c_str_at(b, u32_at(b, 20)),
        serial: c_str_at(b, u32_at(b, 24)),
        bus: u32_at(b, 28),
    })
}

// =============================================================================================
// Win32 probing
// =============================================================================================

/// A failed query: message plus whether it was "access denied".
#[derive(Debug, Clone)]
struct Fail {
    msg: String,
    denied: bool,
}

impl Fail {
    fn new(msg: impl Into<String>) -> Fail {
        Fail {
            msg: msg.into(),
            denied: false,
        }
    }
}

/// Win32 error code inside an HRESULT_FROM_WIN32.
fn win32_code(e: &windows::core::Error) -> Option<u32> {
    let hr = e.code().0 as u32;
    (hr & 0xFFFF_0000 == 0x8007_0000).then_some(hr & 0xFFFF)
}

impl From<windows::core::Error> for Fail {
    fn from(e: windows::core::Error) -> Fail {
        Fail {
            denied: win32_code(&e) == Some(5),
            msg: e.to_string().trim().to_string(),
        }
    }
}

struct Handle(windows::Win32::Foundation::HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

enum Open {
    /// (handle, opened with read/write access)
    Ok(Handle, bool),
    /// No such drive.
    Missing,
    Err(Fail),
}

fn open_disk(path: &str) -> Open {
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::core::HSTRING;
    let name = HSTRING::from(path);
    let open = |access: u32| {
        // SAFETY: plain CreateFileW call with a valid NUL-terminated path.
        unsafe {
            CreateFileW(
                &name,
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
    };
    match open(GENERIC_READ.0 | GENERIC_WRITE.0) {
        Ok(h) => Open::Ok(Handle(h), true),
        Err(e) if matches!(win32_code(&e), Some(2 | 3 | 15 | 21)) => Open::Missing,
        Err(first) => match open(0) {
            Ok(h) => Open::Ok(Handle(h), false),
            Err(e) if matches!(win32_code(&e), Some(2 | 3)) => Open::Missing,
            Err(_) => Open::Err(Fail::from(first)),
        },
    }
}

/// DeviceIoControl with separate input and output buffers; returns bytes returned.
fn ioctl(h: &Handle, code: u32, input: &[u8], out: &mut [u8]) -> Result<usize, Fail> {
    use windows::Win32::System::IO::DeviceIoControl;
    let mut ret = 0u32;
    // SAFETY: the pointers and lengths describe live buffers owned by the caller.
    unsafe {
        DeviceIoControl(
            h.0,
            code,
            (!input.is_empty()).then_some(input.as_ptr() as *const c_void),
            input.len() as u32,
            (!out.is_empty()).then_some(out.as_mut_ptr() as *mut c_void),
            out.len() as u32,
            Some(&mut ret),
            None,
        )
    }?;
    Ok(ret as usize)
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn device_info(h: &Handle) -> Result<DeviceInfo, Fail> {
    use windows::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, StorageDeviceProperty};
    let mut q = [0u8; 12];
    put_u32(&mut q, 0, StorageDeviceProperty.0 as u32);
    // QueryType 0 = PropertyStandardQuery.
    let mut size = 1024usize;
    for _ in 0..2 {
        let mut out = vec![0u8; size];
        let n = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out)?;
        let want = u32_at(&out, 4) as usize;
        if want > size && want <= 64 * 1024 {
            size = want;
            continue;
        }
        out.truncate(n.max(36).min(out.len()));
        return parse_device_descriptor(&out).ok_or_else(|| Fail::new("short device descriptor"));
    }
    Err(Fail::new("device descriptor kept growing"))
}

/// Disk size: `IOCTL_DISK_GET_LENGTH_INFO` needs read access, so fall back to
/// `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` (any access; `DiskSize` at offset 24).
fn disk_length(h: &Handle) -> Option<u64> {
    use windows::Win32::System::Ioctl::{
        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO,
    };
    let mut out = [0u8; 8];
    if let Ok(n) = ioctl(h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut out)
        && n >= 8
        && u64::from_le_bytes(out) > 0
    {
        return Some(u64::from_le_bytes(out));
    }
    let mut g = [0u8; 256];
    let n = ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut g).ok()?;
    if n < 32 {
        return None;
    }
    let mut s = [0u8; 8];
    s.copy_from_slice(&g[24..32]);
    Some(u64::from_le_bytes(s)).filter(|&s| s > 0)
}

/// Serial, model and firmware from NVMe Identify Controller (the storage descriptor's
/// "serial" of an NVMe disk is often the EUI-64/NGUID, not the label serial).
fn nvme_identify(h: &Handle) -> Result<(String, String, String), Fail> {
    use windows::Win32::Storage::Nvme::NVME_IDENTIFY_CNS_CONTROLLER;
    use windows::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeIdentify, ProtocolTypeNvme,
        StorageAdapterProtocolSpecificProperty,
    };
    const HDR: usize = 8;
    const PSD: usize = 40;
    const LEN: usize = 4096;
    let mut q = vec![0u8; HDR + PSD + LEN];
    put_u32(&mut q, 0, StorageAdapterProtocolSpecificProperty.0 as u32);
    put_u32(&mut q, HDR, ProtocolTypeNvme.0 as u32);
    put_u32(&mut q, HDR + 4, NVMeDataTypeIdentify.0 as u32);
    put_u32(&mut q, HDR + 8, NVME_IDENTIFY_CNS_CONTROLLER.0 as u32);
    put_u32(&mut q, HDR + 16, PSD as u32);
    put_u32(&mut q, HDR + 20, LEN as u32);
    let mut out = vec![0u8; q.len()];
    let n = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out)?;
    let off = u32_at(&out, HDR + 16) as usize;
    let start = HDR + off;
    if off < PSD || start + 72 > n.min(out.len()) {
        return Err(Fail::new("NVMe identify data too short"));
    }
    let d = &out[start..];
    let text = |r: std::ops::Range<usize>| {
        String::from_utf8_lossy(&d[r])
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string()
    };
    Ok((text(4..24), text(24..64), text(64..72)))
}

/// NVMe log page 0x02 via the protocol-specific storage property.
fn nvme_health_page(h: &Handle, property: u32) -> Result<Vec<u8>, Fail> {
    use windows::Win32::Storage::Nvme::NVME_LOG_PAGE_HEALTH_INFO;
    use windows::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeLogPage, ProtocolTypeNvme,
    };
    // STORAGE_PROPERTY_QUERY header (PropertyId, QueryType) = 8 bytes, then
    // STORAGE_PROTOCOL_SPECIFIC_DATA (40 bytes), then the data.
    const HDR: usize = 8;
    const PSD: usize = 40;
    let mut q = vec![0u8; HDR + PSD + PAGE];
    put_u32(&mut q, 0, property);
    put_u32(&mut q, HDR, ProtocolTypeNvme.0 as u32);
    put_u32(&mut q, HDR + 4, NVMeDataTypeLogPage.0 as u32);
    put_u32(&mut q, HDR + 8, NVME_LOG_PAGE_HEALTH_INFO.0 as u32);
    put_u32(&mut q, HDR + 16, PSD as u32);
    put_u32(&mut q, HDR + 20, PAGE as u32);
    let mut out = vec![0u8; q.len()];
    let n = ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out)?;
    // STORAGE_PROTOCOL_DATA_DESCRIPTOR: Version, Size (both 48), then the protocol data.
    let (ver, size) = (u32_at(&out, 0), u32_at(&out, 4));
    if ver != 48 || size != 48 {
        return Err(Fail::new(format!(
            "unexpected protocol data descriptor (version {ver}, size {size})"
        )));
    }
    let off = u32_at(&out, HDR + 16) as usize;
    let len = u32_at(&out, HDR + 20) as usize;
    let start = HDR + off;
    if off < PSD || len < PAGE || start + PAGE > n.min(out.len()) {
        return Err(Fail::new(format!(
            "NVMe health log too short (offset {off}, length {len}, {n} bytes returned)"
        )));
    }
    Ok(out[start..start + PAGE].to_vec())
}

fn nvme_health(h: &Handle) -> Result<NvmeHealth, Fail> {
    use windows::Win32::System::Ioctl::{
        StorageAdapterProtocolSpecificProperty, StorageDeviceProtocolSpecificProperty,
    };
    let page =
        nvme_health_page(h, StorageDeviceProtocolSpecificProperty.0 as u32).or_else(|first| {
            nvme_health_page(h, StorageAdapterProtocolSpecificProperty.0 as u32).map_err(|_| first)
        })?;
    parse_nvme_health(&page).ok_or_else(|| Fail::new("NVMe health log unparsable"))
}

/// ATA SMART subcommand (0xD0 READ ATTRIBUTES / 0xD1 READ THRESHOLDS) via SMART_RCV_DRIVE_DATA.
fn ata_smart_rcv(h: &Handle, drive: u32, feature: u8) -> Result<Vec<u8>, Fail> {
    use windows::Win32::System::Ioctl::{
        SMART_CMD, SMART_CYL_HI, SMART_CYL_LOW, SMART_RCV_DRIVE_DATA,
    };
    // SENDCMDINPARAMS without its 1-byte bBuffer: cBufferSize(4) IDEREGS(8) bDriveNumber(1)
    // bReserved(3) dwReserved(16) = 32 bytes, packed.
    let mut q = [0u8; 32];
    put_u32(&mut q, 0, PAGE as u32);
    q[4..12].copy_from_slice(&[
        feature,
        1,
        1,
        SMART_CYL_LOW as u8,
        SMART_CYL_HI as u8,
        0xA0 | (((drive & 1) as u8) << 4),
        SMART_CMD as u8,
        0,
    ]);
    q[12] = drive.min(255) as u8;
    // SENDCMDOUTPARAMS: cBufferSize(4) DRIVERSTATUS(12) then the data.
    let mut out = vec![0u8; 16 + PAGE];
    let n = ioctl(h, SMART_RCV_DRIVE_DATA, &q, &mut out)?;
    if out[4] != 0 {
        return Err(Fail::new(format!(
            "SMART command failed (driver error {}, IDE error {:#04x})",
            out[4], out[5]
        )));
    }
    if n < 16 + PAGE {
        return Err(Fail::new(format!("SMART data too short ({n} bytes)")));
    }
    Ok(out[16..16 + PAGE].to_vec())
}

/// Same command through IOCTL_ATA_PASS_THROUGH.
fn ata_passthrough(h: &Handle, feature: u8) -> Result<Vec<u8>, Fail> {
    use windows::Win32::Storage::IscsiDisc::{
        ATA_FLAGS_DATA_IN, ATA_FLAGS_DRDY_REQUIRED, ATA_PASS_THROUGH_EX, IOCTL_ATA_PASS_THROUGH,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    #[repr(C)]
    struct Buf {
        apt: ATA_PASS_THROUGH_EX,
        data: [u8; PAGE],
    }
    let mut b = Buf {
        apt: ATA_PASS_THROUGH_EX {
            Length: std::mem::size_of::<ATA_PASS_THROUGH_EX>() as u16,
            AtaFlags: (ATA_FLAGS_DATA_IN | ATA_FLAGS_DRDY_REQUIRED) as u16,
            DataTransferLength: PAGE as u32,
            TimeOutValue: 10,
            DataBufferOffset: std::mem::offset_of!(Buf, data),
            // Features, SectorCount, LBA low, LBA mid (0x4F), LBA high (0xC2), Device, Command.
            CurrentTaskFile: [feature, 1, 1, 0x4F, 0xC2, 0xA0, 0xB0, 0],
            ..Default::default()
        },
        data: [0; PAGE],
    };
    let size = std::mem::size_of::<Buf>() as u32;
    let p = &mut b as *mut Buf as *mut c_void;
    let mut ret = 0u32;
    // SAFETY: `p` points to `b`, which lives for the call; in and out are the same buffer as
    // the API expects for ATA pass-through.
    unsafe {
        DeviceIoControl(
            h.0,
            IOCTL_ATA_PASS_THROUGH,
            Some(p as *const c_void),
            size,
            Some(p),
            size,
            Some(&mut ret),
            None,
        )
    }
    .map_err(Fail::from)?;
    let status = b.apt.CurrentTaskFile[6];
    if status & 0x01 != 0 {
        return Err(Fail::new(format!(
            "ATA pass-through: device returned error (status {status:#04x}, error {:#04x})",
            b.apt.CurrentTaskFile[0]
        )));
    }
    Ok(b.data.to_vec())
}

/// Attributes (+ thresholds if readable) and the method used.
fn ata_smart(h: &Handle, drive: u32) -> Result<(Vec<AtaAttr>, &'static str), Fail> {
    let (attrs, thr, method) = match ata_smart_rcv(h, drive, 0xD0) {
        Ok(a) => (a, ata_smart_rcv(h, drive, 0xD1).ok(), "ata-smart"),
        Err(first) => match ata_passthrough(h, 0xD0) {
            Ok(a) => (a, ata_passthrough(h, 0xD1).ok(), "ata-passthrough"),
            Err(_) => return Err(first),
        },
    };
    let v = parse_ata_smart(&attrs, thr.as_deref());
    if v.is_empty() {
        return Err(Fail::new("SMART returned no attributes"));
    }
    Ok((v, method))
}

const NOT_ADMIN: &str = "access denied: reading SMART needs administrator rights";

/// Probe one disk; `None` when `\\.\PhysicalDrive{n}` does not exist.
fn probe(n: u32) -> Option<SmartDisk> {
    let mut d = SmartDisk {
        disk: format!("PhysicalDrive{n}"),
        ..Default::default()
    };
    let (h, rw) = match open_disk(&format!(r"\\.\PhysicalDrive{n}")) {
        Open::Missing => return None,
        Open::Err(f) => {
            d.error = Some(if f.denied {
                format!("{NOT_ADMIN} (cannot open the disk: {})", f.msg)
            } else {
                format!("cannot open the disk: {}", f.msg)
            });
            return Some(d);
        }
        Open::Ok(h, rw) => (h, rw),
    };
    let bus = match device_info(&h) {
        Ok(info) => {
            d.model = info.model();
            d.serial = info.serial.trim_end_matches('.').to_string();
            d.firmware = info.revision.clone();
            d.bus = bus_name(info.bus).to_string();
            Some(info.bus)
        }
        Err(f) => {
            d.bus = "?".into();
            d.error = Some(format!("device properties not readable: {}", f.msg));
            None
        }
    };
    d.size_bytes = disk_length(&h);
    let no_rw = |f: &Fail| -> String {
        if f.denied || !rw {
            format!("{NOT_ADMIN} ({})", f.msg)
        } else {
            f.msg.clone()
        }
    };
    let try_nvme = |d: &mut SmartDisk| -> Result<(), Fail> {
        let hl = nvme_health(&h)?;
        d.nvme = Some(hl);
        d.method = Some("nvme-log");
        if let Ok((serial, model, firmware)) = nvme_identify(&h) {
            for (dst, src) in [
                (&mut d.serial, serial),
                (&mut d.model, model),
                (&mut d.firmware, firmware),
            ] {
                if !src.is_empty() {
                    *dst = src;
                }
            }
        }
        Ok(())
    };
    let try_ata = |d: &mut SmartDisk| -> Result<(), Fail> {
        if !rw {
            return Err(Fail {
                msg: "SMART commands need read/write access to the disk".into(),
                denied: true,
            });
        }
        let (a, m) = ata_smart(&h, n)?;
        d.ata = Some(a);
        d.method = Some(m);
        Ok(())
    };
    let result: Result<(), String> = match bus {
        Some(17) => try_nvme(&mut d).map_err(|f| {
            if f.denied {
                no_rw(&f)
            } else {
                format!(
                    "NVMe health log not available ({}); a vendor NVMe driver may block the standard query",
                    f.msg
                )
            }
        }),
        Some(3 | 11) => try_ata(&mut d).map_err(|f| {
            if f.denied {
                no_rw(&f)
            } else {
                format!("ATA SMART not available ({})", f.msg)
            }
        }),
        Some(7) => Err(
            "USB-attached disk: SMART through USB bridges (SAT pass-through) is not read in this version"
                .into(),
        ),
        Some(12 | 13) => Err("SD/MMC card: no SMART".into()),
        Some(14..=16) => Err(format!(
            "{} disk: no SMART (the physical disks behind it are not visible here)",
            bus_name(bus.unwrap_or(0))
        )),
        other => {
            // RAID/RST, SCSI/SAS, unknown: some drivers still answer one of the two.
            match try_ata(&mut d).or_else(|_| try_nvme(&mut d)) {
                Ok(()) => Ok(()),
                Err(f) => Err(match other {
                    Some(8) => format!(
                        "behind a RAID / Intel RST controller: the driver does not pass SMART through ({})",
                        f.msg
                    ),
                    Some(1 | 10) => format!(
                        "SCSI/SAS bus: SMART not read in this version ({})",
                        f.msg
                    ),
                    Some(b) => format!("{} bus: SMART not available ({})", bus_name(b), f.msg),
                    None => format!("SMART not available ({})", f.msg),
                }),
            }
        }
    };
    match result {
        Ok(()) => d.error = None,
        Err(e) => {
            if d.error.is_none() {
                d.error = Some(e);
            }
        }
    }
    Some(d)
}

// =============================================================================================
// Collector
// =============================================================================================

pub struct Smart;

impl Collector for Smart {
    fn name(&self) -> &'static str {
        "SMART disk health"
    }
    fn expected(&self) -> Duration {
        Duration::from_secs(3)
    }
    fn budget(&self) -> Duration {
        BUDGET
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let deadline = Instant::now() + BUDGET - Duration::from_secs(5);
        let mut disks: Vec<SmartDisk> = Vec::new();
        for n in 0..MAX_DRIVES {
            if ctx.is_cancelled() {
                r.warn(format!(
                    "stopped at PhysicalDrive{n}: the run is shutting down"
                ));
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                r.warn(format!("stopped at PhysicalDrive{n}: time budget used up"));
                break;
            }
            let (tx, rx) = mpsc::channel();
            let spawned = thread::Builder::new()
                .name(format!("{THREAD_PREFIX}smart PhysicalDrive{n}"))
                .spawn(move || {
                    let _ = tx.send(probe(n));
                });
            if let Err(e) = spawned {
                r.warn(format!("PhysicalDrive{n}: cannot start thread: {e}"));
                continue;
            }
            let limit = PER_DISK_TIMEOUT.min(left);
            match rx.recv_timeout(limit) {
                Ok(Some(d)) => disks.push(d),
                Ok(None) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let msg = format!(
                        "timed out after {}s: the disk did not answer (a failing disk can hang)",
                        limit.as_secs()
                    );
                    r.warn(format!("PhysicalDrive{n}: {msg}"));
                    disks.push(SmartDisk {
                        disk: format!("PhysicalDrive{n}"),
                        bus: "?".into(),
                        error: Some(msg),
                        ..Default::default()
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    r.warn(format!(
                        "PhysicalDrive{n}: probe thread ended without a result"
                    ));
                    disks.push(SmartDisk {
                        disk: format!("PhysicalDrive{n}"),
                        bus: "?".into(),
                        error: Some("internal error while probing".into()),
                        ..Default::default()
                    });
                }
            }
        }
        for d in &disks {
            let what = format!("{} [{}] {}", d.disk, d.bus, d.model);
            match (&d.error, d.method) {
                (Some(e), _) => {
                    let line = format!("{what}: {e}");
                    ctx.log(&line);
                    if e.starts_with("access denied") && !ctx.elevated {
                        r.warn(line);
                    } else {
                        r.note(line);
                    }
                }
                (None, m) => r.note(format!("{what}: read via {}", m.unwrap_or("?"))),
            }
        }
        if disks.is_empty() {
            r.warn("no physical disk could be opened (\\\\.\\PhysicalDrive0..31)");
        }
        ctx.write_json(SMART_JSON, &disks)?;
        Ok(r)
    }
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn put128(b: &mut [u8], off: usize, v: u128) {
        b[off..off + 16].copy_from_slice(&v.to_le_bytes());
    }

    #[test]
    fn nvme_health_page() {
        let mut b = vec![0u8; 512];
        b[0] = 0b0000_1001; // spare low + read-only
        b[1..3].copy_from_slice(&(273u16 + 45).to_le_bytes());
        b[3] = 7;
        b[4] = 10;
        b[5] = 104;
        put128(&mut b, 32, 1_234_567);
        put128(&mut b, 48, 7_654_321);
        put128(&mut b, 112, 900);
        put128(&mut b, 128, 12_345);
        put128(&mut b, 144, 42);
        put128(&mut b, 160, u128::MAX); // saturates
        put128(&mut b, 176, 3);
        b[192..196].copy_from_slice(&15u32.to_le_bytes());
        b[196..200].copy_from_slice(&2u32.to_le_bytes());
        let h = parse_nvme_health(&b).unwrap();
        assert_eq!(h.critical_warning, 9);
        assert_eq!(
            h.critical_warning_bits,
            ["available_spare_low", "read_only"]
        );
        assert_eq!(h.temperature_c, Some(45));
        assert_eq!(
            (
                h.available_spare,
                h.available_spare_threshold,
                h.percentage_used
            ),
            (7, 10, 104)
        );
        assert_eq!(h.data_units_read, 1_234_567);
        assert_eq!(h.data_units_written, 7_654_321);
        assert_eq!(h.power_cycles, 900);
        assert_eq!(h.power_on_hours, 12_345);
        assert_eq!(h.unsafe_shutdowns, 42);
        assert_eq!(h.media_errors, u64::MAX);
        assert_eq!(h.error_log_entries, 3);
        assert_eq!((h.warning_temp_time_min, h.critical_temp_time_min), (15, 2));
        // 0 K = not reported.
        b[1] = 0;
        b[2] = 0;
        assert_eq!(parse_nvme_health(&b).unwrap().temperature_c, None);
        assert!(parse_nvme_health(&b[..100]).is_none());
        let json = serde_json::to_value(parse_nvme_health(&b).unwrap()).unwrap();
        assert_eq!(json["media_errors"], serde_json::json!(u64::MAX));
    }

    fn attr(b: &mut [u8], slot: usize, id: u8, value: u8, worst: u8, raw: u64) {
        let o = 2 + slot * 12;
        b[o] = id;
        b[o + 1] = 0x33; // flags
        b[o + 3] = value;
        b[o + 4] = worst;
        b[o + 5..o + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }

    #[test]
    fn ata_attributes_and_thresholds() {
        let mut a = vec![0u8; 512];
        attr(&mut a, 0, 5, 100, 100, 8);
        attr(&mut a, 1, 194, 64, 40, 0x0028_0012_0024); // 36 C, min/max packed above
        attr(&mut a, 3, 197, 200, 200, 0); // slot 2 unused
        attr(&mut a, 4, 250, 1, 1, 0xFFFF_FFFF_FFFF);
        let mut t = vec![0u8; 512];
        for (slot, (id, thr)) in [(5u8, 36u8), (194, 0), (197, 0)].iter().enumerate() {
            t[2 + slot * 12] = *id;
            t[2 + slot * 12 + 1] = *thr;
        }
        let v = parse_ata_smart(&a, Some(&t));
        assert_eq!(v.len(), 4);
        assert_eq!(
            v[0],
            AtaAttr {
                id: 5,
                name: "Reallocated Sectors Count",
                value: 100,
                worst: 100,
                threshold: 36,
                raw: 8
            }
        );
        assert_eq!(v[1].raw & 0xFF, 36);
        assert_eq!(v[2].id, 197);
        assert_eq!(v[3].name, "Vendor specific");
        assert_eq!(v[3].raw, 0xFFFF_FFFF_FFFF);
        assert_eq!(v[3].threshold, 0);
        // Without thresholds.
        assert!(parse_ata_smart(&a, None).iter().all(|x| x.threshold == 0));
        // Short buffer: no panic.
        assert_eq!(parse_ata_smart(&a[..20], None).len(), 1);
    }

    #[test]
    fn device_descriptor() {
        let mut b = vec![0u8; 200];
        put_u32(&mut b, 0, 1);
        put_u32(&mut b, 4, 200);
        put_u32(&mut b, 12, 0); // no vendor
        put_u32(&mut b, 16, 100);
        put_u32(&mut b, 20, 140);
        put_u32(&mut b, 24, 160);
        put_u32(&mut b, 28, 17);
        b[100..120].copy_from_slice(b"Samsung SSD 980 1TB\0");
        b[140..149].copy_from_slice(b"1B4QFXO7\0");
        b[160..174].copy_from_slice(b"  S64DNX0R12 \0");
        let d = parse_device_descriptor(&b).unwrap();
        assert_eq!(d.model(), "Samsung SSD 980 1TB");
        assert_eq!(d.revision, "1B4QFXO7");
        assert_eq!(d.serial, "S64DNX0R12");
        assert_eq!(bus_name(d.bus), "NVMe");
        let d2 = DeviceInfo {
            vendor: "WDC".into(),
            product: "WD10EZEX".into(),
            ..Default::default()
        };
        assert_eq!(d2.model(), "WDC WD10EZEX");
        // Offsets out of range: empty strings, no panic.
        put_u32(&mut b, 16, 5000);
        assert_eq!(parse_device_descriptor(&b).unwrap().product, "");
        assert!(parse_device_descriptor(&b[..10]).is_none());
    }

    #[test]
    fn json_shape() {
        let d = SmartDisk {
            disk: "PhysicalDrive1".into(),
            model: "X".into(),
            bus: "USB".into(),
            error: Some("USB".into()),
            ..Default::default()
        };
        let v = serde_json::to_value(&d).unwrap();
        assert!(v["method"].is_null());
        assert!(v.get("nvme").is_none() && v.get("ata").is_none());
        assert!(v.get("size_bytes").is_none());
        assert_eq!(v["error"], "USB");
    }
}
