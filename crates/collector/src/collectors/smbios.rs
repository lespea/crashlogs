//! SMBIOS memory info: `GetSystemFirmwareTable('RSMB')` → BIOS (type 0), system (type 1),
//! baseboard (type 2) and every memory device (type 17) with configured speed and voltage.
//! Live and offline (it describes the hardware the tool runs on, which offline is the same
//! PC booted into WinRE). Writes [`model::SMBIOS_MEMORY_JSON`]. Model and parser:
//! [`crashlogs_core::formats::smbios`].

use std::time::Duration;

use windows::Win32::System::SystemInformation::{FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable};

pub use crashlogs_core::formats::smbios::*;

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

#[cfg(test)]
mod tests {
    use super::*;

    /// The real table of the machine running the tests (no admin needed).
    #[test]
    fn reads_this_machine() {
        if let Ok(raw) = read_raw_smbios() {
            let info = parse_raw_smbios(&raw).unwrap();
            assert!(!info.smbios_version.is_empty());
        }
    }
}
