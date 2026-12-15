//! User-mode minidump ("MDMP") parser: header, stream directory, SystemInfo, MiscInfo,
//! Exception and ModuleList streams → faulting module. Reads only the bytes it needs
//! (user dumps with heap can be hundreds of MB).
//!
//! Layouts: Microsoft docs for `minidumpapiset.h` (MINIDUMP_HEADER, MINIDUMP_DIRECTORY,
//! MINIDUMP_MODULE_LIST / MINIDUMP_MODULE (108 bytes, packed 4), VS_FIXEDFILEINFO,
//! MINIDUMP_STRING, MINIDUMP_EXCEPTION_STREAM, MINIDUMP_SYSTEM_INFO, MINIDUMP_MISC_INFO),
//! <https://learn.microsoft.com/windows/win32/api/minidumpapiset/>

use serde::Serialize;

use super::bugcheck::{exception_name, fast_fail};
use super::bytes::{FileSrc, u16_at, u32_at, u64_at, unix_secs, utf16_at};

const MDMP: u32 = u32::from_le_bytes(*b"MDMP");
const MAX_STREAMS: usize = 512;
const MAX_MODULES: usize = 4096;
const MODULE_SIZE: usize = 108;

const MODULE_LIST_STREAM: u32 = 4;
const EXCEPTION_STREAM: u32 = 6;
const SYSTEM_INFO_STREAM: u32 = 7;
const MISC_INFO_STREAM: u32 = 15;

#[derive(Debug, Clone, Serialize)]
pub struct UserDump {
    pub time: Option<jiff::Timestamp>,
    pub flags: u64,
    /// Main executable (first module), base name.
    pub process: Option<String>,
    pub pid: Option<u32>,
    pub process_start: Option<jiff::Timestamp>,
    pub os_build: Option<u32>,
    pub os_version: Option<String>,
    pub arch: Option<&'static str>,
    pub exception: Option<UserException>,
    pub module_count: usize,
    #[serde(skip)]
    pub modules: Vec<Module>,
    /// Module containing the exception address, base name.
    pub fault_module: Option<String>,
    pub fault_module_version: Option<String>,
    pub fault_offset: Option<u64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserException {
    pub thread_id: u32,
    pub code: u32,
    pub name: &'static str,
    pub address: u64,
    pub params: Vec<u64>,
    /// Extra decoding (fast-fail subcode, access type, ...).
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Module {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
    pub version: Option<String>,
}

pub fn sniff(head: &[u8]) -> bool {
    u32_at(head, 0) == Some(MDMP)
}

/// Base name of a Windows path.
pub fn base_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

pub fn parse(src: &mut FileSrc) -> Result<UserDump, String> {
    let h = src.read_exact(0, 32).ok_or("truncated minidump header")?;
    if u32_at(&h, 0) != Some(MDMP) {
        return Err("not a user-mode minidump (no MDMP signature)".into());
    }
    let nstreams = u32_at(&h, 8).unwrap_or(0) as usize;
    let dir_rva = u32_at(&h, 12).unwrap_or(0) as u64;
    let mut d = UserDump {
        time: unix_secs(u32_at(&h, 20).unwrap_or(0) as u64),
        flags: u64_at(&h, 24).unwrap_or(0),
        process: None,
        pid: None,
        process_start: None,
        os_build: None,
        os_version: None,
        arch: None,
        exception: None,
        module_count: 0,
        modules: Vec::new(),
        fault_module: None,
        fault_module_version: None,
        fault_offset: None,
        warnings: Vec::new(),
    };
    if nstreams > MAX_STREAMS {
        d.warnings.push(format!(
            "{nstreams} streams claimed: only {MAX_STREAMS} read"
        ));
    }
    let n = nstreams.min(MAX_STREAMS);
    let dir = src.read_upto(dir_rva, n * 12);
    let mut streams = Vec::new();
    for e in dir.as_chunks::<12>().0 {
        let (Some(t), Some(size), Some(rva)) = (u32_at(e, 0), u32_at(e, 4), u32_at(e, 8)) else {
            continue;
        };
        streams.push((t, size, rva));
    }
    if streams.len() < n {
        d.warnings.push("stream directory truncated".into());
    }
    let find = |t: u32| streams.iter().find(|s| s.0 == t).copied();

    if let Some((_, size, rva)) = find(SYSTEM_INFO_STREAM)
        && let Some(s) = src.read_exact(rva as u64, (size as usize).clamp(24, 64))
    {
        d.arch = Some(match u16_at(&s, 0).unwrap_or(0xFFFF) {
            0 => "x86",
            5 => "ARM",
            9 => "x64",
            12 => "ARM64",
            _ => "other",
        });
        let (maj, min, build) = (
            u32_at(&s, 8).unwrap_or(0),
            u32_at(&s, 12).unwrap_or(0),
            u32_at(&s, 16).unwrap_or(0),
        );
        d.os_build = Some(build);
        d.os_version = Some(format!("{maj}.{min}.{build}"));
    }

    if let Some((_, size, rva)) = find(MISC_INFO_STREAM)
        && let Some(s) = src.read_exact(rva as u64, (size as usize).clamp(12, 24))
    {
        let flags = u32_at(&s, 4).unwrap_or(0);
        if flags & 1 != 0 {
            d.pid = u32_at(&s, 8);
        }
        if flags & 2 != 0 {
            d.process_start = u32_at(&s, 12).and_then(|t| unix_secs(t as u64));
        }
    }

    if let Some((_, _, rva)) = find(MODULE_LIST_STREAM) {
        let count = src
            .read_exact(rva as u64, 4)
            .and_then(|b| u32_at(&b, 0))
            .unwrap_or(0) as usize;
        if count > MAX_MODULES {
            d.warnings
                .push(format!("{count} modules claimed: only {MAX_MODULES} read"));
        }
        let count = count.min(MAX_MODULES);
        let list = src.read_upto(rva as u64 + 4, count * MODULE_SIZE);
        for m in list.as_chunks::<MODULE_SIZE>().0 {
            let base = u64_at(m, 0).unwrap_or(0);
            let size = u32_at(m, 8).unwrap_or(0);
            let ts = u32_at(m, 16).unwrap_or(0);
            let name_rva = u32_at(m, 20).unwrap_or(0) as u64;
            // VS_FIXEDFILEINFO at 24: signature 0xFEEF04BD, FileVersionMS +8, LS +12.
            let version = (u32_at(m, 24) == Some(0xFEEF_04BD)).then(|| {
                let ms = u32_at(m, 32).unwrap_or(0);
                let ls = u32_at(m, 36).unwrap_or(0);
                format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
            });
            let name = read_string(src, name_rva).unwrap_or_else(|| "?".into());
            d.modules.push(Module {
                name: base_name(&name).to_string(),
                base,
                size,
                timestamp: ts,
                version,
            });
        }
        d.module_count = d.modules.len();
        d.process = d.modules.first().map(|m| m.name.clone());
    }

    if let Some((_, _, rva)) = find(EXCEPTION_STREAM)
        && let Some(s) = src.read_exact(rva as u64, 168)
    {
        let code = u32_at(&s, 8).unwrap_or(0);
        let address = u64_at(&s, 24).unwrap_or(0);
        let np = (u32_at(&s, 32).unwrap_or(0) as usize).min(15);
        let params: Vec<u64> = (0..np).filter_map(|i| u64_at(&s, 40 + i * 8)).collect();
        let detail = match code {
            0xC0000409 | 0xC0000602 => params
                .first()
                .map(|&c| format!("fast-fail code {c}: {}", fast_fail(c))),
            0xC0000005 | 0xC0000006 if params.len() >= 2 => {
                let op = match params[0] {
                    0 => "read",
                    1 => "write",
                    8 => "execute (DEP)",
                    _ => "access",
                };
                Some(format!("{op} at 0x{:X}", params[1]))
            }
            _ => None,
        };
        d.exception = Some(UserException {
            thread_id: u32_at(&s, 0).unwrap_or(0),
            code,
            name: exception_name(code),
            address,
            params,
            detail,
        });
        if let Some(m) = d
            .modules
            .iter()
            .find(|m| address >= m.base && address - m.base < m.size as u64)
        {
            d.fault_module = Some(m.name.clone());
            d.fault_module_version = m.version.clone();
            d.fault_offset = Some(address - m.base);
        }
    }
    Ok(d)
}

/// MINIDUMP_STRING at `rva`: ULONG32 length in bytes, then UTF-16.
fn read_string(src: &mut FileSrc, rva: u64) -> Option<String> {
    if rva == 0 {
        return None;
    }
    let len = u32_at(&src.read_exact(rva, 4)?, 0)? as usize;
    if len == 0 || len > 2048 {
        return None;
    }
    let b = src.read_exact(rva + 4, len)?;
    utf16_at(&b, 0, len / 2)
}

#[cfg(test)]
pub(crate) mod fixture {
    //! Synthetic user-mode minidumps (documented layout; no real data).

    pub struct Spec<'a> {
        pub time: u32,
        pub modules: &'a [(&'a str, u64, u32)],
        pub exception: Option<(u32, u64, &'a [u64])>,
    }

    pub fn build(s: &Spec) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0..4].copy_from_slice(b"MDMP");
        b[4..8].copy_from_slice(&0xA793u32.to_le_bytes());
        b[20..24].copy_from_slice(&s.time.to_le_bytes());
        let mut dir: Vec<(u32, u32, u32)> = Vec::new();
        // SystemInfo
        let si = b.len();
        let mut sys = vec![0u8; 56];
        sys[0..2].copy_from_slice(&9u16.to_le_bytes());
        sys[8..12].copy_from_slice(&10u32.to_le_bytes());
        sys[16..20].copy_from_slice(&26100u32.to_le_bytes());
        b.extend_from_slice(&sys);
        dir.push((7, 56, si as u32));
        // MiscInfo: pid + times
        let mi = b.len();
        let mut misc = vec![0u8; 24];
        misc[0..4].copy_from_slice(&24u32.to_le_bytes());
        misc[4..8].copy_from_slice(&3u32.to_le_bytes());
        misc[8..12].copy_from_slice(&4242u32.to_le_bytes());
        misc[12..16].copy_from_slice(&(s.time - 600).to_le_bytes());
        b.extend_from_slice(&misc);
        dir.push((15, 24, mi as u32));
        // Module names first, then the list.
        let mut name_rvas = Vec::new();
        for (name, _, _) in s.modules {
            name_rvas.push(b.len() as u32);
            let w: Vec<u16> = name.encode_utf16().collect();
            b.extend_from_slice(&((w.len() * 2) as u32).to_le_bytes());
            for u in w {
                b.extend_from_slice(&u.to_le_bytes());
            }
            b.extend_from_slice(&[0, 0]);
        }
        let ml = b.len();
        b.extend_from_slice(&(s.modules.len() as u32).to_le_bytes());
        for (i, (_, base, size)) in s.modules.iter().enumerate() {
            let mut m = vec![0u8; 108];
            m[0..8].copy_from_slice(&base.to_le_bytes());
            m[8..12].copy_from_slice(&size.to_le_bytes());
            m[20..24].copy_from_slice(&name_rvas[i].to_le_bytes());
            m[24..28].copy_from_slice(&0xFEEF_04BDu32.to_le_bytes());
            m[32..36].copy_from_slice(&((1u32 << 16) | 2).to_le_bytes());
            m[36..40].copy_from_slice(&((3u32 << 16) | 4).to_le_bytes());
            b.extend_from_slice(&m);
        }
        dir.push((4, (b.len() - ml) as u32, ml as u32));
        if let Some((code, addr, params)) = s.exception {
            let ex = b.len();
            let mut e = vec![0u8; 168];
            e[0..4].copy_from_slice(&77u32.to_le_bytes());
            e[8..12].copy_from_slice(&code.to_le_bytes());
            e[24..32].copy_from_slice(&addr.to_le_bytes());
            e[32..36].copy_from_slice(&(params.len() as u32).to_le_bytes());
            for (i, p) in params.iter().enumerate() {
                e[40 + i * 8..48 + i * 8].copy_from_slice(&p.to_le_bytes());
            }
            b.extend_from_slice(&e);
            dir.push((6, 168, ex as u32));
        }
        let d = b.len();
        for (t, size, rva) in &dir {
            b.extend_from_slice(&t.to_le_bytes());
            b.extend_from_slice(&size.to_le_bytes());
            b.extend_from_slice(&rva.to_le_bytes());
        }
        b[8..12].copy_from_slice(&(dir.len() as u32).to_le_bytes());
        b[12..16].copy_from_slice(&(d as u32).to_le_bytes());
        b
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;
    use crate::report::test_util::TempArchive;

    fn sample() -> Vec<u8> {
        build(&Spec {
            time: 1_765_000_000,
            modules: &[
                (r"C:\Program Files\Game\game.exe", 0x1_4000_0000, 0x10_0000),
                (
                    r"C:\Windows\System32\ntdll.dll",
                    0x7FF8_0000_0000,
                    0x20_0000,
                ),
                (
                    r"C:\Windows\System32\nvwgf2umx.dll",
                    0x7FF7_0000_0000,
                    0x400_0000,
                ),
            ],
            exception: Some((0xC0000005, 0x7FF7_0000_1234, &[1, 0x10])),
        })
    }

    #[test]
    fn parses_synthetic_mdmp() {
        let t = TempArchive::new("mdmp");
        t.put("a.dmp", sample());
        let d = parse(&mut FileSrc::open(&t.0.join("a.dmp")).unwrap()).unwrap();
        assert_eq!(d.process.as_deref(), Some("game.exe"));
        assert_eq!(d.module_count, 3);
        assert_eq!(d.pid, Some(4242));
        assert_eq!(d.arch, Some("x64"));
        assert_eq!(d.os_build, Some(26100));
        assert_eq!(d.time.unwrap().as_second(), 1_765_000_000);
        assert_eq!(d.process_start.unwrap().as_second(), 1_765_000_000 - 600);
        let e = d.exception.as_ref().unwrap();
        assert_eq!(e.code, 0xC0000005);
        assert_eq!(e.detail.as_deref(), Some("write at 0x10"));
        assert_eq!(d.fault_module.as_deref(), Some("nvwgf2umx.dll"));
        assert_eq!(d.fault_offset, Some(0x1234));
        assert_eq!(d.fault_module_version.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn fast_fail_subcode() {
        let b = build(&Spec {
            time: 1_765_000_000,
            modules: &[("app.exe", 0x1000, 0x1000)],
            exception: Some((0xC0000409, 0x1100, &[7])),
        });
        let t = TempArchive::new("mdmp409");
        t.put("a.dmp", b);
        let d = parse(&mut FileSrc::open(&t.0.join("a.dmp")).unwrap()).unwrap();
        assert!(
            d.exception
                .unwrap()
                .detail
                .unwrap()
                .contains("FATAL_APP_EXIT")
        );
    }

    #[test]
    fn garbage_and_truncation_never_panic() {
        let full = sample();
        let t = TempArchive::new("mdmpgarbage");
        let p = t.0.join("a.dmp");
        for n in (0..full.len()).step_by(7) {
            std::fs::write(&p, &full[..n]).unwrap();
            if let Some(mut s) = FileSrc::open(&p) {
                let _ = parse(&mut s);
            }
        }
        let mut seed = 7u32;
        for _ in 0..300 {
            let mut b = full.clone();
            for _ in 0..12 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = seed as usize % b.len();
                b[i] = (seed >> 16) as u8;
            }
            b[0..4].copy_from_slice(b"MDMP");
            std::fs::write(&p, &b).unwrap();
            let _ = parse(&mut FileSrc::open(&p).unwrap());
        }
        // Absurd counts and RVAs.
        let mut b = full.clone();
        b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&p, &b).unwrap();
        let d = parse(&mut FileSrc::open(&p).unwrap()).unwrap();
        assert!(!d.warnings.is_empty());
    }
}
