//! Kernel crash dump parser (minidumps, MEMORY.DMP, LiveKernelReports): the DUMP_HEADER64 /
//! DUMP_HEADER32 page(s) and, for small ("triage") dumps, the TRIAGE_DUMP header with the
//! loaded/unloaded driver lists, the saved stack and the data blocks. No symbols needed.
//!
//! Layout sources (all public; offsets below are file offsets):
//! - DUMP_HEADER64 (0x2000 bytes, "PAGE" + "DU64"): Volatility 2
//!   `volatility/plugins/overlays/windows/crash_vtypes.py` (`_DMP_HEADER64`), the
//!   `kdmp-parser` crate (`structs.rs`: `Header64`, size asserted 0x2000, DumpType values),
//!   and github.com/larytet/parse_minidump (`HEADER64_STRUCT`):
//!   MajorVersion 0x08, MinorVersion (= build) 0x0C, MachineImageType 0x30,
//!   NumberProcessors 0x34, BugCheckCode 0x38, BugCheckParameter1..4 0x40..0x58,
//!   ContextRecord 0x348 (x64 CONTEXT), Exception (EXCEPTION_RECORD64) 0xF00, DumpType 0xF98,
//!   SystemTime 0xFA8 (FILETIME), Comment 0xFB0 (128 bytes), SystemUpTime 0x1030.
//! - DUMP_HEADER32 (0x1000 bytes, "PAGE" + "DUMP"): Volatility 2 `_DMP_HEADER`:
//!   BugCheckCode 0x28, parameters 0x2C..0x38 (u32), ContextRecord 0x320 (x86 CONTEXT),
//!   Exception (EXCEPTION_RECORD32) 0x7D0, DumpType 0xF88, SystemUpTime 0xFB8,
//!   SystemTime 0xFC0.
//! - TRIAGE_DUMP: right after the header page(s), i.e. at the dump's page size (0x2000 for
//!   x64, 0x1000 for x86): NT 5 `triage.c` (`IndexByByte(TriageDumpBlock,
//!   TriageImagePageSize)`, the dump ends with the `TRIAGE_DUMP_VALID` 'DUMP' ULONG at
//!   SizeOfDump - 4, all offsets are from the start of the dump) and dbgeng's TRIAGE_DUMP64
//!   field order (ServicePackBuild, SizeOfDump, ValidOffset, ContextOffset, ExceptionOffset,
//!   MmOffset, UnloadedDriversOffset, PrcbOffset, ProcessOffset, ThreadOffset,
//!   CallStackOffset, SizeOfCallStack, DriverListOffset, DriverCount, StringPoolOffset,
//!   StringPoolSize, BrokenDriverOffset, TriageOptions, TopOfStack (pointer-sized), then for
//!   x64 16 bytes of IA64-only fields, DataPageAddress, DataPageOffset, DataPageSize,
//!   DebuggerDataOffset, DebuggerDataSize, DataBlocksOffset, DataBlocksCount).
//! - DUMP_DRIVER_ENTRY64 = { ULONG DriverNameOffset; KLDR_DATA_TABLE_ENTRY64 LdrEntry; },
//!   stride 0x90 (parse_minidump `LOADED_MODULE64_STRUCT`: name 0x00, base 0x38, size 0x48);
//!   KLDR_DATA_TABLE_ENTRY64 as in the Debugging Tools' `wdbgexts.h` (DllBase +0x30,
//!   SizeOfImage +0x40, CheckSum +0x78, TimeDateStamp +0x80). x86: stride 0x4C, base 0x1C,
//!   size 0x24, TimeDateStamp 0x48. Names are DUMP_STRING { ULONG Length (in WCHARs);
//!   WCHAR Buffer[] } (triage.c `TriageGetLoaderEntry`).
//! - DUMP_UNLOADED_DRIVERS64 = { UNICODE_STRING64 Name; WCHAR DriverName[12]; ULONG64
//!   StartAddress; ULONG64 EndAddress; } after a ULONG count (dbgeng; the count's padding is
//!   not documented, so both 4 and 8 are tried and checked for plausibility).
//! - TRIAGE_DATA_BLOCK = { ULONG64 Address; ULONG Offset; ULONG Size; } (dbgeng).
//!
//! NOT verified against real dumps from this project yet (the sample archive had none);
//! everything is bounds- and plausibility-checked, and a field that does not look right is
//! dropped with a warning instead of trusted.

use serde::Serialize;

use super::bytes::{FileSrc, ascii_z, filetime, u16_at, u32_at, u64_at, utf16_at};

const SIG_PAGE: &[u8; 4] = b"PAGE";
const SIG_DU64: &[u8; 4] = b"DU64";
const SIG_DUMP: &[u8; 4] = b"DUMP";
/// `TRIAGE_DUMP_VALID` ('DUMP' as a little-endian ULONG).
const TRIAGE_VALID: u32 = u32::from_le_bytes(*b"DUMP");
pub const DUMP_TYPE_TRIAGE: u32 = 4;
/// Read small (triage) dumps whole up to this size; bigger ones: header only.
const TRIAGE_READ_CAP: u64 = 64 << 20;
const MAX_DRIVERS: usize = 4096;
const MAX_UNLOADED: usize = 64;
const MAX_DATA_BLOCKS: usize = 4096;
/// Lowest x64 kernel-mode address.
const KERNEL_MIN_64: u64 = 0xFFFF_8000_0000_0000;
const KERNEL_MIN_32: u64 = 0x8000_0000;

#[derive(Debug, Clone, Serialize)]
pub struct KernelDump {
    pub bits: u32,
    pub major_version: u32,
    /// Windows build number.
    pub build: u32,
    pub machine: u32,
    pub processors: u32,
    pub bugcheck: u32,
    pub params: [u64; 4],
    pub dump_type: u32,
    pub dump_type_name: &'static str,
    /// Crash time (UTC).
    pub time: Option<jiff::Timestamp>,
    pub uptime_secs: Option<u64>,
    pub comment: String,
    pub exception_code: Option<u32>,
    pub exception_address: Option<u64>,
    /// Instruction / stack pointer of the header's context record.
    pub context_ip: Option<u64>,
    pub context_sp: Option<u64>,
    pub triage: Option<Triage>,
    /// IPs recovered from saved CONTEXT / trap frames (triage data blocks / stack).
    pub saved_ips: Vec<SavedIp>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Triage {
    pub offset: u64,
    pub service_pack_build: u32,
    pub size_of_dump: u32,
    /// The 'DUMP' end marker was found.
    pub valid: bool,
    pub drivers: Vec<Driver>,
    pub unloaded: Vec<Unloaded>,
    pub top_of_stack: u64,
    pub stack_len: usize,
    #[serde(skip)]
    pub stack: Vec<u8>,
    pub context_ip: Option<u64>,
    pub context_sp: Option<u64>,
    #[serde(skip)]
    pub data_blocks: Vec<DataBlock>,
    pub data_block_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Driver {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Unloaded {
    pub name: String,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone)]
pub struct DataBlock {
    pub va: u64,
    pub file_off: u32,
    pub size: u32,
}

pub fn dump_type_name(t: u32) -> &'static str {
    match t {
        1 => "full memory dump",
        2 => "kernel memory dump",
        3 => "header-only dump",
        DUMP_TYPE_TRIAGE => "small memory dump (minidump / triage)",
        5 => "bitmap full memory dump",
        6 => "live kernel memory dump",
        8 => "kernel memory dump (bitmap)",
        9 => "kernel and user memory dump",
        0xA => "complete memory dump",
        _ => "unknown dump type",
    }
}

/// Is `head` (first 8 bytes) a kernel dump?
pub fn sniff(head: &[u8]) -> bool {
    head.len() >= 8
        && &head[0..4] == SIG_PAGE
        && (&head[4..8] == SIG_DU64 || &head[4..8] == SIG_DUMP)
}

impl KernelDump {
    pub fn is_64(&self) -> bool {
        self.bits == 64
    }
    pub fn kernel_min(&self) -> u64 {
        if self.is_64() {
            KERNEL_MIN_64
        } else {
            KERNEL_MIN_32
        }
    }
}

/// Parse a kernel dump from `src`.
pub fn parse(src: &mut FileSrc) -> Result<KernelDump, String> {
    let head = src.read_upto(0, 0x2000);
    if head.len() < 8 || &head[0..4] != SIG_PAGE {
        return Err("not a kernel dump (no PAGE signature)".into());
    }
    let is64 = match &head[4..8] {
        s if s == SIG_DU64 => true,
        s if s == SIG_DUMP => false,
        _ => return Err("unknown kernel dump variant".into()),
    };
    let need = if is64 { 0x1038 } else { 0xFC8 };
    if head.len() < need {
        return Err(format!(
            "truncated kernel dump header ({} bytes)",
            head.len()
        ));
    }
    let mut d = if is64 {
        header64(&head)
    } else {
        header32(&head)
    };
    if d.dump_type == DUMP_TYPE_TRIAGE {
        if src.len > TRIAGE_READ_CAP {
            d.warnings.push(format!(
                "minidump is {} bytes: too big to scan, header only",
                src.len
            ));
        } else {
            let all = src.read_upto(0, src.len as usize);
            let page = if is64 { 0x2000 } else { 0x1000 };
            // The documented place first; the other page size as a fallback.
            let t = triage(&all, page, is64, &mut d.warnings).or_else(|| {
                let alt = if page == 0x2000 { 0x1000 } else { 0x2000 };
                triage(&all, alt, is64, &mut Vec::new())
            });
            if t.is_none() {
                d.warnings
                    .push("triage header not found or implausible: no driver list".into());
            }
            if let Some(t) = &t
                && is64
            {
                d.saved_ips = saved_ips(&all, t, d.bugcheck, &d.params);
            }
            d.triage = t;
        }
    }
    Ok(d)
}

fn header64(h: &[u8]) -> KernelDump {
    let g32 = |o| u32_at(h, o).unwrap_or(0);
    let g64 = |o| u64_at(h, o).unwrap_or(0);
    const CTX: usize = 0x348;
    const EXC: usize = 0xF00;
    let dump_type = g32(0xF98);
    let exc_code = g32(EXC);
    let up = g64(0x1030);
    KernelDump {
        bits: 64,
        major_version: g32(0x08),
        build: g32(0x0C),
        machine: g32(0x30),
        processors: g32(0x34),
        bugcheck: g32(0x38),
        params: [g64(0x40), g64(0x48), g64(0x50), g64(0x58)],
        dump_type,
        dump_type_name: dump_type_name(dump_type),
        time: filetime(g64(0xFA8)),
        uptime_secs: (up != 0 && up < 100 * 365 * 86_400 * 10_000_000).then_some(up / 10_000_000),
        comment: ascii_z(h.get(0xFB0..0x1030).unwrap_or(&[])),
        exception_code: (exc_code != 0).then_some(exc_code),
        exception_address: Some(g64(EXC + 0x10)).filter(|&a| a != 0),
        context_ip: Some(g64(CTX + 0xF8)).filter(|&a| a != 0),
        context_sp: Some(g64(CTX + 0x98)).filter(|&a| a != 0),
        triage: None,
        saved_ips: Vec::new(),
        warnings: Vec::new(),
    }
}

fn header32(h: &[u8]) -> KernelDump {
    let g32 = |o| u32_at(h, o).unwrap_or(0);
    let g64 = |o| u64_at(h, o).unwrap_or(0);
    const CTX: usize = 0x320;
    const EXC: usize = 0x7D0;
    let dump_type = g32(0xF88);
    let exc_code = g32(EXC);
    let up = g64(0xFB8);
    KernelDump {
        bits: 32,
        major_version: g32(0x08),
        build: g32(0x0C),
        machine: g32(0x20),
        processors: g32(0x24),
        bugcheck: g32(0x28),
        params: [
            g32(0x2C) as u64,
            g32(0x30) as u64,
            g32(0x34) as u64,
            g32(0x38) as u64,
        ],
        dump_type,
        dump_type_name: dump_type_name(dump_type),
        time: filetime(g64(0xFC0)),
        uptime_secs: (up != 0 && up < 100 * 365 * 86_400 * 10_000_000).then_some(up / 10_000_000),
        comment: ascii_z(h.get(0x820..0x8A0).unwrap_or(&[])),
        exception_code: (exc_code != 0).then_some(exc_code),
        exception_address: Some(g32(EXC + 0x0C) as u64).filter(|&a| a != 0),
        // x86 CONTEXT: Eip 0xB8, Esp 0xC4.
        context_ip: Some(g32(CTX + 0xB8) as u64).filter(|&a| a != 0),
        context_sp: Some(g32(CTX + 0xC4) as u64).filter(|&a| a != 0),
        triage: None,
        saved_ips: Vec::new(),
        warnings: Vec::new(),
    }
}

/// `[off, off+len)` inside `b`?
fn in_file(b: &[u8], off: u64, len: u64) -> bool {
    off.checked_add(len)
        .is_some_and(|end| end <= b.len() as u64)
}

fn triage(b: &[u8], t: usize, is64: bool, warnings: &mut Vec<String>) -> Option<Triage> {
    let g = |o: usize| u32_at(b, t + o);
    let size_of_dump = g(0x04)?;
    let valid_off = g(0x08)?;
    // Plausibility: the dump fits in the file and covers at least the headers.
    if (size_of_dump as usize) < t + 0x80 || size_of_dump as usize > b.len() {
        return None;
    }
    let valid = u32_at(b, valid_off as usize) == Some(TRIAGE_VALID)
        || u32_at(b, (size_of_dump as usize).saturating_sub(4)) == Some(TRIAGE_VALID);
    let context_off = g(0x0C)?;
    let unloaded_off = g(0x18)?;
    let stack_off = g(0x28)?;
    let stack_size = g(0x2C)?;
    let drv_off = g(0x30)?;
    let drv_count = g(0x34)?;
    let top_of_stack = if is64 {
        u64_at(b, t + 0x48)?
    } else {
        g(0x48)? as u64
    };
    if !in_file(b, drv_off as u64, 0) || drv_count as usize > MAX_DRIVERS {
        return None;
    }
    if !valid {
        warnings.push("triage dump end marker ('DUMP') missing: file may be truncated".into());
    }
    let kmin = if is64 { KERNEL_MIN_64 } else { KERNEL_MIN_32 };

    // Loaded drivers.
    let (stride, base_o, size_o, ts_o) = if is64 {
        (0x90usize, 0x38usize, 0x48usize, 0x88usize)
    } else {
        (0x4C, 0x1C, 0x24, 0x48)
    };
    let mut drivers = Vec::new();
    let mut bad = 0usize;
    for i in 0..drv_count as usize {
        let e = drv_off as usize + i * stride;
        let Some(name_off) = u32_at(b, e) else { break };
        let base = if is64 {
            u64_at(b, e + base_o)
        } else {
            u32_at(b, e + base_o).map(u64::from)
        };
        let (Some(base), Some(size)) = (base, u32_at(b, e + size_o)) else {
            break;
        };
        let ts = u32_at(b, e + ts_o).unwrap_or(0);
        let name = dump_string(b, name_off as usize).unwrap_or_default();
        if base < kmin || size == 0 || size > (1 << 30) || name.is_empty() {
            bad += 1;
            continue;
        }
        drivers.push(Driver {
            name,
            base,
            size,
            timestamp: ts,
        });
    }
    if bad > 0 {
        warnings.push(format!(
            "{bad} of {drv_count} driver entries looked implausible and were skipped"
        ));
    }
    if drv_count > 0 && drivers.is_empty() {
        // Wrong place / layout: let the caller try elsewhere.
        return None;
    }
    drivers.sort_by_key(|d| d.base);

    // Saved stack.
    let stack = if stack_size > 0 && in_file(b, stack_off as u64, stack_size as u64) {
        b[stack_off as usize..(stack_off + stack_size) as usize].to_vec()
    } else {
        Vec::new()
    };

    // Context of the crashing thread.
    let (context_ip, context_sp) = if context_off != 0 {
        let c = context_off as usize;
        if is64 {
            (u64_at(b, c + 0xF8), u64_at(b, c + 0x98))
        } else {
            (
                u32_at(b, c + 0xB8).map(u64::from),
                u32_at(b, c + 0xC4).map(u64::from),
            )
        }
    } else {
        (None, None)
    };

    let unloaded = if unloaded_off != 0 {
        unloaded_drivers(b, unloaded_off as usize, is64)
    } else {
        Vec::new()
    };

    let mut data_blocks = Vec::new();
    if is64 {
        let off = g(0x78).unwrap_or(0) as usize;
        let n = g(0x7C).unwrap_or(0) as usize;
        if off != 0 && n <= MAX_DATA_BLOCKS {
            for i in 0..n {
                let e = off + i * 16;
                let (Some(va), Some(fo), Some(sz)) =
                    (u64_at(b, e), u32_at(b, e + 8), u32_at(b, e + 12))
                else {
                    break;
                };
                if in_file(b, fo as u64, sz as u64) {
                    data_blocks.push(DataBlock {
                        va,
                        file_off: fo,
                        size: sz,
                    });
                }
            }
        }
    }

    Some(Triage {
        offset: t as u64,
        service_pack_build: g(0x00).unwrap_or(0),
        size_of_dump,
        valid,
        drivers,
        unloaded,
        top_of_stack,
        stack_len: stack.len(),
        stack,
        context_ip: context_ip.filter(|&a| a != 0),
        context_sp: context_sp.filter(|&a| a != 0),
        data_block_count: data_blocks.len(),
        data_blocks,
    })
}

/// DUMP_STRING at `off`: ULONG length in WCHARs, then the characters.
fn dump_string(b: &[u8], off: usize) -> Option<String> {
    let n = u32_at(b, off)? as usize;
    if n == 0 || n > 512 {
        return None;
    }
    let s = utf16_at(b, off + 4, n)?;
    (!s.is_empty() && !s.chars().any(char::is_control)).then_some(s)
}

fn unloaded_drivers(b: &[u8], off: usize, is64: bool) -> Vec<Unloaded> {
    let Some(count) = u32_at(b, off) else {
        return Vec::new();
    };
    let count = count as usize;
    if count == 0 || count > MAX_UNLOADED {
        return Vec::new();
    }
    // (entry size, inline name offset, start offset, end offset)
    let (esz, name_o, start_o, end_o, kmin) = if is64 {
        (0x38usize, 0x10usize, 0x28usize, 0x30usize, KERNEL_MIN_64)
    } else {
        (0x28, 0x08, 0x20, 0x24, KERNEL_MIN_32)
    };
    let read = |first: usize| -> Option<Vec<Unloaded>> {
        let mut v = Vec::new();
        for i in 0..count {
            let e = first + i * esz;
            let len = u16_at(b, e)? as usize;
            let (start, end) = if is64 {
                (u64_at(b, e + start_o)?, u64_at(b, e + end_o)?)
            } else {
                (u32_at(b, e + start_o)? as u64, u32_at(b, e + end_o)? as u64)
            };
            if !len.is_multiple_of(2) || start < kmin || end <= start || end - start > (1 << 30) {
                return None;
            }
            let n = (len / 2).min(12);
            let name = utf16_at(b, e + name_o, n)?;
            v.push(Unloaded { name, start, end });
        }
        Some(v)
    };
    read(off + 8).or_else(|| read(off + 4)).unwrap_or_default()
}

impl Triage {
    /// The driver containing `addr`.
    pub fn driver_at(&self, addr: u64) -> Option<&Driver> {
        let i = self.drivers.partition_point(|d| d.base <= addr);
        let d = self.drivers.get(i.checked_sub(1)?)?;
        (addr < d.base.saturating_add(d.size as u64)).then_some(d)
    }

    pub fn unloaded_at(&self, addr: u64) -> Option<&Unloaded> {
        self.unloaded
            .iter()
            .find(|u| u.start <= addr && addr < u.end)
    }

    /// `len` bytes of saved memory at virtual address `va` (from the data blocks or the
    /// saved stack), if the dump has them.
    fn read_va<'a>(&'a self, file: &'a [u8], va: u64, len: usize) -> Option<&'a [u8]> {
        let end = va.checked_add(len as u64)?;
        if va >= self.top_of_stack && end <= self.top_of_stack + self.stack.len() as u64 {
            let o = (va - self.top_of_stack) as usize;
            return self.stack.get(o..o + len);
        }
        for blk in &self.data_blocks {
            if va >= blk.va && end <= blk.va.saturating_add(blk.size as u64) {
                let o = blk.file_off as usize + (va - blk.va) as usize;
                return file.get(o..o.checked_add(len)?);
            }
        }
        None
    }
}

/// An instruction pointer recovered from a CONTEXT / KTRAP_FRAME that a bugcheck parameter
/// points at, when the dump saved that memory.
#[derive(Debug, Clone, Serialize)]
pub struct SavedIp {
    pub what: &'static str,
    pub ip: u64,
}

/// x64 CONTEXT.Rip (+0xF8) and KTRAP_FRAME.Rip (+0x168) behind the bugcheck parameters.
fn saved_ips(file: &[u8], t: &Triage, code: u32, p: &[u64; 4]) -> Vec<SavedIp> {
    let mut v = Vec::new();
    if let Some(cx) = super::bugcheck::context_record_param(code, p)
        && let Some(ip) = t
            .read_va(file, cx.wrapping_add(0xF8), 8)
            .and_then(|s| u64_at(s, 0))
            .filter(|&a| a >= KERNEL_MIN_64)
    {
        v.push(SavedIp {
            what: "context record RIP",
            ip,
        });
    }
    if let Some(tf) = super::bugcheck::trap_frame_param(code, p)
        && let Some(ip) = t
            .read_va(file, tf.wrapping_add(0x168), 8)
            .and_then(|s| u64_at(s, 0))
            .filter(|&a| a >= KERNEL_MIN_64)
    {
        v.push(SavedIp {
            what: "trap frame RIP",
            ip,
        });
    }
    v
}

#[cfg(test)]
pub(crate) mod fixture {
    //! Synthetic kernel dumps for tests (layout as documented above; no real data).

    pub struct Drv<'a> {
        pub name: &'a str,
        pub base: u64,
        pub size: u32,
        pub ts: u32,
    }

    pub struct Spec<'a> {
        pub code: u32,
        pub params: [u64; 4],
        /// FILETIME.
        pub time: u64,
        pub build: u32,
        pub drivers: &'a [Drv<'a>],
        /// Values on the saved stack.
        pub stack: &'a [u64],
        pub unloaded: &'a [(&'a str, u64, u64)],
        pub dump_type: u32,
    }

    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// A 64-bit triage dump.
    pub fn build64(s: &Spec) -> Vec<u8> {
        let mut b = vec![0u8; 0x2000 + 0x100];
        b[0..8].copy_from_slice(b"PAGEDU64");
        put32(&mut b, 0x08, 0xF);
        put32(&mut b, 0x0C, s.build);
        put32(&mut b, 0x30, 0x8664);
        put32(&mut b, 0x34, 16);
        put32(&mut b, 0x38, s.code);
        for (i, p) in s.params.iter().enumerate() {
            put64(&mut b, 0x40 + i * 8, *p);
        }
        put32(&mut b, 0xF98, s.dump_type);
        put64(&mut b, 0xFA8, s.time);
        put64(&mut b, 0x1030, 3600 * 10_000_000);
        if s.dump_type != super::DUMP_TYPE_TRIAGE {
            return b;
        }
        let t = 0x2000;
        // Driver list.
        let drv_off = b.len();
        b.resize(drv_off + s.drivers.len() * 0x90, 0);
        // String pool.
        let mut names = Vec::new();
        for d in s.drivers {
            names.push(b.len());
            let w: Vec<u16> = d.name.encode_utf16().collect();
            b.extend_from_slice(&(w.len() as u32).to_le_bytes());
            for u in &w {
                b.extend_from_slice(&u.to_le_bytes());
            }
            b.extend_from_slice(&[0, 0]);
            while !b.len().is_multiple_of(8) {
                b.push(0);
            }
        }
        for (i, d) in s.drivers.iter().enumerate() {
            let e = drv_off + i * 0x90;
            put32(&mut b, e, names[i] as u32);
            put64(&mut b, e + 0x38, d.base);
            put32(&mut b, e + 0x48, d.size);
            put32(&mut b, e + 0x88, d.ts);
        }
        // Stack.
        let stack_off = b.len();
        for v in s.stack {
            b.extend_from_slice(&v.to_le_bytes());
        }
        // Unloaded drivers: count (padded to 8) + entries.
        let unl_off = b.len();
        if !s.unloaded.is_empty() {
            b.extend_from_slice(&(s.unloaded.len() as u64).to_le_bytes());
            for (name, start, end) in s.unloaded {
                let mut e = vec![0u8; 0x38];
                let w: Vec<u16> = name.encode_utf16().take(12).collect();
                e[0..2].copy_from_slice(&((w.len() * 2) as u16).to_le_bytes());
                e[2..4].copy_from_slice(&((w.len() * 2) as u16).to_le_bytes());
                for (i, u) in w.iter().enumerate() {
                    e[0x10 + i * 2..0x12 + i * 2].copy_from_slice(&u.to_le_bytes());
                }
                e[0x28..0x30].copy_from_slice(&start.to_le_bytes());
                e[0x30..0x38].copy_from_slice(&end.to_le_bytes());
                b.extend_from_slice(&e);
            }
        }
        let valid_off = b.len();
        b.extend_from_slice(b"DUMP");
        let size = b.len() as u32;
        put32(&mut b, t, s.build);
        put32(&mut b, t + 0x04, size);
        put32(&mut b, t + 0x08, valid_off as u32);
        put32(
            &mut b,
            t + 0x18,
            if s.unloaded.is_empty() {
                0
            } else {
                unl_off as u32
            },
        );
        put32(&mut b, t + 0x28, stack_off as u32);
        put32(&mut b, t + 0x2C, (s.stack.len() * 8) as u32);
        put32(&mut b, t + 0x30, drv_off as u32);
        put32(&mut b, t + 0x34, s.drivers.len() as u32);
        put64(&mut b, t + 0x48, 0xFFFF_F000_0000_0000);
        b
    }

    /// A 32-bit header-only dump.
    pub fn build32(code: u32, params: [u32; 4]) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        b[0..8].copy_from_slice(b"PAGEDUMP");
        put32(&mut b, 0x0C, 7601);
        put32(&mut b, 0x20, 0x14C);
        put32(&mut b, 0x28, code);
        for (i, p) in params.iter().enumerate() {
            put32(&mut b, 0x2C + i * 4, *p);
        }
        put32(&mut b, 0xF88, 1);
        put64(
            &mut b,
            0xFC0,
            (1_300_000_000u64 + 11_644_473_600) * 10_000_000,
        );
        b
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;
    use crate::report::test_util::TempArchive;

    fn parse_bytes(name: &str, b: &[u8]) -> Result<KernelDump, String> {
        let t = TempArchive::new(name);
        t.put("x.dmp", b);
        let mut src = FileSrc::open(&t.0.join("x.dmp")).unwrap();
        parse(&mut src)
    }

    const NT: u64 = 0xFFFF_F800_1000_0000;
    const NV: u64 = 0xFFFF_F800_4000_0000;

    fn spec<'a>(drivers: &'a [Drv<'a>], stack: &'a [u64]) -> Spec<'a> {
        Spec {
            code: 0xD1,
            params: [0x10, 2, 0, NV + 0x1234],
            time: (1_765_000_000u64 + 11_644_473_600) * 10_000_000,
            build: 26100,
            drivers,
            stack,
            unloaded: &[(
                "oldfilter.sys",
                0xFFFF_F800_7000_0000,
                0xFFFF_F800_7001_0000,
            )],
            dump_type: DUMP_TYPE_TRIAGE,
        }
    }

    #[test]
    fn parses_synthetic_triage_dump() {
        let drivers = [
            Drv {
                name: "ntoskrnl.exe",
                base: NT,
                size: 0x100_0000,
                ts: 1,
            },
            Drv {
                name: "nvlddmkm.sys",
                base: NV,
                size: 0x200_0000,
                ts: 0x6500_0000,
            },
        ];
        let stack = [0, NT + 0x50, NV + 0x99, 42];
        let b = build64(&spec(&drivers, &stack));
        let d = parse_bytes("k64", &b).unwrap();
        assert_eq!(d.bits, 64);
        assert_eq!(d.bugcheck, 0xD1);
        assert_eq!(d.params[3], NV + 0x1234);
        assert_eq!(d.build, 26100);
        assert_eq!(d.uptime_secs, Some(3600));
        assert_eq!(d.time.unwrap().as_second(), 1_765_000_000);
        let t = d.triage.as_ref().expect("triage");
        assert!(t.valid, "{:?}", d.warnings);
        assert_eq!(t.drivers.len(), 2);
        assert_eq!(t.drivers[1].name, "nvlddmkm.sys");
        assert_eq!(t.drivers[1].timestamp, 0x6500_0000);
        assert_eq!(t.driver_at(NV + 0x1234).unwrap().name, "nvlddmkm.sys");
        assert!(t.driver_at(NV + 0x200_0000).is_none());
        assert!(t.driver_at(1).is_none());
        assert_eq!(t.stack_len, 32);
        assert_eq!(t.unloaded.len(), 1);
        assert_eq!(t.unloaded[0].name, "oldfilter.sy");
        assert!(t.unloaded_at(0xFFFF_F800_7000_0010).is_some());
    }

    #[test]
    fn parses_32bit_header() {
        let d = parse_bytes("k32", &build32(0x50, [1, 0, 0x8080_1234, 0])).unwrap();
        assert_eq!(d.bits, 32);
        assert_eq!(d.bugcheck, 0x50);
        assert_eq!(d.params[2], 0x8080_1234);
        assert_eq!(d.dump_type, 1);
        assert!(d.time.is_some());
        assert!(d.triage.is_none());
    }

    #[test]
    fn garbage_and_truncation_never_panic() {
        let drivers = [Drv {
            name: "a.sys",
            base: NV,
            size: 0x1000,
            ts: 0,
        }];
        let full = build64(&spec(&drivers, &[NV + 1]));
        let t = TempArchive::new("kgarbage");
        let p = t.0.join("x.dmp");
        // Every truncation length around interesting boundaries, plus a sweep.
        let mut lens: Vec<usize> = (0..full.len()).step_by(61).collect();
        lens.extend([0, 4, 8, 0x1037, 0x1038, 0x2000, 0x2040, full.len() - 1]);
        for n in lens {
            std::fs::write(&p, &full[..n.min(full.len())]).unwrap();
            let mut src = FileSrc::open(&p).unwrap();
            let _ = parse(&mut src);
        }
        // Random-ish corruption of the triage area.
        let mut seed = 0x1234_5678u32;
        for _ in 0..200 {
            let mut b = full.clone();
            for _ in 0..16 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = 0x2000 + (seed as usize % (b.len() - 0x2000));
                b[i] = (seed >> 16) as u8;
            }
            std::fs::write(&p, &b).unwrap();
            let mut src = FileSrc::open(&p).unwrap();
            let _ = parse(&mut src);
        }
        // Header pointing everywhere.
        let mut b = full.clone();
        for o in (0x2000..0x2080).step_by(4) {
            b[o..o + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        std::fs::write(&p, &b).unwrap();
        let mut src = FileSrc::open(&p).unwrap();
        let d = parse(&mut src).unwrap();
        assert!(d.triage.is_none());
        std::fs::write(&p, b"PAGEDU64").unwrap();
        let mut src = FileSrc::open(&p).unwrap();
        assert!(parse(&mut src).is_err());
        std::fs::write(&p, b"MDMP....").unwrap();
        let mut src = FileSrc::open(&p).unwrap();
        assert!(parse(&mut src).is_err());
    }
}
