//! Bounds-checked little-endian reads on untrusted bytes, and capped positioned reads from a
//! file (dumps can be GBs: never read a whole big file).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use jiff::Timestamp;

pub fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

pub fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// `n` UTF-16LE code units at `off` (stops at the first NUL), lossy.
pub fn utf16_at(b: &[u8], off: usize, n: usize) -> Option<String> {
    let bytes = b.get(off..off.checked_add(n.checked_mul(2)?)?)?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Printable ASCII prefix of `b` (stops at NUL), for header comment fields.
pub fn ascii_z(b: &[u8]) -> String {
    b.iter()
        .take_while(|&&c| c != 0)
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect()
}

/// Windows FILETIME (100 ns since 1601-01-01 UTC) → timestamp, if plausible (1990..2200).
pub fn filetime(ft: u64) -> Option<Timestamp> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    if ft == 0 {
        return None;
    }
    let secs = i64::try_from(ft / 10_000_000).ok()? - EPOCH_DIFF_SECS;
    let nanos = i32::try_from((ft % 10_000_000) * 100).ok()?;
    plausible(Timestamp::new(secs, nanos).ok()?)
}

/// Unix seconds → timestamp, if plausible.
pub fn unix_secs(s: u64) -> Option<Timestamp> {
    if s == 0 {
        return None;
    }
    plausible(Timestamp::from_second(i64::try_from(s).ok()?).ok()?)
}

fn plausible(t: Timestamp) -> Option<Timestamp> {
    // 1990-01-01 .. 2200-01-01
    (631_152_000..7_258_118_400)
        .contains(&t.as_second())
        .then_some(t)
}

/// A file opened for capped positioned reads.
pub struct FileSrc {
    f: File,
    pub len: u64,
}

impl FileSrc {
    pub fn open(p: &Path) -> Option<FileSrc> {
        let f = File::open(p).ok()?;
        let len = f.metadata().ok()?.len();
        Some(FileSrc { f, len })
    }

    /// Up to `n` bytes at `off` (fewer at EOF; empty if `off` is past EOF). `n` is capped at
    /// 64 MiB per call.
    pub fn read_upto(&mut self, off: u64, n: usize) -> Vec<u8> {
        let n = n.min(64 << 20) as u64;
        if off >= self.len {
            return Vec::new();
        }
        let n = n.min(self.len - off);
        let mut buf = Vec::with_capacity(n as usize);
        if self.f.seek(SeekFrom::Start(off)).is_err() {
            return Vec::new();
        }
        let _ = (&mut self.f).take(n).read_to_end(&mut buf);
        buf
    }

    /// Exactly `n` bytes at `off`, or `None`.
    pub fn read_exact(&mut self, off: u64, n: usize) -> Option<Vec<u8>> {
        let b = self.read_upto(off, n);
        (b.len() == n).then_some(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let b = [1u8, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(u32_at(&b, 0), Some(1));
        assert_eq!(u32_at(&b, 4), Some(2));
        assert_eq!(u32_at(&b, 5), None);
        assert_eq!(u64_at(&b, 0), Some(0x2_0000_0001));
        assert_eq!(u64_at(&b, 1), None);
        assert_eq!(u16_at(&b, usize::MAX), None);
        assert_eq!(utf16_at(&b, usize::MAX - 1, 4), None);
    }

    #[test]
    fn time_conversions() {
        // 2024-01-01T00:00:00Z
        let ft = (1_704_067_200u64 + 11_644_473_600) * 10_000_000;
        assert_eq!(filetime(ft).unwrap().to_string(), "2024-01-01T00:00:00Z");
        assert_eq!(filetime(0), None);
        assert_eq!(filetime(u64::MAX), None);
        assert_eq!(unix_secs(1_704_067_200).unwrap().as_second(), 1_704_067_200);
        assert_eq!(unix_secs(5), None);
    }
}
