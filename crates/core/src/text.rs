//! Small text and file helpers shared by the collector and the analysis.

use std::fs::File;
use std::io;
use std::path::Path;

/// Human-readable size (`1.5 GiB`, `20.0 MiB`, `512 B`).
pub fn human_bytes(b: u64) -> String {
    const U: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if b < 1024 {
        return format!("{b} B");
    }
    let mut v = b as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

/// Open a file for reading with FILE_SHARE_READ|WRITE|DELETE and FILE_FLAG_BACKUP_SEMANTICS
/// (lets an elevated process with SeBackupPrivilege read files its ACL would deny).
/// Elsewhere: a plain read-only open.
#[cfg(windows)]
pub fn open_shared(path: &Path) -> io::Result<File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

#[cfg(not(windows))]
pub fn open_shared(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Decode command output or a text file: UTF-16LE (BOM or NUL-heavy), UTF-8 (BOM stripped),
/// else the OEM code page (what console tools write when redirected; off Windows: CP437).
pub fn decode_text(b: &[u8]) -> String {
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        return utf16le(rest);
    }
    if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if looks_utf16le(b) {
        return utf16le(b);
    }
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => oem_to_string(b),
    }
}

fn looks_utf16le(b: &[u8]) -> bool {
    if b.len() < 2 {
        return false;
    }
    let pairs = b.len() / 2;
    let odd_nuls = b.iter().skip(1).step_by(2).filter(|&&c| c == 0).count();
    odd_nuls * 10 >= pairs * 3
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(not(windows))]
fn oem_to_string(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            0..0x80 => c as char,
            _ => CP437_HIGH[(c - 0x80) as usize],
        })
        .collect()
}

/// CP437 (the US OEM code page) 0x80..=0xFF.
#[cfg(not(windows))]
const CP437_HIGH: [char; 128] = [
    'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', //
    'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', //
    'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', //
    '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', //
    '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', //
    '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀', //
    'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩', //
    '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}', //
];

#[cfg(windows)]
fn oem_to_string(b: &[u8]) -> String {
    use windows::Win32::Globalization::{
        GetOEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar,
    };
    if b.is_empty() || b.len() > i32::MAX as usize / 2 {
        return String::from_utf8_lossy(b).into_owned();
    }
    // SAFETY: slices are valid for their lengths; the first call only measures.
    unsafe {
        let cp = GetOEMCP();
        let n = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, None);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut buf = vec![0u16; n as usize];
        let n = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, Some(&mut buf));
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_variants() {
        assert_eq!(decode_text(b"hello"), "hello");
        assert_eq!(decode_text(&[0xEF, 0xBB, 0xBF, b'h', b'i']), "hi");
        assert_eq!(decode_text(&[0xFF, 0xFE, b'h', 0, b'i', 0]), "hi");
        assert_eq!(decode_text(&[b'h', 0, b'i', 0]), "hi");
        // 0x81 is invalid UTF-8; OEM decoding must not panic and must keep the ASCII.
        assert!(decode_text(&[b'a', 0x81, b'b']).starts_with('a'));
    }

    #[cfg(not(windows))]
    #[test]
    fn oem_fallback_is_cp437() {
        assert_eq!(decode_text(&[b'C', 0x81, 0xF8, 0xFF]), "Cü°\u{a0}");
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(20 * 1024 * 1024), "20.0 MiB");
    }
}
