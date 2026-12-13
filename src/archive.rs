//! `.tar.zst` writer (SUMMARY.txt first, then manifest.json, then everything else sorted)
//! and the `unpack` subcommand.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};

use crate::ctx::open_shared;
use crate::model::{MANIFEST_JSON, SUMMARY_TXT};

#[derive(Debug, Clone)]
pub struct ArchiveInfo {
    pub path: PathBuf,
    /// Size of the .tar.zst.
    pub bytes: u64,
    pub files: u64,
    /// Uncompressed bytes stored.
    pub input_bytes: u64,
    /// Files that could not be read (path, error); the archive is still valid.
    pub skipped: Vec<(String, String)>,
}

/// `crashlogs-<HOST>-<YYYYMMDD-HHMMSS>.tar.zst`, host reduced to safe characters.
pub fn archive_file_name(host: &str, stamp: &str) -> String {
    let host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("crashlogs-{host}-{stamp}.tar.zst")
}

/// Stream every file below `staging` into `dest` (zstd `level`, one worker per CPU).
/// Writes `<dest>.partial` and renames it on success.
pub fn create(staging: &Path, dest: &Path, level: i32) -> Result<ArchiveInfo> {
    let partial = PathBuf::from(format!("{}.partial", dest.display()));
    let result = write_archive(staging, &partial, level);
    match result {
        Ok((files, input_bytes, skipped)) => {
            fs::rename(&partial, dest)
                .with_context(|| format!("renaming {} to {}", partial.display(), dest.display()))?;
            let bytes = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
            Ok(ArchiveInfo {
                path: dest.to_path_buf(),
                bytes,
                files,
                input_bytes,
                skipped,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&partial);
            Err(e)
        }
    }
}

type Written = (u64, u64, Vec<(String, String)>);

fn write_archive(staging: &Path, out: &Path, level: i32) -> Result<Written> {
    let file = File::create(out).with_context(|| format!("creating {}", out.display()))?;
    let mut enc = zstd::Encoder::new(BufWriter::with_capacity(1 << 20, file), level)
        .context("initialising zstd")?;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1) as u32;
    if workers > 1 {
        // Not fatal: single-threaded compression still works.
        let _ = enc.multithread(workers);
    }
    let _ = enc.include_checksum(true);
    let mut tar = tar::Builder::new(enc);

    let mut files = ordered_files(staging);
    let mut count = 0u64;
    let mut input = 0u64;
    let mut skipped = Vec::new();
    for (abs, rel) in files.drain(..) {
        match append_file(&mut tar, &abs, &rel) {
            Ok(n) => {
                count += 1;
                input += n;
            }
            Err(e) => skipped.push((rel, e.to_string())),
        }
    }
    let enc = tar.into_inner().context("finishing tar stream")?;
    let mut w = enc.finish().context("finishing zstd stream")?;
    w.flush()?;
    let file = w.into_inner().map_err(|e| e.into_error())?;
    file.sync_all()?;
    Ok((count, input, skipped))
}

/// (absolute, archive-relative with `/`) for every file, SUMMARY.txt and manifest.json first.
fn ordered_files(staging: &Path) -> Vec<(PathBuf, String)> {
    let mut all: Vec<(PathBuf, String)> = walkdir::WalkDir::new(staging)
        .sort_by_file_name()
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| {
            let rel = e.relative_path().to_string_lossy().replace('\\', "/");
            (e.into_path(), rel)
        })
        .collect();
    let rank = |rel: &str| match rel {
        r if r == SUMMARY_TXT => 0,
        r if r == MANIFEST_JSON => 1,
        _ => 2,
    };
    all.sort_by(|a, b| rank(&a.1).cmp(&rank(&b.1)).then_with(|| a.1.cmp(&b.1)));
    all
}

/// Append one file with the size it had when opened. If it shrinks meanwhile the entry is
/// zero-padded, if it grows the extra bytes are ignored, so the tar stream stays valid.
fn append_file<W: Write>(tar: &mut tar::Builder<W>, abs: &Path, rel: &str) -> io::Result<u64> {
    let f = open_shared(abs)?;
    let meta = f.metadata()?;
    let len = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut header = tar::Header::new_gnu();
    header.set_size(len);
    header.set_mode(0o644);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    let reader = PadTo {
        inner: BufReader::with_capacity(1 << 20, f).take(len),
        remaining: len,
    };
    tar.append_data(&mut header, rel, reader)?;
    Ok(len)
}

/// Reads exactly `remaining` bytes: the inner reader's, then zeros.
struct PadTo<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for PadTo<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max = buf
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = match self.inner.read(&mut buf[..max])? {
            0 => {
                buf[..max].fill(0);
                max
            }
            n => n,
        };
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Extract `file` into `dir` (default: next to the file, named without `.tar.zst`).
/// Returns the directory. tar refuses entries that would escape `dir`.
pub fn unpack(file: &Path, dir: Option<&Path>) -> Result<PathBuf> {
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None => default_unpack_dir(file),
    };
    let f = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    let dec = zstd::Decoder::new(f).context("not a zstd file")?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut ar = tar::Archive::new(dec);
    ar.set_preserve_mtime(true);
    ar.unpack(&dir)
        .with_context(|| format!("extracting {} to {}", file.display(), dir.display()))?;
    Ok(dir)
}

fn default_unpack_dir(file: &Path) -> PathBuf {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name
        .strip_suffix(".tar.zst")
        .or_else(|| name.strip_suffix(".zst"))
        .unwrap_or(&name)
        .to_string();
    let stem = if stem.is_empty() || stem == name {
        format!("{name}.unpacked")
    } else {
        stem
    };
    file.parent().unwrap_or(Path::new(".")).join(stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "crashlogs-archive-test-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn round_trip_with_order() {
        let root = scratch("rt");
        let staging = root.join("staging");
        fs::create_dir_all(staging.join(r"events\raw")).unwrap();
        fs::write(staging.join("aaa.txt"), b"first alphabetically").unwrap();
        fs::write(staging.join(MANIFEST_JSON), b"{\"tool\":\"crashlogs\"}").unwrap();
        fs::write(staging.join(SUMMARY_TXT), b"summary").unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(staging.join(r"events\raw\System.evtx"), &big).unwrap();
        let long = format!("{}/{}.txt", "d".repeat(80), "f".repeat(90));
        fs::create_dir_all(staging.join(long.replace('/', "\\")).parent().unwrap()).unwrap();
        fs::write(staging.join(long.replace('/', "\\")), b"long name").unwrap();

        let dest = root.join(archive_file_name("MY PC", "20260101-000000"));
        assert!(dest.ends_with("crashlogs-MY_PC-20260101-000000.tar.zst"));
        let info = create(&staging, &dest, 3).unwrap();
        assert_eq!(info.files, 5);
        assert!(info.skipped.is_empty());
        assert!(!PathBuf::from(format!("{}.partial", dest.display())).exists());

        // Entry order: SUMMARY.txt, manifest.json, then the rest.
        let dec = zstd::Decoder::new(File::open(&dest).unwrap()).unwrap();
        let mut ar = tar::Archive::new(dec);
        let names: Vec<String> = ar
            .entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(names[0], SUMMARY_TXT);
        assert_eq!(names[1], MANIFEST_JSON);
        assert!(names.contains(&long));

        let out = unpack(&dest, None).unwrap();
        assert_eq!(out, root.join("crashlogs-MY_PC-20260101-000000"));
        assert_eq!(fs::read(out.join(r"events\raw\System.evtx")).unwrap(), big);
        assert_eq!(fs::read(out.join(SUMMARY_TXT)).unwrap(), b"summary");
        assert_eq!(
            fs::read(out.join(long.replace('/', "\\"))).unwrap(),
            b"long name"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pad_reader() {
        let mut r = PadTo {
            inner: &b"abc"[..],
            remaining: 5,
        };
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"abc\0\0");
    }
}
