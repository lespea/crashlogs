//! Streaming `.tar.zst` writer and the `unpack` subcommand.
//!
//! [`ArchiveWriter`] owns the archive on its own thread. main sends it [`Batch`]es of staging
//! files (one per finished collector); the writer appends each file, then deletes it from
//! staging when the batch says so (everything except analysis inputs), so staging stays
//! small. Order and rules: see `model::FINAL_ENTRIES`. The same path is never added twice.
//!
//! Robustness:
//! - a read error mid-file zero-fills the entry to its declared size (the stream stays
//!   valid) and records a `truncated: <err>` note;
//! - a write error (disk full, ...) aborts the archive: the `.partial` is removed, later
//!   batches are neither archived nor deleted, and `finish` returns [`ArchiveFailed`] (main
//!   then writes a small fallback archive, see [`create_minimal`]);
//! - with `max_part_bytes` (FAT/FAT32 output) the archive rolls over to `<name>-part2.tar.zst`,
//!   ... before a part would exceed it; each part is a complete tar.zst. A single file too
//!   big for one part is stored as pieces `<rel>.crashlogs-split-001`, ... that `unpack`
//!   joins again;
//! - each part is written as `<part>.partial` and renamed when complete.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow, bail};

use crate::ctx::{human_bytes, open_shared};
use crate::model::{self, FINAL_ENTRIES};

/// Default zstd level (`--level`).
pub const DEFAULT_LEVEL: i32 = 10;
pub const GIB: u64 = 1 << 30;
/// Part size limit on FAT/FAT32 output volumes (files there must stay below 4 GiB).
pub const FAT_MAX_PART_BYTES: u64 = GIB * 39 / 10;
/// Default cap on the total compressed archive size (`--max-archive-bytes`).
pub const DEFAULT_MAX_ARCHIVE_BYTES: u64 = 8 * GIB;
/// Room kept in a part for the tar end blocks and the zstd epilogue.
const PART_MARGIN: u64 = 16 * 1024;
/// Piece names of a file split across parts: `<rel>.crashlogs-split-001`, ...
pub const SPLIT_MARKER: &str = ".crashlogs-split-";
/// Fallback archive limits: files up to this size ...
const MINIMAL_MAX_FILE: u64 = 16 << 20;
/// ... and at most this much in total.
const MINIMAL_MAX_TOTAL: u64 = 128 << 20;

#[derive(Debug, Clone)]
pub struct WriterOptions {
    pub level: i32,
    /// zstd worker threads (>= 1: compression runs off the writer thread).
    pub workers: u32,
    /// Roll over to a new part file before a part would exceed this (FAT/FAT32).
    pub max_part_bytes: Option<u64>,
    /// Files that would push the archive past this are skipped (unless `ignore_cap`).
    pub max_total_bytes: u64,
}

impl Default for WriterOptions {
    fn default() -> Self {
        WriterOptions {
            level: DEFAULT_LEVEL,
            workers: default_workers(),
            max_part_bytes: None,
            max_total_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
        }
    }
}

/// Half the CPUs (1..=8): leave room for the collectors on a struggling PC.
pub fn default_workers() -> u32 {
    let n = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2) as u32;
    (n / 2).clamp(1, 8)
}

/// Files to append, archive-relative (`/`), in this order.
#[derive(Debug, Clone, Default)]
pub struct Batch {
    /// For logs (e.g. the collector name).
    pub label: String,
    pub files: Vec<BatchFile>,
    /// Append even past `max_total_bytes` (the final small files).
    pub ignore_cap: bool,
}

#[derive(Debug, Clone)]
pub struct BatchFile {
    pub rel: String,
    /// Delete from staging once archived (also when skipped by the size cap).
    pub delete: bool,
}

/// Progress of the writer, from [`ArchiveWriter::sync`].
#[derive(Debug, Clone, Default)]
pub struct WriterStatus {
    pub files: u64,
    /// Uncompressed bytes appended.
    pub input_bytes: u64,
    /// Compressed bytes so far (closed parts + the open part, approximately).
    pub bytes: u64,
    /// Final paths of the parts so far (the last one may still be open).
    pub parts: Vec<PathBuf>,
    /// rel → note (`truncated: ...`, `split into N pieces ...`).
    pub notes: Vec<(String, String)>,
    /// Not archived: (rel, why).
    pub skipped: Vec<(String, String)>,
    /// Added by [`ArchiveWriter::sweep`].
    pub swept: Vec<String>,
    /// Files deleted from staging after archiving.
    pub deleted: u64,
    /// Set once a write error aborted the archive.
    pub failed: Option<String>,
    /// Paths in the order they were appended.
    pub order: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ArchiveInfo {
    /// First (or only) part.
    pub path: PathBuf,
    /// Total size of all parts.
    pub bytes: u64,
    pub files: u64,
    /// Uncompressed bytes stored.
    pub input_bytes: u64,
    /// Files that could not be archived (path, why); the archive is still valid.
    pub skipped: Vec<(String, String)>,
    /// All parts in order (one element unless split).
    pub parts: Vec<PathBuf>,
    pub notes: Vec<(String, String)>,
}

/// The archive could not be completed (write error, or the writer died).
#[derive(Debug)]
pub struct ArchiveFailed {
    pub error: String,
    pub status: Box<WriterStatus>,
}

impl fmt::Display for ArchiveFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.error)
    }
}

impl std::error::Error for ArchiveFailed {}

/// Called with the archive-relative path of every file deleted from staging.
pub type OnRemoved = Box<dyn Fn(&str) + Send>;

enum Msg {
    Batch(Batch),
    Sweep(Vec<String>),
    Sync(mpsc::Sender<WriterStatus>),
    Finish(mpsc::Sender<Result<ArchiveInfo, ArchiveFailed>>),
}

/// Handle to the writer thread. Dropping it without [`ArchiveWriter::finish`] abandons the
/// archive (the `.partial` is removed).
pub struct ArchiveWriter {
    tx: mpsc::Sender<Msg>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ArchiveWriter {
    /// Create the first part (`dest` + `.partial`) and start the writer thread.
    pub fn spawn(
        staging: &Path,
        dest: &Path,
        opts: WriterOptions,
        on_removed: Option<OnRemoved>,
    ) -> Result<ArchiveWriter> {
        let mut w = Writer {
            staging: staging.to_path_buf(),
            dest: dest.to_path_buf(),
            opts,
            on_removed,
            part: None,
            part_no: 0,
            closed_bytes: 0,
            finished: Vec::new(),
            archived: HashSet::new(),
            st: WriterStatus::default(),
        };
        w.open_part()
            .with_context(|| format!("creating {}", partial_path(dest).display()))?;
        let (tx, rx) = mpsc::channel();
        let handle = thread::Builder::new()
            .name("archive-writer".into())
            .spawn(move || w.run(rx))
            .context("starting the archive writer thread")?;
        Ok(ArchiveWriter {
            tx,
            handle: Some(handle),
        })
    }

    /// Queue files (returns at once).
    pub fn send(&self, batch: Batch) {
        let _ = self.tx.send(Msg::Batch(batch));
    }

    /// Queue: append every staging file not archived yet and not in `exclude` (no deletes).
    pub fn sweep(&self, exclude: &[&str]) {
        let _ = self
            .tx
            .send(Msg::Sweep(exclude.iter().map(|s| s.to_string()).collect()));
    }

    /// Wait until everything queued so far is processed; return the status.
    pub fn sync(&self) -> WriterStatus {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Sync(tx)).is_ok()
            && let Ok(st) = rx.recv()
        {
            return st;
        }
        WriterStatus {
            failed: Some("the archive writer thread stopped unexpectedly".into()),
            ..WriterStatus::default()
        }
    }

    /// Process everything queued, close the last part and rename it into place.
    pub fn finish(mut self) -> Result<ArchiveInfo, ArchiveFailed> {
        let (tx, rx) = mpsc::channel();
        let res = if self.tx.send(Msg::Finish(tx)).is_ok() {
            rx.recv().unwrap_or_else(|_| {
                Err(ArchiveFailed {
                    error: "the archive writer thread stopped unexpectedly".into(),
                    status: Box::default(),
                })
            })
        } else {
            Err(ArchiveFailed {
                error: "the archive writer thread stopped unexpectedly".into(),
                status: Box::default(),
            })
        };
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        res
    }
}

type Enc = zstd::Encoder<'static, Counting<BufWriter<File>>>;

struct Part {
    tar: tar::Builder<Enc>,
    partial: PathBuf,
    path: PathBuf,
    entries: u64,
    /// Uncompressed bytes appended since the last flush (not yet reflected in the count).
    pending: u64,
}

struct Writer {
    staging: PathBuf,
    dest: PathBuf,
    opts: WriterOptions,
    on_removed: Option<OnRemoved>,
    part: Option<Part>,
    part_no: u32,
    closed_bytes: u64,
    finished: Vec<PathBuf>,
    archived: HashSet<String>,
    st: WriterStatus,
}

impl Writer {
    fn run(mut self, rx: mpsc::Receiver<Msg>) {
        for msg in rx {
            match msg {
                Msg::Batch(b) => self.batch(b),
                Msg::Sweep(ex) => self.sweep(&ex),
                Msg::Sync(reply) => {
                    let _ = reply.send(self.status());
                }
                Msg::Finish(reply) => {
                    let _ = reply.send(self.finish());
                    return;
                }
            }
        }
        // Handle dropped without finish: abandon.
        self.abort();
    }

    fn status(&self) -> WriterStatus {
        let mut st = self.st.clone();
        st.parts = self.finished.clone();
        if let Some(p) = &self.part {
            st.parts.push(p.path.clone());
        }
        st.bytes = self.closed_bytes + self.part.as_ref().map_or(0, part_count);
        st
    }

    fn batch(&mut self, b: Batch) {
        for f in b.files {
            if self.st.failed.is_some() {
                return;
            }
            self.add(&f.rel, f.delete, b.ignore_cap);
        }
    }

    fn sweep(&mut self, exclude: &[String]) {
        let mut found: Vec<String> = walkdir::WalkDir::new(&self.staging)
            .sort_by_file_name()
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .map(|e| e.relative_path().to_string_lossy().replace('\\', "/"))
            .collect();
        found.sort();
        for rel in found {
            if self.st.failed.is_some() {
                return;
            }
            if self.archived.contains(&rel) || exclude.iter().any(|x| x.eq_ignore_ascii_case(&rel))
            {
                continue;
            }
            self.add(&rel, false, false);
            if self.archived.contains(&rel) {
                self.st.swept.push(rel);
            }
        }
    }

    fn total_estimate(&self) -> u64 {
        self.closed_bytes + self.part.as_ref().map_or(0, part_estimate)
    }

    fn add(&mut self, rel: &str, delete: bool, ignore_cap: bool) {
        if !self.archived.insert(rel.to_string()) {
            return; // never twice
        }
        let abs = self.staging.join(rel.replace('/', "\\"));
        let file = match open_shared(&abs) {
            Ok(f) => f,
            Err(e) => {
                self.st
                    .skipped
                    .push((rel.into(), format!("not archived: {e}")));
                return;
            }
        };
        let meta = match file.metadata() {
            Ok(m) if m.is_file() => m,
            Ok(_) => {
                self.st
                    .skipped
                    .push((rel.into(), "not archived: not a file".into()));
                return;
            }
            Err(e) => {
                self.st
                    .skipped
                    .push((rel.into(), format!("not archived: {e}")));
                return;
            }
        };
        let len = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let need = entry_bound(len);
        if !ignore_cap && self.total_estimate() + need > self.opts.max_total_bytes {
            self.st.skipped.push((
                rel.into(),
                format!(
                    "not archived: archive size cap of {} reached",
                    human_bytes(self.opts.max_total_bytes)
                ),
            ));
            drop(file);
            if delete {
                self.remove(rel, &abs);
            }
            return;
        }
        let split = self
            .opts
            .max_part_bytes
            .is_some_and(|m| need + PART_MARGIN > m);
        let res = if split {
            self.append_split(rel, file, len, mtime)
        } else {
            self.ensure_room(need)
                .and_then(|_| self.append_one(rel, file, len, mtime))
        };
        match res {
            Ok(note) => {
                self.st.files += 1;
                self.st.input_bytes += len;
                self.st.order.push(rel.to_string());
                if let Some(n) = note {
                    self.st.notes.push((rel.to_string(), n));
                }
                if delete {
                    self.remove(rel, &abs);
                }
            }
            Err(e) => self.fail(format!("writing {rel}: {e}")),
        }
    }

    fn append_one(
        &mut self,
        rel: &str,
        file: File,
        len: u64,
        mtime: u64,
    ) -> io::Result<Option<String>> {
        let part = self
            .part
            .as_mut()
            .ok_or_else(|| io::Error::other("no open part"))?;
        let mut header = header(len, mtime);
        let mut pad = PadTo::new(BufReader::with_capacity(1 << 20, file).take(len), len);
        part.tar.append_data(&mut header, rel, &mut pad)?;
        part.entries += 1;
        part.pending += len;
        Ok(pad
            .error
            .map(|e| format!("truncated: {e} (zero-filled to {len} bytes in the archive)")))
    }

    /// Store a file that can't fit in one part as pieces, each fitting an empty part.
    fn append_split(
        &mut self,
        rel: &str,
        file: File,
        len: u64,
        mtime: u64,
    ) -> io::Result<Option<String>> {
        let max = self.opts.max_part_bytes.unwrap_or(u64::MAX);
        let piece = ((max.saturating_sub(2 * PART_MARGIN) * 127 / 128).saturating_sub(8192) / 512
            * 512)
            .max(512);
        let n = len.div_ceil(piece).max(1);
        let mut src = BufReader::with_capacity(1 << 20, file);
        let mut errors = Vec::new();
        for k in 0..n {
            let plen = piece.min(len - k * piece);
            self.ensure_room(entry_bound(plen))?;
            let part = self
                .part
                .as_mut()
                .ok_or_else(|| io::Error::other("no open part"))?;
            let name = format!("{rel}{SPLIT_MARKER}{:03}", k + 1);
            let mut header = header(plen, mtime);
            // After a read error the file position is unknown: zeros from then on.
            let mut pad = if errors.is_empty() {
                PadTo::new(Box::new((&mut src).take(plen)) as Box<dyn Read>, plen)
            } else {
                PadTo::new(Box::new(io::empty()) as Box<dyn Read>, plen)
            };
            part.tar.append_data(&mut header, &name, &mut pad)?;
            part.entries += 1;
            part.pending += plen;
            if let Some(e) = pad.error {
                errors.push(e);
            }
        }
        let mut note = format!(
            "split into {n} pieces ({rel}{SPLIT_MARKER}001 ...) because it is larger than a part; \
             `crashlogs unpack` joins them (or concatenate the pieces in order)"
        );
        if let Some(e) = errors.first() {
            note.push_str(&format!("; truncated: {e} (zero-filled)"));
        }
        Ok(Some(note))
    }

    /// Roll over to a new part if `need` more bytes might not fit in the current one.
    fn ensure_room(&mut self, need: u64) -> io::Result<()> {
        let Some(max) = self.opts.max_part_bytes else {
            return Ok(());
        };
        let Some(part) = self.part.as_mut() else {
            return self.open_part();
        };
        if part.entries == 0 || part_estimate(part) + need + PART_MARGIN <= max {
            return Ok(());
        }
        // The estimate counts unflushed input as incompressible: flush to get the real size.
        part.tar.get_mut().flush()?;
        part.pending = 0;
        if part_count(part) + need + PART_MARGIN <= max {
            return Ok(());
        }
        self.close_part()?;
        self.open_part()
    }

    fn open_part(&mut self) -> io::Result<()> {
        let path = part_path(&self.dest, self.part_no + 1);
        let partial = partial_path(&path);
        let file = File::create(&partial)?;
        self.part_no += 1;
        let mut enc = zstd::Encoder::new(
            Counting {
                inner: BufWriter::with_capacity(1 << 20, file),
                count: 0,
            },
            self.opts.level,
        )?;
        // Not fatal: single-threaded compression still works.
        let _ = enc.multithread(self.opts.workers.max(1));
        let _ = enc.include_checksum(true);
        self.part = Some(Part {
            tar: tar::Builder::new(enc),
            partial,
            path,
            entries: 0,
            pending: 0,
        });
        Ok(())
    }

    fn close_part(&mut self) -> io::Result<()> {
        let Some(part) = self.part.take() else {
            return Ok(());
        };
        let partial = part.partial.clone();
        let res = (|| -> io::Result<u64> {
            let enc = part.tar.into_inner()?;
            let counting = enc.finish()?;
            let mut bw = counting.inner;
            bw.flush()?;
            let file = bw.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&part.partial, &part.path)?;
            Ok(fs::metadata(&part.path)?.len())
        })();
        match res {
            Ok(size) => {
                self.closed_bytes += size;
                self.finished.push(part.path);
                Ok(())
            }
            Err(e) => {
                let _ = fs::remove_file(&partial);
                Err(e)
            }
        }
    }

    fn remove(&mut self, rel: &str, abs: &Path) {
        // Empty directories are left alone: a running collector may be about to use them.
        if fs::remove_file(abs).is_ok() {
            self.st.deleted += 1;
            if let Some(cb) = &self.on_removed {
                cb(rel);
            }
        }
    }

    fn fail(&mut self, error: String) {
        if self.st.failed.is_none() {
            self.st.failed = Some(error);
        }
        if let Some(part) = self.part.take() {
            let partial = part.partial.clone();
            drop(part);
            let _ = fs::remove_file(partial);
        }
    }

    fn abort(&mut self) {
        if let Some(part) = self.part.take() {
            let partial = part.partial.clone();
            drop(part);
            let _ = fs::remove_file(partial);
        }
    }

    fn finish(&mut self) -> Result<ArchiveInfo, ArchiveFailed> {
        if self.st.failed.is_none()
            && let Err(e) = self.close_part()
        {
            self.fail(format!("finishing the archive: {e}"));
        }
        let status = self.status();
        if let Some(error) = &status.failed {
            return Err(ArchiveFailed {
                error: error.clone(),
                status: Box::new(status),
            });
        }
        let bytes = self
            .finished
            .iter()
            .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum();
        Ok(ArchiveInfo {
            path: self
                .finished
                .first()
                .cloned()
                .unwrap_or_else(|| self.dest.clone()),
            bytes,
            files: status.files,
            input_bytes: status.input_bytes,
            skipped: status.skipped,
            parts: self.finished.clone(),
            notes: status.notes,
        })
    }
}

fn part_count(p: &Part) -> u64 {
    p.tar.get_ref().get_ref().count
}

fn part_estimate(p: &Part) -> u64 {
    part_count(p) + p.pending + p.pending / 128 + 4096
}

/// Upper bound of the compressed size of one tar entry (header + long name + data + pad).
fn entry_bound(len: u64) -> u64 {
    len + len / 128 + 6 * 1024
}

fn header(len: u64, mtime: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    header.set_size(len);
    header.set_mode(0o644);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    header
}

/// Counts bytes written through it.
struct Counting<W> {
    inner: W,
    count: u64,
}

impl<W: Write> Write for Counting<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.count += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Reads exactly `remaining` bytes: the inner reader's, then zeros. A read error does not
/// fail the read (that would corrupt the tar stream): it is recorded in `error` and the
/// rest is zero-filled, so a WRITE error is the only error the tar builder can see.
pub(crate) struct PadTo<R> {
    inner: R,
    remaining: u64,
    pub(crate) error: Option<String>,
}

impl<R: Read> PadTo<R> {
    pub(crate) fn new(inner: R, remaining: u64) -> Self {
        PadTo {
            inner,
            remaining,
            error: None,
        }
    }
}

impl<R: Read> Read for PadTo<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = buf
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = if self.error.is_some() {
            0
        } else {
            loop {
                match self.inner.read(&mut buf[..max]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        self.error = Some(e.to_string());
                        break 0;
                    }
                }
            }
        };
        let n = if n == 0 {
            buf[..max].fill(0);
            max
        } else {
            n
        };
        self.remaining -= n as u64;
        Ok(n)
    }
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

/// Part `n` (1-based) of `dest`: `dest` itself, then `<stem>-part2.tar.zst`, ...
pub fn part_path(dest: &Path, n: u32) -> PathBuf {
    if n <= 1 {
        return dest.to_path_buf();
    }
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.strip_suffix(".tar.zst").unwrap_or(&name);
    dest.with_file_name(format!("{stem}-part{n}.tar.zst"))
}

fn partial_path(p: &Path) -> PathBuf {
    PathBuf::from(format!("{}.partial", p.display()))
}

/// Every file below `staging`, non-final ones sorted, then [`FINAL_ENTRIES`] in order.
fn ordered_files(staging: &Path) -> Vec<String> {
    let mut all: Vec<String> = walkdir::WalkDir::new(staging)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.relative_path().to_string_lossy().replace('\\', "/"))
        .filter(|r| !FINAL_ENTRIES.contains(&r.as_str()))
        .collect();
    all.sort();
    for f in FINAL_ENTRIES {
        if staging.join(f).is_file() {
            all.push(f.to_string());
        }
    }
    all
}

fn write_list(
    staging: &Path,
    dest: &Path,
    opts: WriterOptions,
    files: Vec<String>,
) -> Result<ArchiveInfo> {
    let (rest, finals): (Vec<String>, Vec<String>) = files
        .into_iter()
        .partition(|r| !FINAL_ENTRIES.contains(&r.as_str()));
    let w = ArchiveWriter::spawn(staging, dest, opts, None)?;
    let to_batch = |files: Vec<String>, ignore_cap| Batch {
        label: String::new(),
        files: files
            .into_iter()
            .map(|rel| BatchFile { rel, delete: false })
            .collect(),
        ignore_cap,
    };
    w.send(to_batch(rest, false));
    w.send(to_batch(finals, true));
    w.finish().map_err(|e| anyhow!(e))
}

/// One-shot archive of everything below `staging` (nothing deleted): other files sorted,
/// then [`FINAL_ENTRIES`] last. Writes `<dest>.partial` and renames it on success.
pub fn create(staging: &Path, dest: &Path, level: i32) -> Result<ArchiveInfo> {
    let opts = WriterOptions {
        level,
        ..WriterOptions::default()
    };
    write_list(staging, dest, opts, ordered_files(staging))
}

/// Fallback when the main archive failed: the small text/JSON files still in staging
/// (SUMMARY.txt, manifest.json, summary.json, collector.log, key events, inventories, ...),
/// each <= 16 MiB, <= 128 MiB in total, analysis inputs first. `dest` is typically
/// `<name>-minimal.tar.zst`.
pub fn create_minimal(staging: &Path, dest: &Path, level: i32) -> Result<ArchiveInfo> {
    let mut cands: Vec<(u8, String, u64)> = walkdir::WalkDir::new(staging)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| {
            let rel = e.relative_path().to_string_lossy().replace('\\', "/");
            let len = e.metadata().ok()?.len();
            let ext = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            let small_text = matches!(
                ext.as_str(),
                "json" | "jsonl" | "txt" | "log" | "xml" | "csv"
            );
            let rank = if FINAL_ENTRIES.contains(&rel.as_str()) {
                0
            } else if model::is_analysis_input(&rel) {
                1
            } else {
                2
            };
            ((small_text || rank == 0) && len <= MINIMAL_MAX_FILE).then_some((rank, rel, len))
        })
        .collect();
    cands.sort();
    let mut total = 0;
    let mut files = Vec::new();
    for (_, rel, len) in cands {
        if total + len > MINIMAL_MAX_TOTAL {
            continue;
        }
        total += len;
        files.push(rel);
    }
    files.sort();
    let finals: Vec<String> = FINAL_ENTRIES
        .iter()
        .filter(|f| files.iter().any(|x| x == *f))
        .map(|f| f.to_string())
        .collect();
    files.retain(|f| !FINAL_ENTRIES.contains(&f.as_str()));
    files.extend(finals);
    let opts = WriterOptions {
        level,
        ..WriterOptions::default()
    };
    write_list(staging, dest, opts, files)
}

// ---------------------------------------------------------------------------------------------
// unpack
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct UnpackReport {
    pub dir: PathBuf,
    pub parts: Vec<PathBuf>,
    /// Regular files extracted (pieces counted individually).
    pub files: u64,
    /// Entries not extracted: (path, why) — links, devices, unsafe paths.
    pub skipped: Vec<(String, String)>,
    /// Files re-assembled from split pieces.
    pub joined: Vec<String>,
    /// Per-part errors (corrupt or truncated stream); extraction went on with the next part.
    pub errors: Vec<String>,
}

/// Extract `file` (and its sibling parts) into `dir`; errors if any part failed.
pub fn unpack(file: &Path, dir: Option<&Path>) -> Result<PathBuf> {
    let r = unpack_report(file, dir)?;
    if let Some(e) = r.errors.first() {
        bail!("{e}");
    }
    Ok(r.dir)
}

/// Extract `file` into `dir` (default: next to the file, named without `.tar.zst` and
/// without `-partN`). All parts of a split archive (`<name>.tar.zst`, `<name>-part2.tar.zst`,
/// ...) are extracted into the same folder and split pieces are joined. Only regular files
/// and directories are extracted (links and devices are skipped), never outside `dir`.
pub fn unpack_report(file: &Path, dir: Option<&Path>) -> Result<UnpackReport> {
    if !file.is_file() {
        bail!("{} not found", file.display());
    }
    let parts = part_set(file);
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None => default_unpack_dir(&parts[0]),
    };
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut rep = UnpackReport {
        dir: dir.clone(),
        parts: parts.clone(),
        ..UnpackReport::default()
    };
    for p in &parts {
        if let Err(e) = unpack_one(p, &dir, &mut rep) {
            rep.errors.push(format!("{}: {e:#}", p.display()));
        }
    }
    join_split_pieces(&dir, &mut rep);
    Ok(rep)
}

fn unpack_one(file: &Path, dir: &Path, rep: &mut UnpackReport) -> Result<()> {
    let f = File::open(file).with_context(|| format!("opening {}", file.display()))?;
    let dec = zstd::Decoder::new(f).context("not a zstd file")?;
    let mut ar = tar::Archive::new(dec);
    ar.set_preserve_mtime(true);
    ar.set_overwrite(true);
    for entry in ar.entries().context("reading tar")? {
        let mut entry = entry.context("reading tar entry")?;
        let path = entry
            .path()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| "<invalid path>".into());
        let kind = entry.header().entry_type();
        match kind {
            tar::EntryType::Regular | tar::EntryType::Continuous | tar::EntryType::Directory => {
                if entry
                    .unpack_in(dir)
                    .with_context(|| format!("extracting {path}"))?
                {
                    if kind != tar::EntryType::Directory {
                        rep.files += 1;
                    }
                } else {
                    rep.skipped
                        .push((path, "unsafe path (would land outside the folder)".into()));
                }
            }
            other => rep
                .skipped
                .push((path, format!("not a regular file or directory ({other:?})"))),
        }
    }
    Ok(())
}

/// `<base>.tar.zst` plus `<base>-part2.tar.zst`, ... next to it, for any part given.
fn part_set(file: &Path) -> Vec<PathBuf> {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(stem) = name.strip_suffix(".tar.zst") else {
        return vec![file.to_path_buf()];
    };
    let base = strip_part_suffix(stem);
    let first = file.with_file_name(format!("{base}.tar.zst"));
    let mut v = Vec::new();
    if first.is_file() {
        v.push(first);
    }
    for n in 2u32.. {
        let p = file.with_file_name(format!("{base}-part{n}.tar.zst"));
        if !p.is_file() {
            break;
        }
        v.push(p);
    }
    if !v.iter().any(|p| p.file_name() == file.file_name()) {
        return vec![file.to_path_buf()];
    }
    v
}

fn strip_part_suffix(stem: &str) -> &str {
    if let Some(i) = stem.rfind("-part") {
        let digits = &stem[i + 5..];
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return &stem[..i];
        }
    }
    stem
}

/// Re-assemble `<file>.crashlogs-split-NNN` pieces into `<file>`.
fn join_split_pieces(dir: &Path, rep: &mut UnpackReport) {
    let mut groups: BTreeMap<PathBuf, Vec<(u32, PathBuf)>> = BTreeMap::new();
    for e in walkdir::WalkDir::new(dir).into_iter().flatten() {
        if !e.file_type().is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(i) = name.rfind(SPLIT_MARKER) {
            let num = &name[i + SPLIT_MARKER.len()..];
            if let Ok(n) = num.parse::<u32>() {
                let target = e.path().with_file_name(&name[..i]);
                groups
                    .entry(target)
                    .or_default()
                    .push((n, e.path().to_path_buf()));
            }
        }
    }
    for (target, mut pieces) in groups {
        pieces.sort();
        let rel = target
            .strip_prefix(dir)
            .unwrap_or(&target)
            .to_string_lossy()
            .replace('\\', "/");
        if pieces
            .iter()
            .enumerate()
            .any(|(i, (n, _))| *n != i as u32 + 1)
        {
            rep.errors.push(format!(
                "{rel}: some split pieces are missing (are all part files present?); pieces kept"
            ));
            continue;
        }
        let res = (|| -> io::Result<()> {
            let mut out = BufWriter::new(File::create(&target)?);
            for (_, p) in &pieces {
                io::copy(&mut File::open(p)?, &mut out)?;
            }
            let f = out.into_inner().map_err(|e| e.into_error())?;
            if let Ok(m) = fs::metadata(&pieces[0].1).and_then(|m| m.modified()) {
                let _ = f.set_modified(m);
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                for (_, p) in &pieces {
                    let _ = fs::remove_file(p);
                }
                rep.joined.push(rel);
            }
            Err(e) => rep
                .errors
                .push(format!("{rel}: joining pieces failed: {e}")),
        }
    }
}

fn default_unpack_dir(file: &Path) -> PathBuf {
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name
        .strip_suffix(".tar.zst")
        .map(strip_part_suffix)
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
pub(crate) mod tests {
    use super::*;
    use crate::model::{MANIFEST_JSON, SUMMARY_TXT};

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "crashlogs-archive-test-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    pub(crate) fn entry_names(file: &Path) -> Vec<String> {
        let dec = zstd::Decoder::new(File::open(file).unwrap()).unwrap();
        let mut ar = tar::Archive::new(dec);
        ar.entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect()
    }

    /// Incompressible bytes.
    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn round_trip_with_order() {
        let root = scratch("rt");
        let staging = root.join("staging");
        fs::create_dir_all(staging.join(r"events\raw")).unwrap();
        fs::write(staging.join("aaa.txt"), b"first alphabetically").unwrap();
        fs::write(staging.join(MANIFEST_JSON), b"{\"tool\":\"crashlogs\"}").unwrap();
        fs::write(staging.join(SUMMARY_TXT), b"summary").unwrap();
        fs::write(staging.join(model::COLLECTOR_LOG), b"log").unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(staging.join(r"events\raw\System.evtx"), &big).unwrap();
        let long = format!("{}/{}.txt", "d".repeat(80), "f".repeat(90));
        fs::create_dir_all(staging.join(long.replace('/', "\\")).parent().unwrap()).unwrap();
        fs::write(staging.join(long.replace('/', "\\")), b"long name").unwrap();

        let dest = root.join(archive_file_name("MY PC", "20260101-000000"));
        assert!(dest.ends_with("crashlogs-MY_PC-20260101-000000.tar.zst"));
        let info = create(&staging, &dest, 3).unwrap();
        assert_eq!(info.files, 6);
        assert_eq!(info.parts, vec![dest.clone()]);
        assert!(info.skipped.is_empty());
        assert!(!partial_path(&dest).exists());

        // Entry order: everything else, then SUMMARY.txt, manifest.json, collector.log last.
        let names = entry_names(&dest);
        let n = names.len();
        assert_eq!(
            names[n - 3..],
            [SUMMARY_TXT, MANIFEST_JSON, model::COLLECTOR_LOG]
        );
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

    struct FailAfter {
        left: usize,
    }

    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Err(io::Error::other("simulated bad sector"));
            }
            let n = buf.len().min(self.left).min(3);
            buf[..n].fill(b'x');
            self.left -= n;
            Ok(n)
        }
    }

    #[test]
    fn pad_reader() {
        let mut r = PadTo::new(&b"abc"[..], 5);
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"abc\0\0");
        assert!(r.error.is_none());

        // A read error mid-file: zero-filled to the declared size, error recorded.
        let mut r = PadTo::new(FailAfter { left: 4 }, 10);
        let mut v = Vec::new();
        r.read_to_end(&mut v).unwrap();
        assert_eq!(v, b"xxxx\0\0\0\0\0\0");
        assert!(r.error.as_deref().is_some_and(|e| e.contains("bad sector")));

        // ... and the tar stream around it stays valid.
        let mut tarbuf = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tarbuf);
            let mut h = header(10, 0);
            let mut pad = PadTo::new(FailAfter { left: 4 }, 10);
            b.append_data(&mut h, "bad.bin", &mut pad).unwrap();
            let mut h = header(2, 0);
            b.append_data(&mut h, "next.txt", &b"ok"[..]).unwrap();
            b.finish().unwrap();
        }
        let mut ar = tar::Archive::new(&tarbuf[..]);
        let got: Vec<(String, Vec<u8>)> = ar
            .entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let mut d = Vec::new();
                e.read_to_end(&mut d).unwrap();
                (e.path().unwrap().to_string_lossy().into_owned(), d)
            })
            .collect();
        assert_eq!(got[0].1, b"xxxx\0\0\0\0\0\0");
        assert_eq!(got[1], ("next.txt".to_string(), b"ok".to_vec()));
    }

    #[test]
    fn parts_roll_over_split_and_unpack() {
        let root = scratch("parts");
        let staging = root.join("staging");
        fs::create_dir_all(staging.join("d")).unwrap();
        let mut expect = BTreeMap::new();
        for i in 0..6u64 {
            let data = noise(100_000, i + 1);
            fs::write(staging.join(format!(r"d\f{i}.bin")), &data).unwrap();
            expect.insert(format!("d/f{i}.bin"), data);
        }
        // Bigger than a part: stored as pieces.
        let huge = noise(600_000, 99);
        fs::write(staging.join(r"d\huge.bin"), &huge).unwrap();
        expect.insert("d/huge.bin".to_string(), huge);
        fs::write(staging.join(SUMMARY_TXT), b"summary").unwrap();

        let max = 256 * 1024;
        let dest = root.join("out").join("crashlogs-T-1.tar.zst");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let opts = WriterOptions {
            level: 3,
            workers: 2,
            max_part_bytes: Some(max),
            max_total_bytes: DEFAULT_MAX_ARCHIVE_BYTES,
        };
        let info = write_list(&staging, &dest, opts, ordered_files(&staging)).unwrap();
        assert!(info.parts.len() >= 4, "{:?}", info.parts);
        assert_eq!(info.parts[0], dest);
        assert_eq!(
            info.parts[1],
            dest.with_file_name("crashlogs-T-1-part2.tar.zst")
        );
        for p in &info.parts {
            let len = fs::metadata(p).unwrap().len();
            assert!(len <= max, "{} is {len} bytes > {max}", p.display());
            // Each part is a complete tar.zst on its own.
            assert!(!entry_names(p).is_empty());
        }
        assert!(
            info.notes
                .iter()
                .any(|(r, n)| r == "d/huge.bin" && n.starts_with("split into"))
        );
        // SUMMARY.txt is the last entry of the last part.
        let last = entry_names(info.parts.last().unwrap());
        assert_eq!(last.last().map(String::as_str), Some(SUMMARY_TXT));

        // Unpacking from any part extracts all of them and joins the pieces.
        let rep = unpack_report(&info.parts[2], None).unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(rep.dir, root.join("out").join("crashlogs-T-1"));
        assert_eq!(rep.parts, info.parts);
        assert_eq!(rep.joined, vec!["d/huge.bin".to_string()]);
        for (rel, data) in &expect {
            assert_eq!(
                &fs::read(rep.dir.join(rel.replace('/', "\\"))).unwrap(),
                data,
                "{rel}"
            );
        }
        assert!(
            !walkdir::WalkDir::new(&rep.dir)
                .into_iter()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(SPLIT_MARKER))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unpack_skips_links_and_escapes() {
        let root = scratch("links");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("evil.tar.zst");
        {
            let enc = zstd::Encoder::new(File::create(&file).unwrap(), 3)
                .unwrap()
                .auto_finish();
            let mut b = tar::Builder::new(enc);
            let mut h = header(2, 0);
            b.append_data(&mut h, "ok.txt", &b"ok"[..]).unwrap();
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, "link.txt", "C:\\Windows\\win.ini")
                .unwrap();
            // A raw "../escape.txt" name (bypassing the builder's own checks).
            let mut h = header(3, 0);
            let name = b"../escape.txt";
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            h.set_cksum();
            b.append(&h, &b"bad"[..]).unwrap();
            b.into_inner().unwrap();
        }
        let out = root.join("x");
        let rep = unpack_report(&file, Some(&out)).unwrap();
        assert_eq!(rep.files, 1);
        assert!(out.join("ok.txt").is_file());
        assert!(!out.join("link.txt").exists());
        assert!(!root.join("escape.txt").exists());
        assert_eq!(rep.skipped.len(), 2, "{:?}", rep.skipped);
        assert!(
            rep.skipped
                .iter()
                .any(|(p, why)| p == "link.txt" && why.contains("Symlink"))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn size_cap_and_minimal() {
        let root = scratch("cap");
        let staging = root.join("staging");
        fs::create_dir_all(staging.join("big")).unwrap();
        fs::write(staging.join(r"big\a.bin"), noise(200_000, 3)).unwrap();
        fs::write(staging.join("small.json"), b"{}").unwrap();
        fs::write(staging.join(SUMMARY_TXT), b"s").unwrap();
        let dest = root.join("c.tar.zst");
        let opts = WriterOptions {
            level: 3,
            workers: 1,
            max_part_bytes: None,
            max_total_bytes: 100_000,
        };
        let info = write_list(&staging, &dest, opts, ordered_files(&staging)).unwrap();
        assert!(
            info.skipped
                .iter()
                .any(|(r, why)| r == "big/a.bin" && why.contains("cap"))
        );
        assert_eq!(entry_names(&dest), ["small.json", SUMMARY_TXT]);

        let min = root.join("c-minimal.tar.zst");
        let info = create_minimal(&staging, &min, 3).unwrap();
        assert_eq!(info.files, 2);
        assert_eq!(entry_names(&min), ["small.json", SUMMARY_TXT]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn write_error_aborts() {
        let root = scratch("werr");
        let staging = root.join("staging");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("a.txt"), b"a").unwrap();
        let dest = root.join("w.tar.zst");
        let w = ArchiveWriter::spawn(&staging, &dest, WriterOptions::default(), None).unwrap();
        // Simulate the volume going away: the open part can no longer be renamed into place
        // because its target is a directory.
        fs::create_dir_all(&dest).unwrap();
        w.send(Batch {
            label: "x".into(),
            files: vec![BatchFile {
                rel: "a.txt".into(),
                delete: true,
            }],
            ignore_cap: false,
        });
        let err = w.finish().unwrap_err();
        assert!(!err.error.is_empty());
        assert!(err.status.skipped.is_empty(), "write errors are not skips");
        assert!(!partial_path(&dest).exists());
        let _ = fs::remove_dir_all(&root);
    }
}
