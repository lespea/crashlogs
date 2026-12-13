//! Event logs → `events/` (see `model::EVENTS_RAW_DIR`, `KEY_EVENTS_JSONL`, `KEY_EVENTS_TXT`).
//!
//! Two collectors so the runner can run them in parallel:
//! - **"Event logs (raw)"**: live → `EvtExportLog` of every channel in [`EXPORT_CHANNELS`]
//!   limited with `ctx.since.xpath()` (Security only with `--include-security`; missing channels
//!   are a note, access denied a warning); offline → verbatim copy of the channel's `.evtx`
//!   from `<target>\Windows\System32\winevt\Logs` (files over [`MAX_RAW_EVTX_BYTES`] are
//!   skipped with a warning; the key events are still read from the original).
//! - **"Key events"**: live → `EvtQuery` (time window + key EventIDs) / `EvtRender` /
//!   `EvtFormatMessage`, filtered with `model::is_key_event`; offline → the `evtx` crate on the
//!   target's `.evtx` files (no message text), on a thread with a [`PARSER_STACK_BYTES`]
//!   stack. Both write `key_events.jsonl` and `key_events.txt`, sorted by time, at most
//!   [`MAX_PER_KEY`] newest events per (provider, event id).
//!
//! Robustness:
//! - Every `EVT_HANDLE` lives in an [`EvtHandle`] (closed on drop).
//! - Nothing here panics on bad input: unparsable records are counted and skipped, and the
//!   per-event work (render / XML parse / convert) runs under `catch_unwind` ([`Isolation`]),
//!   so even a bug triggered by one odd event only skips that event.
//! - String cutting is char-boundary safe ([`char_prefix`], [`floor_char_boundary`]).
//! - Both collectors stop at a soft deadline [`SOFT_DEADLINE_MARGIN`] before their budget
//!   ([`Stopper`]) and still write what they have, noted as [`PARTIAL_NOTE`].

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use jiff::Timestamp;
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_TYPE_MASK, EvtClose, EvtCreateRenderContext, EvtExportLog,
    EvtExportLogChannelPath, EvtFormatMessage, EvtFormatMessageEvent, EvtNext,
    EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderContextSystem, EvtRenderEventValues, EvtRenderEventXml, EvtSystemComputer,
    EvtSystemEventID, EvtSystemEventRecordId, EvtSystemLevel, EvtSystemProviderName,
    EvtSystemTimeCreated, EvtVarTypeByte, EvtVarTypeFileTime, EvtVarTypeString, EvtVarTypeUInt16,
    EvtVarTypeUInt64,
};
use windows::core::{HSTRING, PCWSTR};

use crate::ctx::{CopyLimits, Ctx, MB, Since, open_shared};
use crate::model::{
    EVENTS_RAW_DIR, KEY_EVENT_FILTERS, KEY_EVENTS_JSONL, KEY_EVENTS_TXT, KeyEvent, evtx_file_name,
    is_key_event, key_event_filters_for,
};
use crate::runner::{Collector, CollectorReport};

/// Channels exported raw (PLAN.md "Event channels exported"), Security excluded.
pub const EXPORT_CHANNELS: &[&str] = &[
    "System",
    "Application",
    "Setup",
    "Microsoft-Windows-Kernel-Power/Thermal-Operational",
    "Microsoft-Windows-Kernel-WHEA/Operational",
    "Microsoft-Windows-Kernel-WHEA/Errors",
    "Microsoft-Windows-Kernel-Boot/Operational",
    "Microsoft-Windows-Kernel-PnP/Configuration",
    "Microsoft-Windows-Diagnostics-Performance/Operational",
    "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
    "Microsoft-Windows-Ntfs/Operational",
    "Microsoft-Windows-StorPort/Operational",
    "Microsoft-Windows-Resource-Exhaustion-Detector/Operational",
    "Microsoft-Windows-WER-Diag/Operational",
    "Microsoft-Windows-WindowsUpdateClient/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-MemoryDiagnostics-Results/Debug",
];

/// Only with `--include-security`.
const SECURITY_CHANNEL: &str = "Security";

/// At most this many (newest) events per (provider, event id) in key_events.*.
pub const MAX_PER_KEY: usize = 2000;

/// Longest value kept in `KeyEvent::data` (WHEA RawData etc. can be long; the raw .evtx has it all).
const MAX_DATA_VALUE_CHARS: usize = 8192;

/// Message / data summary length in key_events.txt.
const TIMELINE_TEXT_CHARS: usize = 200;

/// The collectors stop this long before their runner budget, so that what they gathered is
/// still written before the runner gives up on them (a timed-out collector writes nothing).
pub const SOFT_DEADLINE_MARGIN: Duration = Duration::from_secs(20);

/// Note added when a collector stopped at its soft deadline (its output is incomplete).
pub const PARTIAL_NOTE: &str = "partial: stopped at soft deadline";

/// Offline raw `.evtx` copies larger than this are skipped (not truncated: a cut .evtx is
/// often unreadable, and a circular log's newest records can be anywhere in the file).
pub const MAX_RAW_EVTX_BYTES: u64 = 1024 * MB;

/// Stack of the offline parser thread. A corrupt .evtx could make the `evtx` crate recurse
/// deeply; a stack overflow cannot be caught and would kill the whole process. Only reserved
/// address space: pages are committed as they are used.
pub const PARSER_STACK_BYTES: usize = 256 * 1024 * 1024;

/// Longest XML entity we decode (`&#x10FFFF;` is 10 bytes).
const MAX_ENTITY_BYTES: usize = 12;

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(RawEventLogs), Box::new(KeyEvents)]
}

/// Channels to export/copy for this run.
fn raw_channels(ctx: &Ctx) -> Vec<&'static str> {
    let mut v = EXPORT_CHANNELS.to_vec();
    if ctx.flags.include_security {
        v.push(SECURITY_CHANNEL);
    }
    v
}

/// Distinct channels of `KEY_EVENT_FILTERS`, in table order.
fn key_event_channels() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for f in KEY_EVENT_FILTERS {
        if !v.iter().any(|c| c.eq_ignore_ascii_case(f.channel)) {
            v.push(f.channel);
        }
    }
    v
}

// =============================================================================================
// Stopping early, panic isolation, big-stack thread
// =============================================================================================

/// When a collector should stop early: `budget - SOFT_DEADLINE_MARGIN` from now (at least
/// half the budget for tiny budgets). `None` if that is not representable.
fn soft_deadline(budget: Duration) -> Option<Instant> {
    let lead = budget.saturating_sub(SOFT_DEADLINE_MARGIN).max(budget / 2);
    Instant::now().checked_add(lead)
}

/// Tells long loops to stop: the run is being cancelled, or the soft deadline passed (that
/// is remembered, see [`Stopper::deadline_hit`]). `Sync`, so it can be shared with the parser
/// thread.
pub(crate) struct Stopper {
    ctx: Option<Ctx>,
    deadline: Option<Instant>,
    deadline_hit: AtomicBool,
}

impl Stopper {
    fn new(ctx: &Ctx, deadline: Option<Instant>) -> Stopper {
        Stopper {
            ctx: Some(ctx.clone()),
            deadline,
            deadline_hit: AtomicBool::new(false),
        }
    }

    /// Never stops.
    #[cfg(test)]
    pub(crate) fn never() -> Stopper {
        Stopper {
            ctx: None,
            deadline: None,
            deadline_hit: AtomicBool::new(false),
        }
    }

    fn should_stop(&self) -> bool {
        if self.ctx.as_ref().is_some_and(Ctx::is_cancelled) {
            return true;
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.deadline_hit.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// True once `should_stop` returned true because of the deadline.
    fn deadline_hit(&self) -> bool {
        self.deadline_hit.load(Ordering::Relaxed)
    }

    /// Warn that the rest of the work (`rest`, e.g. "3 channels not exported") was skipped.
    fn report(&self, r: &mut CollectorReport, rest: &str) {
        if self.deadline_hit() {
            r.warn(format!("soft deadline reached: {rest}"));
        } else {
            r.warn(format!("run is shutting down: {rest}"));
        }
    }
}

/// Runs per-event work under `catch_unwind`: a panic skips that one item and is counted.
#[derive(Debug, Default)]
pub(crate) struct Isolation {
    /// Items whose processing panicked.
    pub panics: u64,
    /// Message of the first panic.
    pub first: Option<String>,
}

impl Isolation {
    /// `f()`, or `None` if it panicked.
    fn run<T>(&mut self, f: impl FnOnce() -> T) -> Option<T> {
        match panic::catch_unwind(AssertUnwindSafe(f)) {
            Ok(v) => Some(v),
            Err(payload) => {
                self.panics += 1;
                if self.first.is_none() {
                    self.first = Some(panic_text(payload.as_ref()));
                }
                None
            }
        }
    }

    /// Note (and log) how many items were skipped because their processing panicked.
    fn report(&self, ctx: &Ctx, r: &mut CollectorReport, what: &str) {
        if self.panics == 0 {
            return;
        }
        let first = self.first.as_deref().unwrap_or("?");
        ctx.log(format!(
            "{} {what} skipped: processing panicked (first: {first})",
            self.panics
        ));
        r.note(format!(
            "{} bad {what} skipped (processing failed internally; first error: {})",
            self.panics,
            shorten(first, 160)
        ));
    }
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".into())
}

/// Run `f` on a scoped thread with a [`PARSER_STACK_BYTES`] stack. `None` if the thread could
/// not be started (the caller then runs `f`'s work inline). A panic in `f` is re-raised here.
fn with_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Option<T> {
    let joined = thread::scope(|s| {
        // "collector:" prefix: the runner's panic hook treats it as a collector thread.
        thread::Builder::new()
            .name(format!(
                "{}Key events (evtx parser)",
                crate::runner::THREAD_PREFIX
            ))
            .stack_size(PARSER_STACK_BYTES)
            .spawn_scoped(s, f)
            .ok()
            .map(|h| h.join())
    })?;
    match joined {
        Ok(v) => Some(v),
        Err(payload) => panic::resume_unwind(payload),
    }
}

// =============================================================================================
// Collector 1: raw .evtx
// =============================================================================================

struct RawEventLogs;

impl Collector for RawEventLogs {
    fn name(&self) -> &'static str {
        "Event logs (raw)"
    }
    /// Rough typical run time; the runner starts the longest first.
    fn expected(&self) -> Duration {
        Duration::from_secs(15)
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(600)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        Ok(run_raw(
            ctx,
            &Stopper::new(ctx, soft_deadline(self.budget())),
        ))
    }
}

/// The raw collector with an injectable stop condition.
fn run_raw(ctx: &Ctx, stop: &Stopper) -> CollectorReport {
    let mut r = CollectorReport::default();
    if ctx.target.is_offline() {
        copy_raw_offline(ctx, &mut r, stop);
    } else {
        export_raw_live(ctx, &mut r, stop);
    }
    if !ctx.flags.include_security {
        r.note("Security log not collected (use --include-security)");
    }
    if stop.deadline_hit() {
        r.note(PARTIAL_NOTE);
    }
    r
}

/// Live: `EvtExportLog` each channel into `events/raw/`.
fn export_raw_live(ctx: &Ctx, r: &mut CollectorReport, stop: &Stopper) {
    let query = ctx.since.xpath();
    let channels = raw_channels(ctx);
    let mut exported = 0usize;
    let mut bytes = 0u64;
    let mut missing = Vec::new();
    let mut denied = Vec::new();
    for (i, ch) in channels.iter().enumerate() {
        if stop.should_stop() {
            stop.report(
                r,
                &format!(
                    "{} not exported: {}",
                    plural(channels.len() - i, "channel"),
                    channels[i..].join(", ")
                ),
            );
            break;
        }
        let rel = format!("{EVENTS_RAW_DIR}/{}", evtx_file_name(ch));
        let dst = match ctx.path(&rel) {
            Ok(p) => p,
            Err(e) => {
                r.warn(format!("{ch}: {e:#}"));
                continue;
            }
        };
        let t = Instant::now();
        match export_channel(ch, &query, &dst) {
            Ok(()) => {
                let len = fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
                ctx.log(format!(
                    "exported {ch} -> {rel} ({len} bytes, {:.1}s)",
                    t.elapsed().as_secs_f64()
                ));
                exported += 1;
                bytes += len;
            }
            Err(e) => {
                let _ = fs::remove_file(&dst);
                ctx.log(format!("export {ch} failed: {e}"));
                match e.kind() {
                    EvtErrKind::NotFound => missing.push(*ch),
                    EvtErrKind::AccessDenied => denied.push(*ch),
                    EvtErrKind::ServiceUnavailable => {
                        r.warn(format!(
                            "event log service not available ({e}); no channels exported"
                        ));
                        break;
                    }
                    EvtErrKind::Other => r.warn(format!("{ch}: export failed: {e}")),
                }
            }
        }
    }
    report_denied(r, "exporting", "channel", &denied, None);
    if !missing.is_empty() {
        r.note(format!(
            "skipped {} not present on this system: {}",
            plural(missing.len(), "channel"),
            missing.join(", ")
        ));
    }
    r.note(format!(
        "exported {exported} of {} channels ({:.1} MB), last {} days",
        channels.len(),
        bytes as f64 / MB as f64,
        ctx.days
    ));
}

/// Offline: copy `<windows>\System32\winevt\Logs\<channel>.evtx` into `events/raw/`.
///
/// Files over [`MAX_RAW_EVTX_BYTES`] are skipped rather than cut: an .evtx is a circular
/// buffer of 64 KiB chunks behind a file header, so a tail copy loses the header (unreadable
/// for normal tools) and a head copy keeps an arbitrary part of the ring, not the newest
/// events. The key-events collector parses the original in place, so the important events
/// of a skipped log are still collected.
fn copy_raw_offline(ctx: &Ctx, r: &mut CollectorReport, stop: &Stopper) {
    let dir = offline_logs_dir(ctx);
    if let Err(e) = fs::metadata(&dir) {
        r.warn(format!(
            "cannot read {}: {}",
            dir.display(),
            describe_io(&e)
        ));
        return;
    }
    let channels = raw_channels(ctx);
    let mut copied = 0usize;
    let mut bytes = 0u64;
    let mut missing = Vec::new();
    let mut denied = Vec::new();
    let mut oversized = Vec::new();
    for (i, ch) in channels.iter().enumerate() {
        if stop.should_stop() {
            stop.report(
                r,
                &format!(
                    "{} not copied: {}",
                    plural(channels.len() - i, "log"),
                    channels[i..].join(", ")
                ),
            );
            break;
        }
        let name = evtx_file_name(ch);
        let src = dir.join(&name);
        match fs::metadata(&src) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(*ch);
                continue;
            }
            Ok(m) if m.len() > MAX_RAW_EVTX_BYTES => {
                ctx.log(format!(
                    "skipped {} ({} bytes > {MAX_RAW_EVTX_BYTES})",
                    src.display(),
                    m.len()
                ));
                oversized.push(format!(
                    "{ch} ({:.1} GB)",
                    m.len() as f64 / (1024 * MB) as f64
                ));
                continue;
            }
            _ => {}
        }
        // head(): only matters if the file grew past the cap since the check above; the
        // head keeps the file header, so the copy stays parsable.
        match ctx.copy_capped(
            &src,
            &format!("{EVENTS_RAW_DIR}/{name}"),
            CopyLimits::head(MAX_RAW_EVTX_BYTES),
        ) {
            Ok(c) => {
                copied += 1;
                bytes += c.copied_bytes;
            }
            Err(e) => {
                if is_access_denied(&e) {
                    denied.push(*ch);
                } else {
                    r.warn(format!("{ch}: copy failed: {e:#}"));
                }
            }
        }
    }
    report_denied(r, "copying", "log", &denied, Some(&dir));
    if !oversized.is_empty() {
        r.warn(format!(
            "not copied, over the {} GB cap (key events are still read from the original): {}",
            MAX_RAW_EVTX_BYTES / (1024 * MB),
            oversized.join(", ")
        ));
    }
    if !missing.is_empty() {
        r.note(format!(
            "skipped {} not present on the target: {}",
            plural(missing.len(), "log"),
            missing.join(", ")
        ));
    }
    r.note(format!(
        "copied {copied} of {} logs ({:.1} MB) from {} (whole files, not limited to --days; \
         files over 1 GB skipped)",
        channels.len(),
        bytes as f64 / MB as f64,
        dir.display()
    ));
}

fn offline_logs_dir(ctx: &Ctx) -> PathBuf {
    ctx.target.system32().join(r"winevt\Logs")
}

/// `EvtExportLog(channel, query) → dst`. `dst` is made absolute and must not exist yet (a
/// stale file is removed first).
pub(crate) fn export_channel(channel: &str, query: &str, dst: &Path) -> Result<(), EvtError> {
    let dst = std::path::absolute(dst).unwrap_or_else(|_| dst.to_path_buf());
    if dst.exists() {
        let _ = fs::remove_file(&dst);
    }
    // SAFETY: all string arguments are NUL-terminated HSTRINGs that outlive the call.
    unsafe {
        EvtExportLog(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(query),
            &HSTRING::from(dst.as_path()),
            EvtExportLogChannelPath.0,
        )
    }
    .map_err(EvtError::from)
}

// =============================================================================================
// Collector 2: key events
// =============================================================================================

struct KeyEvents;

impl Collector for KeyEvents {
    fn name(&self) -> &'static str {
        "Key events"
    }
    /// Rough typical run time; the runner starts the longest first.
    fn expected(&self) -> Duration {
        Duration::from_secs(12)
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        run_key_events(ctx, &Stopper::new(ctx, soft_deadline(self.budget())))
    }
}

/// The key-events collector with an injectable stop condition.
fn run_key_events(ctx: &Ctx, stop: &Stopper) -> Result<CollectorReport> {
    let mut r = CollectorReport::default();
    let collected = if ctx.target.is_offline() {
        // Big stack: see PARSER_STACK_BYTES.
        match with_big_stack(|| key_events_offline(ctx, &mut r, stop)) {
            Some(c) => c,
            None => {
                ctx.log("could not start the parser thread; parsing on the collector thread");
                key_events_offline(ctx, &mut r, stop)
            }
        }
    } else {
        key_events_live(ctx, &mut r, stop)
    };
    let partial = stop.deadline_hit();
    let events = match collected {
        Some(events) => events,
        // Stopped before any channel was done: still write the (empty) files.
        None if partial => Vec::new(),
        None => {
            r.warn("no channel could be read: key_events.* not written");
            return Ok(r);
        }
    };
    let (mut events, dropped) = cap_newest(events, MAX_PER_KEY);
    for ((provider, id), n) in &dropped {
        r.note(format!(
            "{provider}/{id}: kept the newest {MAX_PER_KEY}, dropped {n} older"
        ));
    }
    sort_events(&mut events);
    write_key_events(ctx, &events)?;
    r.note(format!("{} key events written", events.len()));
    if partial {
        r.note(PARTIAL_NOTE);
    }
    Ok(r)
}

/// Write `key_events.jsonl` and `key_events.txt` (events already sorted).
fn write_key_events(ctx: &Ctx, events: &[KeyEvent]) -> Result<()> {
    let mut jsonl = String::new();
    for e in events {
        jsonl.push_str(&serde_json::to_string(e).context("serializing key event")?);
        jsonl.push('\n');
    }
    ctx.write_text(KEY_EVENTS_JSONL, &jsonl)?;
    ctx.write_text(KEY_EVENTS_TXT, &timeline(events))?;
    Ok(())
}

/// Sort by time, then channel and record id (stable, deterministic output).
fn sort_events(events: &mut [KeyEvent]) {
    events.sort_by(|a, b| {
        (&a.time, &a.channel, a.record_id).cmp(&(&b.time, &b.channel, b.record_id))
    });
}

/// Keep only the `cap` newest events per (provider, event_id). Returns the kept events and
/// how many were dropped per key (provider as first seen).
fn cap_newest(
    events: Vec<KeyEvent>,
    cap: usize,
) -> (Vec<KeyEvent>, BTreeMap<(String, u32), usize>) {
    let mut groups: HashMap<(String, u32), Vec<KeyEvent>> = HashMap::new();
    for e in events {
        groups
            .entry((e.provider.to_ascii_lowercase(), e.event_id))
            .or_default()
            .push(e);
    }
    let mut kept = Vec::new();
    let mut dropped = BTreeMap::new();
    for (_, mut g) in groups {
        if g.len() > cap {
            g.sort_by(|a, b| (&b.time, b.record_id).cmp(&(&a.time, a.record_id)));
            let n = g.len() - cap;
            dropped.insert((g[0].provider.clone(), g[0].event_id), n);
            g.truncate(cap);
        }
        kept.extend(g);
    }
    (kept, dropped)
}

/// One line per event: `time  level  provider/id  message (or key=value data)`.
fn timeline(events: &[KeyEvent]) -> String {
    let mut s = String::new();
    for e in events {
        s.push_str(&timeline_line(e));
        s.push('\n');
    }
    s
}

fn timeline_line(e: &KeyEvent) -> String {
    let text = if e.message.trim().is_empty() {
        e.data
            .iter()
            .map(|(k, v)| format!("{k}={}", v.trim()))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        e.message.clone()
    };
    let text = shorten(&collapse_ws(&text), TIMELINE_TEXT_CHARS);
    let time = if e.time.is_empty() { "?" } else { &e.time };
    format!(
        "{time:<24}  {:<11}  {}/{}  {text}",
        e.level, e.provider, e.event_id
    )
    .trim_end()
    .to_string()
}

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// First `max` chars, with `...` if cut.
fn shorten(s: &str, max: usize) -> String {
    match char_prefix(s, max) {
        Some(head) => format!("{head}..."),
        None => s.to_string(),
    }
}

/// The first `max` chars of `s` (never splits a char), or `None` if `s` has at most `max`.
fn char_prefix(s: &str, max: usize) -> Option<&str> {
    let (i, _) = s.char_indices().nth(max)?;
    // `i` comes from char_indices, so it is a boundary; `get` keeps this panic-free anyway.
    Some(s.get(..i).unwrap_or(s))
}

/// Largest char boundary `<= i` (`s.len()` if `i` is past the end).
fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    (0..=i).rev().find(|&j| s.is_char_boundary(j)).unwrap_or(0)
}

/// `Critical`, `Error`, ...; 0 (LogAlways) is shown as Information like Event Viewer does.
fn level_name(level: u8) -> String {
    match level {
        0 | 4 => "Information".into(),
        1 => "Critical".into(),
        2 => "Error".into(),
        3 => "Warning".into(),
        5 => "Verbose".into(),
        n => n.to_string(),
    }
}

/// RFC3339 UTC with milliseconds: `2026-12-01T08:15:30.123Z`.
fn format_time(t: Timestamp) -> String {
    use std::fmt::Write as _;
    // `write!` instead of `to_string()`: a formatting error must not panic.
    let mut s = String::new();
    if write!(s, "{}", t.strftime("%Y-%m-%dT%H:%M:%S%.3fZ")).is_err() {
        return t.to_string();
    }
    s
}

/// FILETIME (100 ns since 1601) → Timestamp.
fn filetime_to_timestamp(ft: u64) -> Option<Timestamp> {
    const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;
    let ns = (i128::from(ft) - EPOCH_DIFF_100NS) * 100;
    Timestamp::from_nanosecond(ns).ok()
}

/// One short warning (it is what the progress line shows) plus a note listing the channels.
fn report_denied(
    r: &mut CollectorReport,
    verb: &str,
    what: &str,
    denied: &[&str],
    dir: Option<&Path>,
) {
    if denied.is_empty() {
        return;
    }
    let from = dir
        .map(|d| format!(" from {}", d.display()))
        .unwrap_or_default();
    r.warn(format!(
        "access denied {verb} {}{from} (needs admin)",
        plural(denied.len(), what)
    ));
    r.note(format!("access denied: {}", denied.join(", ")));
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

// ---------------------------------------------------------------------------------------------
// Key events, live
// ---------------------------------------------------------------------------------------------

/// XPath clauses selecting the key events of one channel: `EventID=N` for every listed id and
/// `Provider[@Name='X']` for providers whose every id counts. Provider is re-checked in code.
fn key_event_clauses(channel: &str) -> Vec<String> {
    let mut ids = BTreeSet::new();
    let mut providers = BTreeSet::new();
    for f in key_event_filters_for(channel) {
        if f.event_ids.is_empty() {
            providers.insert(f.provider);
        } else {
            ids.extend(f.event_ids.iter().copied());
        }
    }
    ids.into_iter()
        .map(|i| format!("EventID={i}"))
        .chain(
            providers
                .into_iter()
                .map(|p| format!("Provider[@Name='{p}']")),
        )
        .collect()
}

/// `*[System[(c1 or c2 ...) and TimeCreated[timediff(@SystemTime) <= MS]]]`.
fn key_event_query(since: &Since, clauses: &[String]) -> String {
    format!(
        "*[System[({}) and {}]]",
        clauses.join(" or "),
        since.time_condition()
    )
}

#[derive(Default)]
struct LiveStats {
    seen: u64,
    rendered: u64,
    render_errors: u64,
    capped: u64,
    /// Events whose processing panicked (skipped).
    isolation: Isolation,
}

/// `None` if no channel could be queried at all.
fn key_events_live(ctx: &Ctx, r: &mut CollectorReport, stop: &Stopper) -> Option<Vec<KeyEvent>> {
    let render_ctx = match create_system_render_context() {
        Ok(h) => h,
        Err(e) => {
            r.warn(format!("EvtCreateRenderContext failed: {e}"));
            return None;
        }
    };
    let mut publishers = PublisherCache::default();
    let mut out = Vec::new();
    let mut stats = LiveStats::default();
    let mut ok_channels = 0usize;
    let mut missing = Vec::new();
    let channels = key_event_channels();
    for (i, ch) in channels.iter().copied().enumerate() {
        if stop.should_stop() {
            stop.report(
                r,
                &format!(
                    "{} not queried: {}",
                    plural(channels.len() - i, "channel"),
                    channels[i..].join(", ")
                ),
            );
            break;
        }
        let t = Instant::now();
        let before = out.len();
        let res = query_channel_key_events(
            ctx,
            ch,
            &render_ctx,
            &mut publishers,
            &mut stats,
            &mut out,
            stop,
        );
        if stop.deadline_hit() {
            r.warn(format!(
                "soft deadline reached while reading {ch}: only its newest events were read"
            ));
        }
        match res {
            Ok(()) => {
                ok_channels += 1;
                ctx.log(format!(
                    "{ch}: {} key events in {:.1}s",
                    out.len() - before,
                    t.elapsed().as_secs_f64()
                ));
            }
            Err(e) => {
                ctx.log(format!("{ch}: query failed: {e}"));
                match e.kind() {
                    EvtErrKind::NotFound => missing.push(ch),
                    EvtErrKind::AccessDenied => r.warn(format!("{ch}: access denied")),
                    EvtErrKind::ServiceUnavailable => {
                        r.warn(format!("event log service not available ({e})"));
                        break;
                    }
                    EvtErrKind::Other => r.warn(format!("{ch}: query failed: {e}")),
                }
            }
        }
    }
    if !missing.is_empty() {
        r.note(format!(
            "skipped {} not present on this system: {}",
            plural(missing.len(), "channel"),
            missing.join(", ")
        ));
    }
    if stats.render_errors > 0 {
        r.note(format!(
            "{} events could not be rendered",
            stats.render_errors
        ));
    }
    stats.isolation.report(ctx, r, "events");
    r.note(format!(
        "queried {ok_channels} channels: {} candidate events, {} key events rendered, {} \
         publishers without message metadata",
        stats.seen,
        stats.rendered,
        publishers.missing()
    ));
    if stats.capped > 0 {
        ctx.log(format!(
            "{} events skipped by the per-key cap",
            stats.capped
        ));
    }
    (ok_channels > 0).then_some(out)
}

/// Per-channel state of the live query.
struct LiveChannel<'a> {
    channel: &'a str,
    since: &'a Since,
    render_ctx: &'a EvtHandle,
    /// Record ids already taken (the query may be split into groups that overlap).
    seen_records: HashSet<u64>,
    /// Events taken per (lower-case provider, id), for the `MAX_PER_KEY` cap.
    per_key: HashMap<(String, u32), usize>,
    bufs: RenderBuffers,
}

/// Query one channel newest-first and append its key events to `out`. Per (provider, id)
/// only the `MAX_PER_KEY` newest are rendered. Stops quietly (`Ok`) when `stop` says so.
fn query_channel_key_events(
    ctx: &Ctx,
    channel: &str,
    render_ctx: &EvtHandle,
    publishers: &mut PublisherCache,
    stats: &mut LiveStats,
    out: &mut Vec<KeyEvent>,
    stop: &Stopper,
) -> Result<(), EvtError> {
    let clauses = key_event_clauses(channel);
    if clauses.is_empty() {
        return Ok(());
    }
    // One query with every clause; if the XPath is rejected (too complex), smaller groups.
    let mut groups: Vec<Vec<String>> = vec![clauses.clone()];
    let mut st = LiveChannel {
        channel,
        since: &ctx.since,
        render_ctx,
        seen_records: HashSet::new(),
        per_key: HashMap::new(),
        bufs: RenderBuffers::default(),
    };
    let mut gi = 0;
    while gi < groups.len() {
        let xpath = key_event_query(&ctx.since, &groups[gi]);
        let query = match evt_query(channel, &xpath) {
            Ok(q) => q,
            Err(e) if e.code == ERROR_EVT_INVALID_QUERY && groups.len() == 1 => {
                ctx.log(format!(
                    "{channel}: query rejected ({e}), retrying in smaller groups"
                ));
                groups = clauses.chunks(6).map(<[String]>::to_vec).collect();
                gi = 0;
                continue;
            }
            Err(e) => return Err(e),
        };
        gi += 1;
        let mut handles = [0isize; 64];
        loop {
            if stop.should_stop() {
                return Ok(());
            }
            let mut returned = 0u32;
            // SAFETY: `handles` is a valid output array; `returned` a valid out-pointer.
            let res = unsafe { EvtNext(query.0, &mut handles, 10_000, 0, &mut returned) };
            if let Err(e) = res {
                let e = EvtError::from(e);
                if e.code == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(e);
            }
            // Take ownership of every returned handle first, so all are closed on any path.
            let batch: Vec<EvtHandle> = handles[..(returned as usize).min(handles.len())]
                .iter()
                .map(|&h| EvtHandle(EVT_HANDLE(h)))
                .collect();
            for ev in &batch {
                if stop.should_stop() {
                    // `batch` is dropped on return: every handle gets closed.
                    return Ok(());
                }
                stats.seen += 1;
                // One odd event must not take the whole collector down: isolate it.
                let mut isolation = std::mem::take(&mut stats.isolation);
                isolation.run(|| handle_live_event(&mut st, ev, publishers, stats, out));
                stats.isolation = isolation;
            }
        }
    }
    Ok(())
}

/// Render one queried event and append it to `out` if it is a key event in the window.
fn handle_live_event(
    st: &mut LiveChannel<'_>,
    ev: &EvtHandle,
    publishers: &mut PublisherCache,
    stats: &mut LiveStats,
    out: &mut Vec<KeyEvent>,
) {
    let sys = match render_system(st.render_ctx, ev, &mut st.bufs.values) {
        Ok(s) => s,
        Err(_) => {
            stats.render_errors += 1;
            return;
        }
    };
    if !is_key_event(st.channel, &sys.provider, sys.event_id) {
        return;
    }
    if !st.seen_records.insert(sys.record_id) {
        return;
    }
    if let Some(t) = sys.time
        && !st.since.contains(t)
    {
        return;
    }
    let n = st
        .per_key
        .entry((sys.provider.to_ascii_lowercase(), sys.event_id))
        .or_default();
    *n += 1;
    if *n > MAX_PER_KEY {
        // Newest first: everything past the cap is older than what we kept.
        stats.capped += 1;
        out.push(KeyEvent {
            provider: sys.provider,
            event_id: sys.event_id,
            // Placeholder (no time ⇒ sorts oldest); cap_newest drops it and
            // reports the count. Cheap: nothing else is rendered.
            time: String::new(),
            channel: st.channel.to_string(),
            record_id: sys.record_id,
            ..KeyEvent::default()
        });
        return;
    }
    let (data, computer_xml) = match render_xml(ev, &mut st.bufs.xml) {
        Ok(xml) => match parse_event_xml(&xml) {
            Ok(p) => (p.data, p.computer),
            Err(_) => {
                stats.render_errors += 1;
                (BTreeMap::new(), String::new())
            }
        },
        Err(_) => {
            stats.render_errors += 1;
            (BTreeMap::new(), String::new())
        }
    };
    let message = publishers.format(&sys.provider, ev, &mut st.bufs.message);
    stats.rendered += 1;
    out.push(KeyEvent {
        time: sys.time.map(format_time).unwrap_or_default(),
        channel: st.channel.to_string(),
        level: level_name(sys.level),
        record_id: sys.record_id,
        computer: if sys.computer.is_empty() {
            computer_xml
        } else {
            sys.computer
        },
        message,
        data,
        provider: sys.provider,
        event_id: sys.event_id,
    });
}

#[derive(Default)]
struct RenderBuffers {
    values: Vec<u64>,
    xml: Vec<u16>,
    message: Vec<u16>,
}

/// System properties of an event.
#[derive(Debug, Default)]
struct SystemProps {
    provider: String,
    event_id: u32,
    level: u8,
    time: Option<Timestamp>,
    record_id: u64,
    computer: String,
}

fn create_system_render_context() -> Result<EvtHandle, EvtError> {
    // SAFETY: no value paths; plain flags.
    unsafe { EvtCreateRenderContext(None, EvtRenderContextSystem.0) }
        .map(EvtHandle)
        .map_err(EvtError::from)
}

fn evt_query(channel: &str, xpath: &str) -> Result<EvtHandle, EvtError> {
    // SAFETY: HSTRINGs outlive the call.
    unsafe {
        EvtQuery(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(xpath),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map(EvtHandle)
    .map_err(EvtError::from)
}

/// `EvtRender` with the system render context; reads the properties we need.
fn render_system(
    render_ctx: &EvtHandle,
    ev: &EvtHandle,
    buf: &mut Vec<u64>,
) -> Result<SystemProps, EvtError> {
    if buf.is_empty() {
        buf.resize(1024, 0);
    }
    let mut count = 0u32;
    for _ in 0..3 {
        let mut used = 0u32;
        let size = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        // SAFETY: `buf` is a writable, 8-byte aligned buffer of `size` bytes.
        let res = unsafe {
            EvtRender(
                Some(render_ctx.0),
                ev.0,
                EvtRenderEventValues.0,
                size,
                Some(buf.as_mut_ptr().cast()),
                &mut used,
                &mut count,
            )
        };
        match res {
            Ok(()) => {
                return Ok(read_system_values(buf, count));
            }
            Err(e) => {
                let e = EvtError::from(e);
                if e.code == ERROR_INSUFFICIENT_BUFFER && (used as usize) > buf.len() * 8 {
                    buf.resize((used as usize).div_ceil(8), 0);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(EvtError {
        code: ERROR_INSUFFICIENT_BUFFER,
        message: "EvtRender buffer kept growing".into(),
    })
}

fn read_system_values(buf: &[u64], count: u32) -> SystemProps {
    let max = buf.len() * 8 / size_of::<EVT_VARIANT>();
    let n = (count as usize).min(max);
    // SAFETY: EvtRender wrote `count` EVT_VARIANTs at the start of `buf` (8-byte aligned,
    // bounded by its length above); pointers inside them point into `buf`, alive here.
    let vals: &[EVT_VARIANT] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), n) };
    let get = |id: i32| vals.get(usize::try_from(id).ok()?);
    let ty = |v: &EVT_VARIANT| v.Type & EVT_VARIANT_TYPE_MASK;
    let string = |id: i32| -> String {
        match get(id) {
            Some(v) if ty(v) == EvtVarTypeString.0 as u32 => {
                // SAFETY: type checked; the string lives in `buf`.
                unsafe {
                    let p = v.Anonymous.StringVal;
                    if p.is_null() {
                        String::new()
                    } else {
                        p.to_string().unwrap_or_default()
                    }
                }
            }
            _ => String::new(),
        }
    };
    let mut s = SystemProps {
        provider: string(EvtSystemProviderName.0),
        computer: string(EvtSystemComputer.0),
        ..SystemProps::default()
    };
    // SAFETY (all union reads below): the variant type is checked first.
    if let Some(v) = get(EvtSystemEventID.0)
        && ty(v) == EvtVarTypeUInt16.0 as u32
    {
        s.event_id = u32::from(unsafe { v.Anonymous.UInt16Val });
    }
    if let Some(v) = get(EvtSystemLevel.0)
        && ty(v) == EvtVarTypeByte.0 as u32
    {
        s.level = unsafe { v.Anonymous.ByteVal };
    }
    if let Some(v) = get(EvtSystemTimeCreated.0)
        && ty(v) == EvtVarTypeFileTime.0 as u32
    {
        s.time = filetime_to_timestamp(unsafe { v.Anonymous.FileTimeVal });
    }
    if let Some(v) = get(EvtSystemEventRecordId.0)
        && ty(v) == EvtVarTypeUInt64.0 as u32
    {
        s.record_id = unsafe { v.Anonymous.UInt64Val };
    }
    s
}

/// The event as XML (`EvtRenderEventXml`).
fn render_xml(ev: &EvtHandle, buf: &mut Vec<u16>) -> Result<String, EvtError> {
    if buf.is_empty() {
        buf.resize(4096, 0);
    }
    for _ in 0..3 {
        let mut used = 0u32;
        let mut count = 0u32;
        let size = u32::try_from(buf.len() * 2).unwrap_or(u32::MAX);
        // SAFETY: `buf` is writable for `size` bytes.
        let res = unsafe {
            EvtRender(
                None,
                ev.0,
                EvtRenderEventXml.0,
                size,
                Some(buf.as_mut_ptr().cast()),
                &mut used,
                &mut count,
            )
        };
        match res {
            Ok(()) => {
                let n = (used as usize / 2).min(buf.len());
                return Ok(utf16_until_nul(&buf[..n]));
            }
            Err(e) => {
                let e = EvtError::from(e);
                if e.code == ERROR_INSUFFICIENT_BUFFER && (used as usize) > buf.len() * 2 {
                    buf.resize((used as usize).div_ceil(2), 0);
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(EvtError {
        code: ERROR_INSUFFICIENT_BUFFER,
        message: "EvtRender buffer kept growing".into(),
    })
}

fn utf16_until_nul(b: &[u16]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf16_lossy(&b[..end])
}

/// Publisher metadata handles by provider name (`None` = not available ⇒ empty messages).
#[derive(Default)]
struct PublisherCache {
    map: HashMap<String, Option<EvtHandle>>,
}

impl PublisherCache {
    fn missing(&self) -> usize {
        self.map.values().filter(|v| v.is_none()).count()
    }

    /// `EvtFormatMessage(EvtFormatMessageEvent)`; "" when anything is missing.
    fn format(&mut self, provider: &str, ev: &EvtHandle, buf: &mut Vec<u16>) -> String {
        if provider.is_empty() {
            return String::new();
        }
        let meta = self
            .map
            .entry(provider.to_string())
            .or_insert_with(|| open_publisher(provider).ok());
        match meta {
            Some(m) => format_message(m, ev, buf).unwrap_or_default(),
            None => String::new(),
        }
    }
}

fn open_publisher(provider: &str) -> Result<EvtHandle, EvtError> {
    // SAFETY: HSTRING outlives the call; null log file path.
    unsafe { EvtOpenPublisherMetadata(None, &HSTRING::from(provider), PCWSTR::null(), 0, 0) }
        .map(EvtHandle)
        .map_err(EvtError::from)
}

fn format_message(meta: &EvtHandle, ev: &EvtHandle, buf: &mut Vec<u16>) -> Option<String> {
    if buf.is_empty() {
        buf.resize(2048, 0);
    }
    for _ in 0..3 {
        let mut used = 0u32;
        // SAFETY: `buf` is a valid output slice; handles are open.
        let res = unsafe {
            EvtFormatMessage(
                Some(meta.0),
                Some(ev.0),
                0,
                None,
                EvtFormatMessageEvent.0,
                Some(buf.as_mut_slice()),
                &mut used,
            )
        };
        let ok = match res {
            Ok(()) => true,
            Err(e) => {
                let e = EvtError::from(e);
                if e.code == ERROR_INSUFFICIENT_BUFFER && (used as usize) > buf.len() {
                    buf.resize(used as usize, 0);
                    continue;
                }
                // Inserts that could not be resolved: the message is still in the buffer.
                matches!(
                    e.code,
                    ERROR_EVT_UNRESOLVED_VALUE_INSERT
                        | ERROR_EVT_UNRESOLVED_PARAMETER_INSERT
                        | ERROR_EVT_MAX_INSERTS_REACHED
                ) && used > 0
            }
        };
        if !ok {
            return None;
        }
        let n = (used as usize).min(buf.len());
        // Windows puts invisible LRM/RLM marks around formatted dates; they only get in the way.
        let msg: String = utf16_until_nul(&buf[..n])
            .chars()
            .filter(|c| !matches!(c, '\u{200E}' | '\u{200F}'))
            .collect();
        return Some(msg.trim_end().to_string());
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Key events, offline (evtx crate)
// ---------------------------------------------------------------------------------------------

/// `None` if no log could be read at all. Runs on the big-stack parser thread.
fn key_events_offline(ctx: &Ctx, r: &mut CollectorReport, stop: &Stopper) -> Option<Vec<KeyEvent>> {
    let dir = offline_logs_dir(ctx);
    if let Err(e) = fs::metadata(&dir) {
        r.warn(format!(
            "cannot read {}: {}",
            dir.display(),
            describe_io(&e)
        ));
        return None;
    }
    let mut out = Vec::new();
    let mut ok = 0usize;
    let mut total = EvtxStats::default();
    let mut missing = Vec::new();
    let mut denied = Vec::new();
    let channels = key_event_channels();
    for (i, ch) in channels.iter().copied().enumerate() {
        if stop.should_stop() {
            stop.report(
                r,
                &format!(
                    "{} not parsed: {}",
                    plural(channels.len() - i, "log"),
                    channels[i..].join(", ")
                ),
            );
            break;
        }
        let path = dir.join(evtx_file_name(ch));
        let file = match open_shared(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(ch);
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                denied.push(ch);
                continue;
            }
            Err(e) => {
                r.warn(format!("{}: {}", path.display(), describe_io(&e)));
                continue;
            }
        };
        let t = Instant::now();
        let before = out.len();
        match parse_evtx(file, ch, &ctx.since, stop, &mut out) {
            Ok(st) => {
                ok += 1;
                ctx.log(format!(
                    "{ch}: {} records, {} bad, {} key events in {:.1}s{}",
                    st.records,
                    st.bad,
                    out.len() - before,
                    t.elapsed().as_secs_f64(),
                    if st.stopped { " (stopped early)" } else { "" }
                ));
                if st.stopped && stop.deadline_hit() {
                    r.warn(format!(
                        "soft deadline reached while parsing {ch}: the rest of it was not read"
                    ));
                }
                if st.parser_panicked {
                    r.warn(format!(
                        "{}: the evtx parser failed internally after {} records; the rest of \
                         this log was skipped",
                        path.display(),
                        st.records
                    ));
                }
                total.add(&st);
            }
            Err(e) => r.warn(format!("{}: {e:#}", path.display())),
        }
    }
    report_denied(r, "reading", "log", &denied, Some(&dir));
    if !missing.is_empty() {
        r.note(format!(
            "skipped {} not present on the target: {}",
            plural(missing.len(), "log"),
            missing.join(", ")
        ));
    }
    if total.bad > 0 {
        r.note(format!("{} unreadable records skipped", total.bad));
    }
    total.isolation.report(ctx, r, "records");
    r.note(format!(
        "parsed {ok} logs offline: {} records, {} key events (no message text offline)",
        total.records,
        out.len()
    ));
    (ok > 0).then_some(out)
}

#[derive(Debug, Default)]
pub(crate) struct EvtxStats {
    /// Records read successfully.
    pub records: u64,
    /// Records the parser or our XML reader could not handle (includes `isolation.panics`).
    pub bad: u64,
    /// Records whose processing panicked (skipped).
    pub isolation: Isolation,
    /// The parser itself panicked; the rest of the file was skipped.
    pub parser_panicked: bool,
    /// Stopped early (cancelled or soft deadline).
    pub stopped: bool,
}

impl EvtxStats {
    fn add(&mut self, o: &EvtxStats) {
        self.records += o.records;
        self.bad += o.bad;
        self.isolation.panics += o.isolation.panics;
        if self.isolation.first.is_none() {
            self.isolation.first.clone_from(&o.isolation.first);
        }
    }
}

/// Parse one .evtx with the `evtx` crate; append the key events of `channel` inside `since`
/// to `out`. Bad records are counted, never fatal; only an unreadable file header is an error.
/// Each record's processing is isolated with `catch_unwind`; a panic inside the parser's
/// iterator ends this file (its state is unknown then). Call it on a thread with a big stack
/// ([`with_big_stack`]): `num_threads(1)` keeps all parsing on the calling thread.
pub(crate) fn parse_evtx<R: io::Read + io::Seek>(
    reader: R,
    channel: &str,
    since: &Since,
    stop: &Stopper,
    out: &mut Vec<KeyEvent>,
) -> Result<EvtxStats> {
    let mut st = EvtxStats::default();
    // Single-threaded: with more threads the crate parses chunks on rayon's pool, whose
    // threads have small stacks (and the `multithreading` feature is on in Cargo.toml).
    let settings = evtx::ParserSettings::new().indent(false).num_threads(1);
    let parser = st
        .isolation
        .run(|| evtx::EvtxParser::from_read_seek(reader))
        .context("the evtx parser failed internally on the file header")?;
    let mut parser = parser
        .context("not a readable .evtx file")?
        .with_configuration(settings);
    let mut records = parser.records();
    let mut i = 0u64;
    loop {
        if i.is_multiple_of(64) && stop.should_stop() {
            st.stopped = true;
            break;
        }
        i += 1;
        let Some(next) = st.isolation.run(|| records.next()) else {
            st.parser_panicked = true;
            break;
        };
        let rec = match next {
            None => break,
            Some(Ok(r)) => r,
            Some(Err(_)) => {
                st.bad += 1;
                continue;
            }
        };
        st.records += 1;
        let converted = st.isolation.run(|| {
            let fallback_time = Timestamp::from_nanosecond(rec.timestamp.as_nanosecond()).ok();
            key_event_from_xml(
                &rec.data,
                channel,
                since,
                fallback_time,
                rec.event_record_id,
            )
        });
        match converted {
            Some(Ok(Some(e))) => out.push(e),
            Some(Ok(None)) => {}
            Some(Err(_)) => st.bad += 1,
            None => {} // counted in st.isolation
        }
    }
    st.bad += st.isolation.panics;
    Ok(st)
}

/// One event's XML → [`KeyEvent`] if it is a key event of `channel` inside `since`
/// (`Ok(None)` otherwise). `fallback_*` are used when the XML lacks the time / record id.
fn key_event_from_xml(
    xml: &str,
    channel: &str,
    since: &Since,
    fallback_time: Option<Timestamp>,
    fallback_record_id: u64,
) -> Result<Option<KeyEvent>, String> {
    // Cheap pre-filter on provider + id before the full parse.
    if let Some((provider, id)) = quick_system(xml)
        && !is_key_event(channel, &provider, id)
    {
        return Ok(None);
    }
    let p = parse_event_xml(xml)?;
    if !is_key_event(channel, &p.provider, p.event_id) {
        return Ok(None);
    }
    let time = p.time.or(fallback_time);
    if let Some(t) = time
        && !since.contains(t)
    {
        return Ok(None);
    }
    Ok(Some(KeyEvent {
        time: time.map(format_time).unwrap_or_default(),
        channel: channel.to_string(),
        provider: p.provider,
        event_id: p.event_id,
        level: p.level.map(level_name).unwrap_or_default(),
        record_id: if p.record_id != 0 {
            p.record_id
        } else {
            fallback_record_id
        },
        computer: p.computer,
        message: String::new(),
        data: p.data,
    }))
}

/// Provider name and EventID straight from the XML text, `None` if not obvious (then the
/// caller does the full parse). Only splits at ASCII delimiters, so never mid-char.
fn quick_system(xml: &str) -> Option<(Cow<'_, str>, u32)> {
    let start = xml.find("<Provider ")?;
    let (tag, _) = xml.get(start..)?.split_once('>')?;
    let (_, after_name) = tag.split_once(" Name=\"")?;
    let (name, _) = after_name.split_once('"')?;
    if name.contains('&') {
        return None;
    }
    let (_, after_id) = xml.split_once("<EventID")?;
    let (_, body) = after_id.split_once('>')?;
    let (text, _) = body.split_once('<')?;
    let id: u32 = text.trim().parse().ok()?;
    Some((Cow::Borrowed(name), id))
}

// ---------------------------------------------------------------------------------------------
// Event XML (shared by live and offline)
// ---------------------------------------------------------------------------------------------

/// What we take from an event's XML.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedEvent {
    provider: String,
    event_id: u32,
    level: Option<u8>,
    time: Option<Timestamp>,
    record_id: u64,
    computer: String,
    data: BTreeMap<String, String>,
}

fn parse_event_xml(xml: &str) -> Result<ParsedEvent, String> {
    let root = parse_xml(xml)?;
    if root.name != "Event" {
        return Err(format!("root element is <{}>, not <Event>", root.name));
    }
    let sys = root.child("System").ok_or("no <System>")?;
    let text_of = |name: &str| sys.child(name).map(XmlElem::text).unwrap_or_default();
    let mut p = ParsedEvent {
        provider: sys
            .child("Provider")
            .and_then(|e| e.attr("Name"))
            .unwrap_or_default()
            .to_string(),
        event_id: text_of("EventID").trim().parse().unwrap_or(0),
        level: text_of("Level").trim().parse().ok(),
        time: sys
            .child("TimeCreated")
            .and_then(|e| e.attr("SystemTime"))
            .and_then(|s| s.trim().parse::<Timestamp>().ok()),
        record_id: text_of("EventRecordID").trim().parse().unwrap_or(0),
        computer: text_of("Computer").trim().to_string(),
        data: BTreeMap::new(),
    };
    if let Some(ed) = root.child("EventData") {
        let mut unnamed = 0usize;
        for c in ed.elements() {
            if c.name == "Data" {
                let key = match c.attr("Name").map(str::trim) {
                    Some(n) if !n.is_empty() => n.to_string(),
                    _ => {
                        let k = format!("Data{unnamed}");
                        unnamed += 1;
                        k
                    }
                };
                insert_unique(&mut p.data, key, c.all_text());
            } else {
                let v = c.all_text();
                if !v.is_empty() {
                    insert_unique(&mut p.data, c.name.clone(), v);
                }
            }
        }
    }
    if let Some(ud) = root.child("UserData") {
        collect_leaves(ud, &mut p.data);
    }
    Ok(p)
}

/// UserData: every leaf element as `name → text` (attributes of empty leaves as `name.attr`).
fn collect_leaves(e: &XmlElem, out: &mut BTreeMap<String, String>) {
    for c in e.elements() {
        if c.elements().next().is_some() {
            collect_leaves(c, out);
        } else {
            let text = c.all_text();
            if text.is_empty() && !c.attrs.is_empty() {
                for (k, v) in &c.attrs {
                    if k != "xmlns" && !k.starts_with("xmlns:") {
                        insert_unique(out, format!("{}.{k}", c.name), v.clone());
                    }
                }
            } else {
                insert_unique(out, c.name.clone(), text);
            }
        }
    }
}

/// Insert, renaming to `key_2`, `key_3`... if taken; caps the value length.
fn insert_unique(map: &mut BTreeMap<String, String>, key: String, value: String) {
    let value = match char_prefix(&value, MAX_DATA_VALUE_CHARS) {
        Some(head) => format!("{head}...(truncated)"),
        None => value,
    };
    let mut k = key.clone();
    let mut n = 1u32;
    while map.contains_key(&k) {
        n += 1;
        k = format!("{key}_{n}");
    }
    map.insert(k, value);
}

/// Minimal XML element tree: local names (prefix stripped), attributes, text and children.
#[derive(Debug, Default)]
struct XmlElem {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
}

#[derive(Debug)]
enum XmlNode {
    Elem(XmlElem),
    Text(String),
}

impl XmlElem {
    fn elements(&self) -> impl Iterator<Item = &XmlElem> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Elem(e) => Some(e),
            XmlNode::Text(_) => None,
        })
    }

    fn child(&self, name: &str) -> Option<&XmlElem> {
        self.elements().find(|e| e.name == name)
    }

    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Direct text content.
    fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let XmlNode::Text(t) = n {
                s.push_str(t);
            }
        }
        s
    }

    /// All text below this element, trimmed.
    fn all_text(&self) -> String {
        fn walk(e: &XmlElem, s: &mut String) {
            for n in &e.children {
                match n {
                    XmlNode::Text(t) => s.push_str(t),
                    XmlNode::Elem(c) => walk(c, s),
                }
            }
        }
        let mut s = String::new();
        walk(self, &mut s);
        s.trim().to_string()
    }
}

fn local_name(qname: &str) -> String {
    qname.rsplit(':').next().unwrap_or(qname).to_string()
}

/// Parse a small XML document into its root element. Lenient (mismatched end tags are
/// tolerated) but never panics; `Err` for truncated/garbled input.
fn parse_xml(s: &str) -> Result<XmlElem, String> {
    let mut stack: Vec<XmlElem> = Vec::new();
    let mut pos = 0usize;
    let close = |stack: &mut Vec<XmlElem>, e: XmlElem| -> Option<XmlElem> {
        match stack.last_mut() {
            Some(parent) => {
                parent.children.push(XmlNode::Elem(e));
                None
            }
            None => Some(e),
        }
    };
    // Every offset below comes from `find` of an ASCII delimiter plus ASCII lengths, so it is
    // a char boundary; `get` keeps a mistake from turning into a panic.
    const BAD_OFFSET: &str = "internal: offset not on a char boundary";
    while pos < s.len() {
        let rest = s.get(pos..).ok_or(BAD_OFFSET)?;
        if !rest.starts_with('<') {
            let end = rest.find('<').unwrap_or(rest.len());
            let raw = rest.get(..end).ok_or(BAD_OFFSET)?;
            if let Some(top) = stack.last_mut()
                && !raw.trim().is_empty()
            {
                top.children
                    .push(XmlNode::Text(decode_entities(raw).into_owned()));
            }
            pos += end;
            continue;
        }
        if rest.starts_with("<?") {
            pos += rest.find("?>").ok_or("unterminated <?")? + 2;
        } else if rest.starts_with("<!--") {
            pos += rest.find("-->").ok_or("unterminated comment")? + 3;
        } else if rest.starts_with("<![CDATA[") {
            let end = rest.find("]]>").ok_or("unterminated CDATA")?;
            if let Some(top) = stack.last_mut() {
                let text = rest.get("<![CDATA[".len()..end).ok_or(BAD_OFFSET)?;
                top.children.push(XmlNode::Text(text.to_string()));
            }
            pos += end + 3;
        } else if rest.starts_with("<!") {
            pos += rest.find('>').ok_or("unterminated <!")? + 1;
        } else if let Some(after) = rest.strip_prefix("</") {
            let gt = after.find('>').ok_or("unterminated end tag")?;
            let name = local_name(after.get(..gt).ok_or(BAD_OFFSET)?.trim());
            pos += 2 + gt + 1;
            // Pop up to the matching element (lenient with stray end tags).
            if !stack.iter().any(|e| e.name == name) {
                continue;
            }
            while let Some(e) = stack.pop() {
                let done = e.name == name;
                if let Some(root) = close(&mut stack, e) {
                    return Ok(root);
                }
                if done {
                    break;
                }
            }
        } else {
            let (elem, self_closing, used) = parse_start_tag(rest)?;
            pos += used;
            if self_closing {
                if let Some(root) = close(&mut stack, elem) {
                    return Ok(root);
                }
            } else {
                stack.push(elem);
            }
        }
    }
    Err(if stack.is_empty() {
        "no root element".into()
    } else {
        format!("unclosed <{}>", stack[0].name)
    })
}

/// Parse `<name a="b" ...>` or `<name .../>` at the start of `s`. Returns the element, whether
/// it is self-closing, and the bytes consumed. Scans bytes, but every slice starts and ends
/// next to an ASCII delimiter (or at the end), so it is on a char boundary; `sub` uses `get`
/// so a mistake would be an `Err`, not a panic.
fn parse_start_tag(s: &str) -> Result<(XmlElem, bool, usize), String> {
    let sub = |a: usize, z: usize| s.get(a..z).ok_or("internal: offset not on a char boundary");
    let b = s.as_bytes();
    let mut i = 1;
    let name_start = i;
    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'/' && b[i] != b'>' {
        i += 1;
    }
    if i == name_start {
        return Err("empty tag name".into());
    }
    let mut elem = XmlElem {
        name: local_name(sub(name_start, i)?),
        ..XmlElem::default()
    };
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            return Err("unterminated start tag".into());
        }
        match b[i] {
            b'>' => return Ok((elem, false, i + 1)),
            b'/' => {
                if b.get(i + 1) == Some(&b'>') {
                    return Ok((elem, true, i + 2));
                }
                return Err("stray / in start tag".into());
            }
            _ => {}
        }
        let an_start = i;
        while i < b.len() && b[i] != b'=' && b[i] != b'>' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let aname = sub(an_start, i)?.to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            // Attribute without value: keep the name, empty value.
            elem.attrs.push((local_attr(&aname), String::new()));
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let q = *b.get(i).ok_or("unterminated attribute")?;
        if q != b'"' && q != b'\'' {
            return Err("unquoted attribute value".into());
        }
        i += 1;
        let v_start = i;
        while i < b.len() && b[i] != q {
            i += 1;
        }
        if i >= b.len() {
            return Err("unterminated attribute value".into());
        }
        let value = decode_entities(sub(v_start, i)?).into_owned();
        i += 1;
        elem.attrs.push((local_attr(&aname), value));
    }
}

/// Attribute names keep `xmlns`/`xmlns:x` as is, other prefixes are stripped.
fn local_attr(name: &str) -> String {
    if name == "xmlns" || name.starts_with("xmlns:") {
        name.to_string()
    } else {
        local_name(name)
    }
}

/// Decode the five named XML entities and numeric character references; anything else
/// (unknown or unterminated entities) is kept literally. Every slice index is a char
/// boundary: `&` and `;` are ASCII, and the entity search window is cut with
/// [`floor_char_boundary`] (a fixed byte cut used to panic on text like `R&amp;D 工具`).
fn decode_entities(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        let Some((before, tail)) = rest.split_at_checked(amp) else {
            break; // unreachable: `find` returns a char boundary
        };
        out.push_str(before);
        let window = tail
            .get(..floor_char_boundary(tail, MAX_ENTITY_BYTES))
            .unwrap_or(tail);
        let semi = window.find(';');
        let decoded = semi.and_then(|semi| {
            let ent = tail.get(1..semi)?;
            let c = match ent {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => {
                    let num = if let Some(h) =
                        ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                    {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        ent.strip_prefix('#').and_then(|d| d.parse().ok())
                    };
                    num.map(|n| char::from_u32(n).unwrap_or('\u{FFFD}'))
                }
            };
            c.map(|c| (c, semi + 1))
        });
        // `tail` starts with the ASCII `&`, and `len` ends right after the ASCII `;`.
        match decoded.and_then(|(c, len)| Some((c, tail.get(len..)?))) {
            Some((c, after)) => {
                out.push(c);
                rest = after;
            }
            None => {
                out.push('&');
                rest = tail.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

// ---------------------------------------------------------------------------------------------
// Win32 helpers
// ---------------------------------------------------------------------------------------------

/// Owned `EVT_HANDLE`, closed on drop.
struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: we own the handle and close it exactly once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
const EPT_S_NOT_REGISTERED: u32 = 1753;
const ERROR_EVT_INVALID_QUERY: u32 = 15001;
const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
const ERROR_EVT_MAX_INSERTS_REACHED: u32 = 15030;
const ERROR_EVT_UNRESOLVED_VALUE_INSERT: u32 = 15029;
const ERROR_EVT_UNRESOLVED_PARAMETER_INSERT: u32 = 15031;

/// A wevtapi error with its Win32 code.
#[derive(Debug, Clone)]
pub(crate) struct EvtError {
    pub code: u32,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvtErrKind {
    NotFound,
    AccessDenied,
    ServiceUnavailable,
    Other,
}

impl EvtError {
    fn kind(&self) -> EvtErrKind {
        match self.code {
            ERROR_EVT_CHANNEL_NOT_FOUND => EvtErrKind::NotFound,
            ERROR_ACCESS_DENIED => EvtErrKind::AccessDenied,
            RPC_S_SERVER_UNAVAILABLE | EPT_S_NOT_REGISTERED | ERROR_SERVICE_NOT_ACTIVE => {
                EvtErrKind::ServiceUnavailable
            }
            _ => EvtErrKind::Other,
        }
    }
}

impl From<windows::core::Error> for EvtError {
    fn from(e: windows::core::Error) -> Self {
        let h = e.code().0 as u32;
        let code = if h & 0xFFFF_0000 == 0x8007_0000 {
            h & 0xFFFF
        } else {
            h
        };
        let msg = e.message();
        EvtError {
            code,
            message: msg.trim().to_string(),
        }
    }
}

impl std::fmt::Display for EvtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "error {}", self.code)
        } else {
            write!(f, "{} (error {})", self.message, self.code)
        }
    }
}

fn describe_io(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => "access denied (needs admin)".into(),
        io::ErrorKind::NotFound => "not found".into(),
        _ => e.to_string(),
    }
}

fn is_access_denied(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<io::Error>()
            .is_some_and(|io| io.kind() == io::ErrorKind::PermissionDenied)
    })
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::tests::test_ctx;

    const KERNEL_POWER_41: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='{331c3b3a-2005-44c2-ac5e-77220c37d6b4}'/><EventID>41</EventID><Version>9</Version><Level>1</Level><Task>63</Task><Opcode>0</Opcode><Keywords>0x8000400000000002</Keywords><TimeCreated SystemTime='2026-12-01T08:15:30.1234567Z'/><EventRecordID>123456</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='8'/><Channel>System</Channel><Computer>DESKTOP-ABC</Computer><Security UserID='S-1-5-18'/></System><EventData><Data Name='BugcheckCode'>0</Data><Data Name='BugcheckParameter1'>0x0</Data><Data Name='BugcheckParameter2'>0x0</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>0</Data><Data Name='BootAppStatus'>0</Data><Data Name='Checkpoint'>0</Data><Data Name='ConnectedStandbyInProgress'>false</Data><Data Name='SystemSleepTransitionsToOn'>0</Data><Data Name='CsEntryScenarioInstanceId'>0</Data><Data Name='BugcheckInfoFromEFI'>false</Data><Data Name='CheckpointStatus'>0</Data></EventData></Event>"#;

    const BUGCHECK_1001: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-WER-SystemErrorReporting" Guid="{ABCE23E7-DE45-4366-8631-84FA6C525952}" EventSourceName="BugCheck" />
    <EventID Qualifiers="16384">1001</EventID>
    <Version>0</Version>
    <Level>2</Level>
    <Task>0</Task>
    <Opcode>0</Opcode>
    <Keywords>0x80000000000000</Keywords>
    <TimeCreated SystemTime="2026-11-30T21:04:11.0000000Z" />
    <EventRecordID>98765</EventRecordID>
    <Correlation />
    <Execution ProcessID="0" ThreadID="0" />
    <Channel>System</Channel>
    <Computer>DESKTOP-ABC</Computer>
    <Security />
  </System>
  <EventData>
    <Data Name="param1">0x0000009f (0x0000000000000003, 0xffffc40b3e6c5060, 0xfffff80268a6f750, 0xffffc40b4b7d5aa0)</Data>
    <Data Name="param2">C:\WINDOWS\Minidump\113026-12343-01.dmp</Data>
    <Data Name="param3">3f2a1b0c-1111-2222-3333-444455556666</Data>
  </EventData>
</Event>"#;

    const WHEA_18: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-WHEA-Logger" Guid="{c26c4f3c-3f66-4e99-8f8a-39405cfed220}"/><EventID>18</EventID><Version>0</Version><Level>2</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2026-11-29T10:00:00.5000000Z"/><EventRecordID>555</EventRecordID><Correlation ActivityID="{2a1d7a3e-0000-0000-0000-000000000000}"/><Execution ProcessID="4" ThreadID="1234"/><Channel>System</Channel><Computer>DESKTOP-ABC</Computer><Security UserID="S-1-5-19"/></System><EventData><Data Name="ErrorSource">3</Data><Data Name="ApicId">0</Data><Data Name="MCABank">5</Data><Data Name="MciStat">0xbea0000000000108</Data><Data Name="MciAddr">0x0</Data><Data Name="MciMisc">0x0</Data><Data Name="ErrorType">9</Data><Data Name="TransactionType">256</Data><Data Name="Participation">256</Data><Data Name="RequestType">256</Data><Data Name="MemorIO">256</Data><Data Name="MemHierarchyLvl">256</Data><Data Name="Timeout">256</Data><Data Name="OperationType">256</Data><Data Name="Channel">256</Data><Data Name="Length">928</Data><Data Name="RawData">435045521002FFFFFFFF</Data></EventData></Event>"#;

    const APP_ERROR_1000: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Application Error"/><EventID Qualifiers="0">1000</EventID><Version>0</Version><Level>2</Level><Task>100</Task><Opcode>0</Opcode><Keywords>0x80000000000000</Keywords><TimeCreated SystemTime="2026-12-02T12:34:56.7890000Z"/><EventRecordID>4242</EventRecordID><Correlation/><Execution ProcessID="0" ThreadID="0"/><Channel>Application</Channel><Computer>DESKTOP-ABC</Computer><Security/></System><EventData><Data>game.exe</Data><Data>1.2.3.4</Data><Data>65a1b2c3</Data><Data>nvwgf2umx.dll</Data><Data>31.0.15.5222</Data><Data>65000000</Data><Data>c0000005</Data><Data>0000000000a1b2c3</Data><Data>1a2b</Data><Data>01da1234567890ab</Data><Data>C:\Games\game.exe</Data><Data>C:\WINDOWS\System32\DriverStore\FileRepository\nv_dispi.inf_amd64\nvwgf2umx.dll</Data><Data>8d1c2b3a-aaaa-bbbb-cccc-ddddeeeeffff</Data><Data></Data><Data></Data><Binary></Binary></EventData></Event>"#;

    const USERDATA_EVENT: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Eventlog" Guid="{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"/><EventID>104</EventID><Level>4</Level><TimeCreated SystemTime="2026-12-03T00:00:00.000Z"/><EventRecordID>7</EventRecordID><Channel>System</Channel><Computer>PC</Computer></System><UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog"><SubjectUserName>admin</SubjectUserName><SubjectDomainName>PC</SubjectDomainName><Channel>System</Channel><BackupPath></BackupPath><Flag Value="1"/></LogFileCleared></UserData></Event>"#;

    #[test]
    fn xml_kernel_power_41() {
        let p = parse_event_xml(KERNEL_POWER_41).unwrap();
        assert_eq!(p.provider, "Microsoft-Windows-Kernel-Power");
        assert_eq!(p.event_id, 41);
        assert_eq!(p.level, Some(1));
        assert_eq!(p.record_id, 123456);
        assert_eq!(p.computer, "DESKTOP-ABC");
        assert_eq!(p.data["BugcheckCode"], "0");
        assert_eq!(p.data["ConnectedStandbyInProgress"], "false");
        assert_eq!(p.data.len(), 12);
        assert_eq!(format_time(p.time.unwrap()), "2026-12-01T08:15:30.123Z");
        assert!(is_key_event("System", &p.provider, p.event_id));
        let q = quick_system(KERNEL_POWER_41);
        assert!(
            q.is_none(),
            "single-quoted attrs fall back to the full parse"
        );
    }

    #[test]
    fn xml_bugcheck_1001() {
        let p = parse_event_xml(BUGCHECK_1001).unwrap();
        assert_eq!(p.provider, "Microsoft-Windows-WER-SystemErrorReporting");
        assert_eq!(p.event_id, 1001);
        assert_eq!(p.level, Some(2));
        assert!(p.data["param1"].starts_with("0x0000009f ("));
        assert_eq!(p.data["param2"], r"C:\WINDOWS\Minidump\113026-12343-01.dmp");
        assert_eq!(p.data.len(), 3);
        let (prov, id) = quick_system(BUGCHECK_1001).unwrap();
        assert_eq!((prov.as_ref(), id), (p.provider.as_str(), 1001));
    }

    #[test]
    fn xml_whea_18() {
        let p = parse_event_xml(WHEA_18).unwrap();
        assert_eq!(p.provider, "Microsoft-Windows-WHEA-Logger");
        assert_eq!(p.event_id, 18);
        assert_eq!(p.data["MciStat"], "0xbea0000000000108");
        assert_eq!(p.data["ErrorType"], "9");
        // A Data element named "Channel" must not clash with System/Channel.
        assert_eq!(p.data["Channel"], "256");
        assert_eq!(p.computer, "DESKTOP-ABC");
        assert_eq!(p.data["RawData"], "435045521002FFFFFFFF");
    }

    #[test]
    fn xml_application_error_unnamed_data() {
        let p = parse_event_xml(APP_ERROR_1000).unwrap();
        assert_eq!(p.provider, "Application Error");
        assert_eq!(p.event_id, 1000);
        assert_eq!(p.data["Data0"], "game.exe");
        assert_eq!(p.data["Data3"], "nvwgf2umx.dll");
        assert_eq!(p.data["Data6"], "c0000005");
        assert_eq!(p.data["Data14"], "");
        assert!(!p.data.contains_key("Binary"), "empty Binary is skipped");
        assert_eq!(p.data.len(), 15);
        assert!(is_key_event("Application", &p.provider, p.event_id));
    }

    #[test]
    fn xml_userdata_and_edge_cases() {
        let p = parse_event_xml(USERDATA_EVENT).unwrap();
        assert_eq!(p.data["SubjectUserName"], "admin");
        assert_eq!(p.data["Channel"], "System");
        assert_eq!(p.data["BackupPath"], "");
        assert_eq!(p.data["Flag.Value"], "1");

        let x = r#"<e:Event xmlns:e="x"><System><Provider Name="A &amp; B"/><EventID>7</EventID></System><EventData><Data Name="d">a &lt;b&gt; &#65;&#x42; &bogus; <![CDATA[<raw>]]></Data><Data Name="d">dup</Data></EventData></e:Event>"#;
        let p = parse_event_xml(x).unwrap();
        assert_eq!(p.provider, "A & B");
        assert_eq!(p.data["d"], "a <b> AB &bogus; <raw>");
        assert_eq!(p.data["d_2"], "dup");
        assert!(quick_system(x).is_none());

        for bad in [
            "",
            "<",
            "<Event",
            "<Event><System>",
            "<Event a=b></Event>",
            "<Other/>",
            "<Event></Event>",
            "garbage",
            "<Event><System><Provider Name=\"x\"",
            "<\u{e9}\u{e9}>\u{1F600}</\u{e9}\u{e9}>",
        ] {
            assert!(parse_event_xml(bad).is_err(), "{bad:?}");
        }
        // Huge values are capped.
        let long = format!(
            "<Event><System/><EventData><Data Name='x'>{}</Data></EventData></Event>",
            "A".repeat(20_000)
        );
        let p = parse_event_xml(&long).unwrap();
        assert!(p.data["x"].len() < 9000 && p.data["x"].ends_with("(truncated)"));
    }

    fn ev(provider: &str, id: u32, time: &str, rec: u64) -> KeyEvent {
        KeyEvent {
            time: time.into(),
            channel: "System".into(),
            provider: provider.into(),
            event_id: id,
            level: "Error".into(),
            record_id: rec,
            ..KeyEvent::default()
        }
    }

    #[test]
    fn timeline_format() {
        let mut e = ev(
            "Microsoft-Windows-Kernel-Power",
            41,
            "2026-12-01T08:15:30.123Z",
            1,
        );
        e.level = "Critical".into();
        e.message = format!("The system has rebooted\r\n\r\nwithout {}", "x".repeat(300));
        let line = timeline_line(&e);
        assert!(
            line.starts_with(
                "2026-12-01T08:15:30.123Z  Critical     Microsoft-Windows-Kernel-Power/41  The system has rebooted without xxx"
            ),
            "{line}"
        );
        assert!(line.ends_with("..."));
        assert!(!line.contains('\n'));
        let text = line.split("/41  ").nth(1).unwrap();
        assert_eq!(text.chars().count(), TIMELINE_TEXT_CHARS + 3);

        let mut e = ev("Application Error", 1000, "2026-12-02T12:34:56.789Z", 2);
        e.data.insert("Data0".into(), "game.exe".into());
        e.data.insert("Data1".into(), " 1.2\n.3 ".into());
        assert_eq!(
            timeline_line(&e),
            "2026-12-02T12:34:56.789Z  Error        Application Error/1000  Data0=game.exe Data1=1.2 .3"
        );
        let e = ev("X", 1, "", 3);
        assert!(timeline_line(&e).starts_with("?   "));
        assert_eq!(timeline(&[]), "");
    }

    #[test]
    fn capping_keeps_newest() {
        let mut events = Vec::new();
        for i in 0..2500u64 {
            let t = Timestamp::from_second(1_700_000_000 + i as i64).unwrap();
            events.push(ev("Service Control Manager", 7031, &format_time(t), i));
        }
        for i in 0..10u64 {
            events.push(ev("disk", 7, "2026-01-01T00:00:00.000Z", 10_000 + i));
        }
        let (mut kept, dropped) = cap_newest(events, MAX_PER_KEY);
        assert_eq!(kept.len(), MAX_PER_KEY + 10);
        assert_eq!(
            dropped,
            BTreeMap::from([(("Service Control Manager".to_string(), 7031), 500)])
        );
        sort_events(&mut kept);
        let scm: Vec<&KeyEvent> = kept.iter().filter(|e| e.event_id == 7031).collect();
        assert_eq!(scm.first().unwrap().record_id, 500, "oldest 500 dropped");
        assert_eq!(scm.last().unwrap().record_id, 2499);
        assert!(kept.windows(2).all(|w| w[0].time <= w[1].time));
        // Placeholders without time (live path past the cap) sort oldest and are dropped first.
        let mut events: Vec<KeyEvent> = (0..3)
            .map(|i| ev("p", 1, "2026-01-01T00:00:00.000Z", i))
            .collect();
        events.push(ev("p", 1, "", 99));
        let (kept, dropped) = cap_newest(events, 3);
        assert!(kept.iter().all(|e| !e.time.is_empty()));
        assert_eq!(dropped.values().sum::<usize>(), 1);
    }

    #[test]
    fn query_building() {
        let since = Since::new(30);
        let clauses = key_event_clauses("System");
        assert!(clauses.contains(&"EventID=41".to_string()));
        assert!(clauses.contains(&"EventID=6008".to_string()));
        assert!(clauses.contains(&"Provider[@Name='amdkmdag']".to_string()));
        assert_eq!(
            clauses.iter().filter(|c| *c == "EventID=153").count(),
            1,
            "ids are deduplicated"
        );
        let q = key_event_query(&since, &clauses);
        assert!(q.starts_with("*[System[(EventID=1 or "), "{q}");
        assert!(q.ends_with(" and TimeCreated[timediff(@SystemTime) <= 2592000000]]]"));
        assert_eq!(
            key_event_clauses("Microsoft-Windows-Kernel-WHEA/Errors"),
            ["Provider[@Name='Microsoft-Windows-WHEA-Logger']"]
        );
        assert!(key_event_clauses("Nope").is_empty());
        let chans = key_event_channels();
        assert_eq!(chans[0], "System");
        assert!(chans.contains(&"Setup") && chans.contains(&"Application"));
        assert_eq!(
            evtx_file_name(chans[1]),
            "Microsoft-Windows-Kernel-Power%4Thermal-Operational.evtx"
        );
    }

    #[test]
    fn misc_helpers() {
        assert_eq!(level_name(0), "Information");
        assert_eq!(level_name(1), "Critical");
        assert_eq!(level_name(9), "9");
        let t = filetime_to_timestamp(116_444_736_000_000_000 + 10_000_000).unwrap();
        assert_eq!(format_time(t), "1970-01-01T00:00:01.000Z");
        assert_eq!(shorten("abcdef", 3), "abc...");
        assert_eq!(shorten("abc", 3), "abc");
        let e = EvtError::from(windows::core::Error::from_hresult(windows::core::HRESULT(
            0x8007_3A9Fu32 as i32,
        )));
        assert_eq!(e.code, ERROR_EVT_CHANNEL_NOT_FOUND);
        assert_eq!(e.kind(), EvtErrKind::NotFound);
    }

    /// A fresh temp dir for one test.
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crashlogs-evt-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Live export of System (last 2 days) read back with the offline parser: proves both
    /// paths on real data. Non-elevated users can read System.
    #[test]
    fn live_export_then_offline_parse() {
        let dir = temp_dir("export");
        let dst = dir.join(evtx_file_name("System"));
        let since = Since::new(2);
        export_channel("System", &since.xpath(), &dst).expect("export System");
        assert!(fs::metadata(&dst).unwrap().len() > 0);
        // Exporting again over an existing file works (stale file removed first).
        export_channel("System", &since.xpath(), &dst).expect("re-export System");

        let mut out = Vec::new();
        let f = open_shared(&dst).unwrap();
        let st = parse_evtx(f, "System", &Since::new(3650), &Stopper::never(), &mut out).unwrap();
        eprintln!(
            "System (2 days): {} records, {} bad, {} key events",
            st.records,
            st.bad,
            out.len()
        );
        assert!(st.records >= 1, "{st:?}");
        assert!(
            out.iter()
                .all(|e| e.channel == "System" && e.message.is_empty())
        );
        assert!(
            out.iter()
                .all(|e| is_key_event("System", &e.provider, e.event_id))
        );

        let missing = export_channel("Nope-No-Such/Channel", &since.xpath(), &dir.join("x.evtx"))
            .unwrap_err();
        assert_eq!(missing.kind(), EvtErrKind::NotFound, "{missing}");
        assert!(
            parse_evtx(
                io::Cursor::new(b"not an evtx".to_vec()),
                "System",
                &since,
                &Stopper::never(),
                &mut out
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// Both collectors end to end on this machine (live, non-elevated).
    #[test]
    fn collectors_live_end_to_end() {
        let ctx = test_ctx("eventlog");
        let kctx = ctx.scoped("Key events");
        let r = KeyEvents.run(&kctx).unwrap();
        eprintln!("key events: {r:?}");
        let jsonl = fs::read_to_string(ctx.staging.join(r"events\key_events.jsonl")).unwrap();
        let events: Vec<KeyEvent> = jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(events.windows(2).all(|w| w[0].time <= w[1].time));
        assert!(
            events
                .iter()
                .all(|e| is_key_event(&e.channel, &e.provider, e.event_id))
        );
        let txt = fs::read_to_string(ctx.staging.join(r"events\key_events.txt")).unwrap();
        assert_eq!(txt.lines().count(), events.len());
        assert!(kctx.files_of("Key events").len() == 2);
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    // ---- regression tests for the review findings ----------------------------------------

    /// Strings that panicked in `decode_entities` (fixed 12-byte cut inside a multi-byte char).
    const PANIC_STRINGS: [(&str, &str); 3] = [
        ("R&amp;D 工具", "R&D 工具"),
        ("&amp;Ünïcödé", "&Ünïcödé"),
        ("a &amp;日本語", "a &日本語"),
    ];

    #[test]
    fn decode_entities_multibyte() {
        for (input, want) in PANIC_STRINGS {
            assert_eq!(decode_entities(input), want, "{input:?}");
        }
        assert_eq!(decode_entities("&#x1F600;&#20855;"), "😀具");
        assert_eq!(decode_entities("&#xD800;"), "\u{FFFD}");
        assert_eq!(decode_entities("&#99999999999;x"), "&#99999999999;x");
        assert_eq!(decode_entities("&工具;&"), "&工具;&");
        assert_eq!(decode_entities("&#;&amp"), "&#;&amp");
        // Every alignment of an entity (or a lone &) against multi-byte text after it.
        for ent in ["&amp;", "&", "&#x41;", "&bogus", "&#1234567;", "&lt"] {
            for pad in 0..16 {
                for mb in ["工具", "Ü", "😀", "é", "\u{10FFFF}"] {
                    let s = format!("{ent}{}{}", "x".repeat(pad), mb.repeat(4));
                    let d = decode_entities(&s);
                    if ent == "&amp;" {
                        assert_eq!(d, format!("&{}", &s[5..]), "{s:?}");
                    } else if ent == "&#x41;" {
                        assert_eq!(d, format!("A{}", &s[6..]), "{s:?}");
                    } else if ent != "&#1234567;" {
                        assert_eq!(d, s, "{s:?}");
                    }
                }
            }
        }
    }

    /// The panic strings through the whole offline path: XML → `KeyEvent` → JSONL + timeline.
    #[test]
    fn xml_to_key_event_multibyte() {
        let now = format_time(Timestamp::now());
        let xml = format!(
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Kernel-Power"/><EventID>41</EventID><Level>1</Level><TimeCreated SystemTime="{now}"/><EventRecordID>9</EventRecordID><Computer>PC-工具</Computer></System><EventData><Data Name="a">{}</Data><Data Name="b">{}</Data><Data Name="c">{}</Data><Data Name="{}">attr</Data></EventData></Event>"#,
            PANIC_STRINGS[0].0, PANIC_STRINGS[1].0, PANIC_STRINGS[2].0, PANIC_STRINGS[0].0
        );
        let e = key_event_from_xml(&xml, "System", &Since::new(30), None, 0)
            .expect("parses")
            .expect("is a key event");
        assert_eq!(e.data["a"], PANIC_STRINGS[0].1);
        assert_eq!(e.data["b"], PANIC_STRINGS[1].1);
        assert_eq!(e.data["c"], PANIC_STRINGS[2].1);
        assert_eq!(e.data[PANIC_STRINGS[0].1], "attr");
        assert_eq!((e.computer.as_str(), e.record_id), ("PC-工具", 9));
        let line = serde_json::to_string(&e).unwrap();
        assert_eq!(serde_json::from_str::<KeyEvent>(&line).unwrap(), e);
        let t = timeline_line(&e);
        assert!(t.contains("a=R&D 工具 b=&Ünïcödé c=a &日本語"), "{t}");
        // Same strings in a provider name (quick_system bails on '&', full parse decodes).
        let xml2 = xml.replace("Microsoft-Windows-Kernel-Power", "Kernel&amp;Ünïcödé 工具");
        assert!(quick_system(&xml2).is_none());
        assert_eq!(
            key_event_from_xml(&xml2, "System", &Since::new(30), None, 0),
            Ok(None),
            "not a key event, but no panic"
        );
        assert_eq!(
            parse_event_xml(&xml2).unwrap().provider,
            "Kernel&Ünïcödé 工具"
        );
    }

    /// Random XML-ish strings mixing entities, tags and multi-byte chars: nothing panics.
    #[test]
    fn xml_fuzz_never_panics() {
        const TOKENS: &[&str] = &[
            "&",
            ";",
            "#",
            "x",
            "a",
            "1",
            "<",
            ">",
            "/",
            "=",
            "\"",
            "'",
            " ",
            "工",
            "Ü",
            "😀",
            "!",
            "[",
            "]",
            "?",
            "-",
            "&amp;",
            "&#x41;",
            "&#",
            "<Event>",
            "</Event>",
            "<System>",
            "</System>",
            "<Provider Name=\"",
            "<EventID>",
            "</EventID>",
            "<EventData>",
            "<Data Name='",
            "</Data>",
            "<![CDATA[",
            "]]>",
            "<!--",
            "-->",
            "<?x",
            "?>",
        ];
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let since = Since::new(30);
        for _ in 0..20_000 {
            let n = (next() % 40) as usize;
            let s: String = (0..n)
                .map(|_| TOKENS[(next() % TOKENS.len() as u64) as usize])
                .collect();
            let _ = decode_entities(&s);
            let _ = parse_event_xml(&s);
            let _ = quick_system(&s);
            let _ = key_event_from_xml(&s, "System", &since, None, 0);
        }
    }

    #[test]
    fn truncation_at_char_boundaries() {
        assert_eq!(char_prefix("", 0), None);
        assert_eq!(char_prefix("a", 0), Some(""));
        assert_eq!(char_prefix("日本語テキスト", 3), Some("日本語"));
        assert_eq!(char_prefix("日本語", 3), None);
        assert_eq!(char_prefix("😀😀😀", 2), Some("😀😀"));
        assert_eq!(char_prefix("a😀b", 1), Some("a"));
        assert_eq!(char_prefix("a😀b", 2), Some("a😀"));

        assert_eq!(floor_char_boundary("a工", 0), 0);
        assert_eq!(floor_char_boundary("a工", 2), 1);
        assert_eq!(floor_char_boundary("a工", 3), 1);
        assert_eq!(floor_char_boundary("a工", 4), 4);
        assert_eq!(floor_char_boundary("a工", 100), 4);
        assert_eq!(floor_char_boundary("😀", 3), 0);
        assert_eq!(floor_char_boundary("", 5), 0);

        // Timeline cut (200 chars) on emoji / CJK, at and around the limit.
        for unit in ["😀", "工", "é", "a"] {
            for n in [199, 200, 201, 400] {
                let s = unit.repeat(n);
                let cut = shorten(&s, TIMELINE_TEXT_CHARS);
                if n > TIMELINE_TEXT_CHARS {
                    assert_eq!(cut, format!("{}...", unit.repeat(TIMELINE_TEXT_CHARS)));
                } else {
                    assert_eq!(cut, s);
                }
                let mut e = ev("X", 1, "2026-01-01T00:00:00.000Z", 1);
                e.message = s;
                let line = timeline_line(&e);
                let text = line.split("X/1  ").nth(1).unwrap();
                let want = if n > TIMELINE_TEXT_CHARS {
                    TIMELINE_TEXT_CHARS + 3
                } else {
                    n
                };
                assert_eq!(text.chars().count(), want);
            }
        }

        // Data value cut (8192 chars).
        for unit in ["😀", "工", "a😀"] {
            for n in [MAX_DATA_VALUE_CHARS, MAX_DATA_VALUE_CHARS + 1] {
                let mut m = BTreeMap::new();
                let v = unit.repeat(n);
                insert_unique(&mut m, "k".into(), v.clone());
                let chars = v.chars().count();
                if chars > MAX_DATA_VALUE_CHARS {
                    let head: String = v.chars().take(MAX_DATA_VALUE_CHARS).collect();
                    assert_eq!(m["k"], format!("{head}...(truncated)"));
                } else {
                    assert_eq!(m["k"], v);
                }
            }
        }
        // ...and through the XML parser.
        let xml = format!(
            "<Event><System/><EventData><Data Name='x'>{}</Data></EventData></Event>",
            "工具😀".repeat(5000)
        );
        let p = parse_event_xml(&xml).unwrap();
        assert_eq!(
            p.data["x"].chars().count(),
            MAX_DATA_VALUE_CHARS + "...(truncated)".len()
        );
    }

    #[test]
    fn isolation_counts_panicking_items_as_bad() {
        let mut iso = Isolation::default();
        let mut ok = Vec::new();
        for i in 0..10 {
            if let Some(v) = iso.run(|| {
                if i == 3 || i == 7 {
                    panic!("bad event {i}");
                }
                i * 2
            }) {
                ok.push(v);
            }
        }
        assert_eq!(ok, [0, 2, 4, 8, 10, 12, 16, 18]);
        assert_eq!(iso.panics, 2);
        assert_eq!(iso.first.as_deref(), Some("bad event 3"));

        let ctx = test_ctx("evt-iso").scoped("Key events");
        let mut r = CollectorReport::default();
        iso.report(&ctx, &mut r, "events");
        assert!(r.warnings.is_empty());
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("2 bad events skipped") && n.contains("bad event 3")),
            "{r:?}"
        );
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn big_stack_thread() {
        // ~64 MB of stack: overflows a normal thread (1-8 MB), fits PARSER_STACK_BYTES.
        fn deep(n: u32) -> u64 {
            let buf = std::hint::black_box([n as u8; 4096]);
            if n == 0 {
                u64::from(buf[0])
            } else {
                deep(n - 1) + u64::from(buf[4095] & 1)
            }
        }
        assert_eq!(with_big_stack(|| deep(16_000)), Some(8_000));
        assert!(
            panic::catch_unwind(|| with_big_stack(|| -> u32 { panic!("inside") })).is_err(),
            "a panic on the parser thread is re-raised on the caller"
        );
    }

    #[test]
    fn soft_deadline_values() {
        let d = soft_deadline(Duration::from_secs(300)).unwrap();
        let lead = d - Instant::now();
        assert!(lead <= Duration::from_secs(280) && lead > Duration::from_secs(270));
        let d = soft_deadline(Duration::from_secs(10)).unwrap();
        let lead = d - Instant::now();
        assert!(lead <= Duration::from_secs(5) && lead > Duration::from_secs(4));
        let s = Stopper::never();
        assert!(!s.should_stop() && !s.deadline_hit());
    }

    /// A deadline that has already passed: both collectors stop at once, key_events.* are
    /// still written (empty) and the output is marked partial.
    #[test]
    fn soft_deadline_writes_partial_files() {
        let ctx = test_ctx("evt-deadline");
        let kctx = ctx.scoped("Key events");
        let stop = Stopper::new(&kctx, Some(Instant::now()));
        let r = run_key_events(&kctx, &stop).unwrap();
        assert!(r.notes.iter().any(|n| n == PARTIAL_NOTE), "{r:?}");
        assert!(
            r.warnings
                .iter()
                .any(|w| w.starts_with("soft deadline reached: ")),
            "{r:?}"
        );
        let jsonl = fs::read_to_string(ctx.staging.join(r"events\key_events.jsonl")).unwrap();
        assert_eq!(jsonl, "");
        assert!(ctx.staging.join(r"events\key_events.txt").is_file());

        let rctx = ctx.scoped("Event logs (raw)");
        let r = run_raw(&rctx, &Stopper::new(&rctx, Some(Instant::now())));
        assert!(r.notes.iter().any(|n| n == PARTIAL_NOTE), "{r:?}");
        assert!(rctx.files_of("Event logs (raw)").is_empty());

        // A deadline far away changes nothing.
        let r = run_raw(&rctx, &Stopper::never());
        assert!(!r.notes.iter().any(|n| n == PARTIAL_NOTE), "{r:?}");
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    /// Bytes of a real .evtx (System, last `days` days) exported from this machine.
    fn exported_system_evtx(days: u32) -> Vec<u8> {
        let dir = temp_dir("sample");
        let dst = dir.join("System.evtx");
        export_channel("System", &Since::new(days).xpath(), &dst).expect("export System");
        let bytes = fs::read(&dst).unwrap();
        let _ = fs::remove_dir_all(&dir);
        bytes
    }

    /// Deliberately damaged copies of a real .evtx (as from a failing disk): parsing them
    /// never panics or overflows the stack, whatever it manages to read.
    #[test]
    fn corrupted_evtx_does_not_crash() {
        let good = exported_system_evtx(7);
        const HEADER: usize = 0x1000;
        const CHUNK: usize = 0x10000;
        assert!(good.len() > HEADER, "export too small: {}", good.len());
        let chunks = (good.len() - HEADER).div_ceil(CHUNK);
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut variants: Vec<(String, Vec<u8>)> = Vec::new();
        for round in 0..6 {
            // Random byte flips all over the chunks (records, string/template tables).
            let mut b = good.clone();
            for _ in 0..(50 << round) {
                let i = HEADER + (rnd() as usize) % (b.len() - HEADER);
                b[i] ^= (rnd() as u8) | 1;
            }
            variants.push((format!("flips x{}", 50 << round), b));
        }
        // Garbage in every chunk header (offsets, record numbers, table pointers).
        let mut b = good.clone();
        for c in 0..chunks {
            let start = HEADER + c * CHUNK;
            for i in start + 8..(start + 0x200).min(b.len()) {
                b[i] = rnd() as u8;
            }
        }
        variants.push(("chunk headers".into(), b));
        // A zeroed 4 KiB hole in the middle of every chunk.
        let mut b = good.clone();
        for c in 0..chunks {
            let start = HEADER + c * CHUNK + CHUNK / 2;
            let end = (start + 0x1000).min(b.len());
            if start < end {
                b[start..end].fill(0);
            }
        }
        variants.push(("zeroed holes".into(), b));
        // Record bodies overwritten with 0xFF / repeated template-instance tokens.
        let mut b = good.clone();
        for (i, x) in b.iter_mut().enumerate().skip(HEADER + 0x200) {
            if i % 61 < 8 {
                *x = if i % 2 == 0 { 0x0C } else { 0xFF };
            }
        }
        variants.push(("token spam".into(), b));
        // Cut mid-chunk.
        variants.push((
            "truncated".into(),
            good[..HEADER + (good.len() - HEADER) / 2 + 333].to_vec(),
        ));

        let since = Since::new(3650);
        for (name, bytes) in variants {
            let mut out = Vec::new();
            let res = with_big_stack(|| {
                parse_evtx(
                    io::Cursor::new(bytes),
                    "System",
                    &since,
                    &Stopper::never(),
                    &mut out,
                )
            })
            .expect("parser thread started");
            match res {
                Ok(st) => eprintln!(
                    "{name}: {} records, {} bad ({} panics), parser panicked: {}, {} key events",
                    st.records,
                    st.bad,
                    st.isolation.panics,
                    st.parser_panicked,
                    out.len()
                ),
                Err(e) => eprintln!("{name}: rejected: {e:#}"),
            }
            assert!(out.iter().all(|e| e.channel == "System"));
        }
    }

    /// Offline mode end to end on a fake target holding a real System.evtx and a damaged
    /// Application.evtx: both collectors finish and write their files.
    #[test]
    fn offline_end_to_end_with_damaged_log() {
        use crate::ctx::Settings;
        use crate::target::Target;

        let good = exported_system_evtx(2);
        let root = temp_dir("offline-root");
        let logs = root.join(r"Windows\System32\winevt\Logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("System.evtx"), &good).unwrap();
        let mut bad = good.clone();
        for i in (0x1000..bad.len()).step_by(37) {
            bad[i] ^= 0xA5;
        }
        fs::write(logs.join("Application.evtx"), &bad).unwrap();

        let base = test_ctx("evt-offline");
        let mut settings: Settings = (*base).clone();
        settings.target = Target::Offline { root: root.clone() };
        let ctx = Ctx::new(settings).unwrap();

        let kctx = ctx.scoped("Key events");
        let r = run_key_events(&kctx, &Stopper::never()).unwrap();
        eprintln!("offline key events: {r:?}");
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("parsed 2 logs offline")),
            "{r:?}"
        );
        assert!(!r.notes.iter().any(|n| n == PARTIAL_NOTE));
        let jsonl = fs::read_to_string(ctx.staging.join(r"events\key_events.jsonl")).unwrap();
        for l in jsonl.lines() {
            let e: KeyEvent = serde_json::from_str(l).unwrap();
            assert!(is_key_event(&e.channel, &e.provider, e.event_id));
        }

        let rctx = ctx.scoped("Event logs (raw)");
        let r = run_raw(&rctx, &Stopper::never());
        assert!(
            r.notes.iter().any(|n| n.starts_with("copied 2 of ")),
            "{r:?}"
        );
        assert_eq!(
            fs::read(ctx.staging.join(r"events\raw\Application.evtx")).unwrap(),
            bad
        );

        // Deadline already passed, offline: partial, but the files are still written.
        let stop = Stopper::new(&kctx, Some(Instant::now()));
        let r = run_key_events(&kctx, &stop).unwrap();
        assert!(r.notes.iter().any(|n| n == PARTIAL_NOTE), "{r:?}");
        assert!(ctx.staging.join(r"events\key_events.jsonl").is_file());

        let _ = fs::remove_dir_all(&ctx.staging);
        let _ = fs::remove_dir_all(&root);
    }

    /// A passed deadline stops the evtx loop before the first record.
    #[test]
    fn parse_evtx_stops_at_deadline() {
        let good = exported_system_evtx(2);
        let ctx = test_ctx("evt-parse-stop");
        let stop = Stopper::new(&ctx, Some(Instant::now()));
        let mut out = Vec::new();
        let st = parse_evtx(
            io::Cursor::new(good),
            "System",
            &Since::new(3650),
            &stop,
            &mut out,
        )
        .unwrap();
        assert!(st.stopped && stop.deadline_hit());
        assert_eq!((st.records, out.len()), (0, 0));
        let _ = fs::remove_dir_all(&ctx.staging);
    }
}
