//! Event logs → `events/` (see `model::EVENTS_RAW_DIR`, `KEY_EVENTS_JSONL`, `KEY_EVENTS_TXT`).
//!
//! Two collectors so the runner can run them in parallel:
//! - **"Event logs (raw)"**: live → `EvtExportLog` of every channel in [`EXPORT_CHANNELS`]
//!   limited with `ctx.since.xpath()` (Security only with `--include-security`; missing channels
//!   are a note, access denied a warning); offline → verbatim copy of the channel's `.evtx`
//!   from `<target>\Windows\System32\winevt\Logs`.
//! - **"Key events"**: live → `EvtQuery` (time window + key EventIDs) / `EvtRender` /
//!   `EvtFormatMessage`, filtered with `model::is_key_event`; offline → the `evtx` crate on the
//!   target's `.evtx` files (no message text). Both write `key_events.jsonl` and
//!   `key_events.txt`, sorted by time, at most [`MAX_PER_KEY`] newest events per
//!   (provider, event id).
//!
//! Every `EVT_HANDLE` lives in an [`EvtHandle`] (closed on drop). Nothing here panics on bad
//! input: unparsable records are counted and skipped.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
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
// Collector 1: raw .evtx
// =============================================================================================

struct RawEventLogs;

impl Collector for RawEventLogs {
    fn name(&self) -> &'static str {
        "Event logs (raw)"
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(600)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        if ctx.target.is_offline() {
            copy_raw_offline(ctx, &mut r);
        } else {
            export_raw_live(ctx, &mut r);
        }
        if !ctx.flags.include_security {
            r.note("Security log not collected (use --include-security)");
        }
        Ok(r)
    }
}

/// Live: `EvtExportLog` each channel into `events/raw/`.
fn export_raw_live(ctx: &Ctx, r: &mut CollectorReport) {
    let query = ctx.since.xpath();
    let channels = raw_channels(ctx);
    let mut exported = 0usize;
    let mut bytes = 0u64;
    let mut missing = Vec::new();
    let mut denied = Vec::new();
    for ch in &channels {
        if ctx.is_cancelled() {
            r.warn("run is shutting down: remaining channels not exported");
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
fn copy_raw_offline(ctx: &Ctx, r: &mut CollectorReport) {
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
    for ch in &channels {
        if ctx.is_cancelled() {
            r.warn("run is shutting down: remaining logs not copied");
            break;
        }
        let name = evtx_file_name(ch);
        let src = dir.join(&name);
        match fs::metadata(&src) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(*ch);
                continue;
            }
            _ => {}
        }
        match ctx.copy_capped(
            &src,
            &format!("{EVENTS_RAW_DIR}/{name}"),
            CopyLimits::UNLIMITED,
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
    if !missing.is_empty() {
        r.note(format!(
            "skipped {} not present on the target: {}",
            plural(missing.len(), "log"),
            missing.join(", ")
        ));
    }
    r.note(format!(
        "copied {copied} of {} logs ({:.1} MB) from {} (whole files, not limited to --days)",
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

    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let collected = if ctx.target.is_offline() {
            key_events_offline(ctx, &mut r)
        } else {
            key_events_live(ctx, &mut r)
        };
        let Some(events) = collected else {
            r.warn("no channel could be read: key_events.* not written");
            return Ok(r);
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
        Ok(r)
    }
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
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_string(),
    }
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
    t.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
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
}

/// `None` if no channel could be queried at all.
fn key_events_live(ctx: &Ctx, r: &mut CollectorReport) -> Option<Vec<KeyEvent>> {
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
    for ch in key_event_channels() {
        if ctx.is_cancelled() {
            r.warn("run is shutting down: remaining channels not queried");
            break;
        }
        let t = Instant::now();
        let before = out.len();
        let res =
            query_channel_key_events(ctx, ch, &render_ctx, &mut publishers, &mut stats, &mut out);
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

/// Query one channel newest-first and append its key events to `out`. Per (provider, id)
/// only the `MAX_PER_KEY` newest are rendered.
fn query_channel_key_events(
    ctx: &Ctx,
    channel: &str,
    render_ctx: &EvtHandle,
    publishers: &mut PublisherCache,
    stats: &mut LiveStats,
    out: &mut Vec<KeyEvent>,
) -> Result<(), EvtError> {
    let clauses = key_event_clauses(channel);
    if clauses.is_empty() {
        return Ok(());
    }
    // One query with every clause; if the XPath is rejected (too complex), smaller groups.
    let mut groups: Vec<Vec<String>> = vec![clauses.clone()];
    let mut seen_records: HashSet<u64> = HashSet::new();
    let mut per_key: HashMap<(String, u32), usize> = HashMap::new();
    let mut bufs = RenderBuffers::default();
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
            if ctx.is_cancelled() {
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
                stats.seen += 1;
                let sys = match render_system(render_ctx, ev, &mut bufs.values) {
                    Ok(s) => s,
                    Err(_) => {
                        stats.render_errors += 1;
                        continue;
                    }
                };
                if !is_key_event(channel, &sys.provider, sys.event_id) {
                    continue;
                }
                if !seen_records.insert(sys.record_id) {
                    continue;
                }
                if let Some(t) = sys.time
                    && !ctx.since.contains(t)
                {
                    continue;
                }
                let n = per_key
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
                        channel: channel.to_string(),
                        record_id: sys.record_id,
                        ..KeyEvent::default()
                    });
                    continue;
                }
                let (data, computer_xml) = match render_xml(ev, &mut bufs.xml) {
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
                let message = publishers.format(&sys.provider, ev, &mut bufs.message);
                stats.rendered += 1;
                out.push(KeyEvent {
                    time: sys.time.map(format_time).unwrap_or_default(),
                    channel: channel.to_string(),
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
        }
    }
    Ok(())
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

/// `None` if no log could be read at all.
fn key_events_offline(ctx: &Ctx, r: &mut CollectorReport) -> Option<Vec<KeyEvent>> {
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
    for ch in key_event_channels() {
        if ctx.is_cancelled() {
            r.warn("run is shutting down: remaining logs not parsed");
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
        match parse_evtx(file, ch, &ctx.since, &|| ctx.is_cancelled(), &mut out) {
            Ok(st) => {
                ok += 1;
                ctx.log(format!(
                    "{ch}: {} records, {} bad, {} key events in {:.1}s",
                    st.records,
                    st.bad,
                    out.len() - before,
                    t.elapsed().as_secs_f64()
                ));
                total.records += st.records;
                total.bad += st.bad;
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
    r.note(format!(
        "parsed {ok} logs offline: {} records, {} key events (no message text offline)",
        total.records,
        out.len()
    ));
    (ok > 0).then_some(out)
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct EvtxStats {
    /// Records read successfully.
    pub records: u64,
    /// Records the parser or our XML reader could not handle.
    pub bad: u64,
}

/// Parse one .evtx with the `evtx` crate; append the key events of `channel` inside `since`
/// to `out`. Bad records are counted, never fatal; only an unreadable file header is an error.
pub(crate) fn parse_evtx<R: io::Read + io::Seek>(
    reader: R,
    channel: &str,
    since: &Since,
    cancelled: &dyn Fn() -> bool,
    out: &mut Vec<KeyEvent>,
) -> Result<EvtxStats> {
    let settings = evtx::ParserSettings::new().indent(false);
    let mut parser = evtx::EvtxParser::from_read_seek(reader)
        .context("not a readable .evtx file")?
        .with_configuration(settings);
    let mut st = EvtxStats::default();
    for (i, rec) in parser.records().enumerate() {
        if i % 1024 == 0 && cancelled() {
            break;
        }
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                st.bad += 1;
                continue;
            }
        };
        st.records += 1;
        // Cheap pre-filter on provider + id before the full parse.
        if let Some((provider, id)) = quick_system(&rec.data)
            && !is_key_event(channel, &provider, id)
        {
            continue;
        }
        let p = match parse_event_xml(&rec.data) {
            Ok(p) => p,
            Err(_) => {
                st.bad += 1;
                continue;
            }
        };
        if !is_key_event(channel, &p.provider, p.event_id) {
            continue;
        }
        let time = p
            .time
            .or_else(|| Timestamp::from_nanosecond(rec.timestamp.as_nanosecond()).ok());
        if let Some(t) = time
            && !since.contains(t)
        {
            continue;
        }
        out.push(KeyEvent {
            time: time.map(format_time).unwrap_or_default(),
            channel: channel.to_string(),
            provider: p.provider,
            event_id: p.event_id,
            level: p.level.map(level_name).unwrap_or_default(),
            record_id: if p.record_id != 0 {
                p.record_id
            } else {
                rec.event_record_id
            },
            computer: p.computer,
            message: String::new(),
            data: p.data,
        });
    }
    Ok(st)
}

/// Provider name and EventID straight from the XML text, `None` if not obvious (then the
/// caller does the full parse).
fn quick_system(xml: &str) -> Option<(Cow<'_, str>, u32)> {
    let p = xml.find("<Provider ")?;
    let rest = &xml[p..];
    let end_tag = rest.find('>')?;
    let tag = &rest[..end_tag];
    let n = tag.find(" Name=\"")? + " Name=\"".len();
    let name_len = tag[n..].find('"')?;
    let name = &tag[n..n + name_len];
    if name.contains('&') {
        return None;
    }
    let e = xml.find("<EventID")?;
    let rest = &xml[e..];
    let gt = rest.find('>')?;
    let lt = rest[gt..].find('<')?;
    let id: u32 = rest[gt + 1..gt + lt].trim().parse().ok()?;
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
    let value = match value.char_indices().nth(MAX_DATA_VALUE_CHARS) {
        Some((i, _)) => format!("{}...(truncated)", &value[..i]),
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
    while pos < s.len() {
        let rest = &s[pos..];
        if !rest.starts_with('<') {
            let end = rest.find('<').unwrap_or(rest.len());
            let raw = &rest[..end];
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
                top.children
                    .push(XmlNode::Text(rest["<![CDATA[".len()..end].to_string()));
            }
            pos += end + 3;
        } else if rest.starts_with("<!") {
            pos += rest.find('>').ok_or("unterminated <!")? + 1;
        } else if let Some(after) = rest.strip_prefix("</") {
            let gt = after.find('>').ok_or("unterminated end tag")?;
            let name = local_name(after[..gt].trim());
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
/// it is self-closing, and the bytes consumed.
fn parse_start_tag(s: &str) -> Result<(XmlElem, bool, usize), String> {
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
        name: local_name(&s[name_start..i]),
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
        let aname = s[an_start..i].to_string();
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
        let value = decode_entities(&s[v_start..i]).into_owned();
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

fn decode_entities(s: &str) -> Cow<'_, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let semi = tail[..tail.len().min(12)].find(';');
        let decoded = semi.and_then(|semi| {
            let ent = &tail[1..semi];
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
        match decoded {
            Some((c, len)) => {
                out.push(c);
                rest = &tail[len..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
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

    /// Live export of System (last 2 days) read back with the offline parser: proves both
    /// paths on real data. Non-elevated users can read System.
    #[test]
    fn live_export_then_offline_parse() {
        let dir = std::env::temp_dir().join(format!(
            "crashlogs-evt-test-{}-{}",
            std::process::id(),
            Timestamp::now().as_millisecond()
        ));
        fs::create_dir_all(&dir).unwrap();
        let dst = dir.join(evtx_file_name("System"));
        let since = Since::new(2);
        export_channel("System", &since.xpath(), &dst).expect("export System");
        assert!(fs::metadata(&dst).unwrap().len() > 0);
        // Exporting again over an existing file works (stale file removed first).
        export_channel("System", &since.xpath(), &dst).expect("re-export System");

        let mut out = Vec::new();
        let f = open_shared(&dst).unwrap();
        let st = parse_evtx(f, "System", &Since::new(3650), &|| false, &mut out).unwrap();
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
                &|| false,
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
}
