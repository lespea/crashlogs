//! Reading the events: every raw `.evtx` in `events/raw/` (the `evtx` crate, JSON rendering,
//! several files in parallel on big-stack threads), plus `events/key_events.jsonl` for the
//! channels that have no readable raw log.
//!
//! Memory is bounded: only event types the analysis uses ([`super::classify::wanted`]) are
//! kept as [`Ev`] (at most [`MAX_KEEP_PER_KEY`] newest per provider/id, [`MAX_KEEP_TOTAL`]
//! overall); everything else only updates a counter ([`Counts`]). Time is bounded by a
//! deadline: whatever was read by then is used, and the report says it is partial.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, BufRead};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use jiff::Timestamp;
use serde_json::Value;

use super::classify::{self, Kind};
use crate::report::Archive;

/// Newest events kept per (provider, event id).
pub const MAX_KEEP_PER_KEY: usize = 20_000;
/// Events kept overall (the rest are only counted).
pub const MAX_KEEP_TOTAL: usize = 600_000;
/// Event times remembered at most (16 bytes each).
pub const MAX_TIMES: usize = 3_000_000;
/// Longest data value kept (chars).
const MAX_VALUE_CHARS: usize = 400;
/// Most data fields kept per event.
const MAX_FIELDS: usize = 64;
/// Max nesting walked in EventData/UserData.
const MAX_DEPTH: usize = 8;
/// Stack of a parser thread (the `evtx` crate can recurse deeply on corrupt input).
const PARSER_STACK_BYTES: usize = crate::collectors::eventlog::PARSER_STACK_BYTES;
/// Parallel parser threads at most.
const MAX_WORKERS: usize = 4;
/// key_events.jsonl lines longer than this are skipped.
const MAX_JSONL_LINE: usize = 1 << 20;

/// One event.
#[derive(Debug, Clone)]
pub struct Ev {
    pub time: Timestamp,
    pub channel: Arc<str>,
    pub provider: Arc<str>,
    pub id: u32,
    /// 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose, 0 unknown/LogAlways.
    pub level: u8,
    /// EventData / UserData as name → value, in document order. Unnamed values are
    /// `Data0`, `Data1`, ... (same convention as key_events.jsonl).
    pub data: Vec<(String, String)>,
    /// Rendered message (key_events.jsonl from a live run only; empty otherwise).
    pub message: String,
    /// What it is (set by [`Sink::push`] / [`Ev::classify`]).
    pub kind: Option<Kind>,
}

impl Ev {
    /// Set [`Ev::kind`] from the provider/id/data.
    pub fn classify(mut self) -> Ev {
        self.kind = classify::kind(&self);
        self
    }

    /// Value of field `k` (case-insensitive name match).
    pub fn get(&self, k: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    }

    /// First of several names that is present and non-empty.
    pub fn get_any(&self, ks: &[&str]) -> Option<&str> {
        ks.iter()
            .filter_map(|k| self.get(k))
            .find(|v| !v.trim().is_empty())
    }

    /// Unnamed value number `i` (`Data{i}`).
    pub fn pos(&self, i: usize) -> Option<&str> {
        self.get(&format!("Data{i}"))
    }

    /// Named field, else positional `i`.
    pub fn field(&self, name: &str, i: usize) -> Option<&str> {
        self.get(name)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| self.pos(i))
    }

    /// Text of the message after `label` up to the end of the line (live runs only).
    pub fn msg_after(&self, label: &str) -> Option<String> {
        let low = self.message.to_ascii_lowercase();
        let p = low.find(&label.to_ascii_lowercase())? + label.len();
        let rest = self.message.get(p..)?;
        let rest = rest.trim_start_matches([':', ' ', '\t']);
        let line = rest.lines().next().unwrap_or("").trim();
        (!line.is_empty()).then(|| line.to_string())
    }

    pub fn is(&self, provider: &str, id: u32) -> bool {
        self.id == id && self.provider.eq_ignore_ascii_case(provider)
    }
}

/// Counter of every event seen (kept or not), per (provider, id, level).
#[derive(Debug, Clone, Default)]
pub struct CountStat {
    pub channel: Arc<str>,
    pub count: u64,
    pub first: Option<Timestamp>,
    pub last: Option<Timestamp>,
}

pub type Counts = HashMap<(Arc<str>, u32, u8), CountStat>;

/// Per-file read result, for the markdown.
#[derive(Debug, Clone, Default)]
pub struct FileStat {
    pub file: String,
    pub channel: String,
    pub bytes: u64,
    pub records: u64,
    pub bad: u64,
    pub kept: u64,
    pub outside_window: u64,
    pub error: Option<String>,
    pub stopped: bool,
    pub panicked: bool,
    pub ms: u64,
}

/// Everything read.
#[derive(Debug, Default)]
pub struct Loaded {
    /// Kept events, sorted by time.
    pub events: Vec<Ev>,
    pub counts: Counts,
    pub files: Vec<FileStat>,
    /// Channels that came from key_events.jsonl (no readable raw log for them).
    pub fallback_channels: Vec<String>,
    /// key_events.jsonl lines used / bad.
    pub jsonl_used: u64,
    pub jsonl_bad: u64,
    /// Events dropped by the per-key / total caps (still counted).
    pub capped: u64,
    /// Stopped at the deadline.
    pub partial: bool,
    pub oldest: Option<Timestamp>,
    pub newest: Option<Timestamp>,
    /// Sorted time of every event read (capped at [`MAX_TIMES`]).
    pub times: Vec<Timestamp>,
}

/// Time window events must fall in (inclusive). `None` bounds = open.
#[derive(Debug, Clone, Copy, Default)]
pub struct Window {
    pub start: Option<Timestamp>,
    pub end: Option<Timestamp>,
}

impl Window {
    pub fn contains(&self, t: Timestamp) -> bool {
        self.start.is_none_or(|s| t >= s) && self.end.is_none_or(|e| t <= e)
    }
}

/// Channel name of a raw file name (`Microsoft-Windows-X%4Operational.evtx` → `.../Operational`).
pub fn channel_of_file(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let stem = name
        .get(..name.len().saturating_sub(5))
        .filter(|_| name.to_ascii_lowercase().ends_with(".evtx"))
        .unwrap_or(name);
    stem.replace("%4", "/")
}

/// Accumulates events from one source with the keep policy.
#[derive(Default)]
pub struct Sink {
    kept: HashMap<(Arc<str>, u32), VecDeque<Ev>>,
    kept_total: usize,
    pub counts: Counts,
    pub capped: u64,
    /// Time of every event (kept or not), for "last sign of life" before a crash.
    pub times: Vec<Timestamp>,
    interner: HashMap<String, Arc<str>>,
}

impl Sink {
    pub fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.interner.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        if self.interner.len() < 50_000 {
            self.interner.insert(s.to_string(), a.clone());
        }
        a
    }

    /// Count `ev`; keep it if the analysis wants it.
    pub fn push(&mut self, ev: Ev) {
        let st = self
            .counts
            .entry((ev.provider.clone(), ev.id, ev.level))
            .or_insert_with(|| CountStat {
                channel: ev.channel.clone(),
                ..Default::default()
            });
        st.count += 1;
        if self.times.len() < MAX_TIMES {
            self.times.push(ev.time);
        }
        st.first = Some(st.first.map_or(ev.time, |f| f.min(ev.time)));
        st.last = Some(st.last.map_or(ev.time, |l| l.max(ev.time)));
        let mut ev = ev;
        ev.kind = classify::kind(&ev);
        if ev.kind.is_none() {
            return;
        }
        let q = self.kept.entry((ev.provider.clone(), ev.id)).or_default();
        if q.len() >= MAX_KEEP_PER_KEY {
            // Keep the newest.
            if q.front().is_some_and(|f| f.time < ev.time) {
                q.pop_front();
                q.push_back(ev);
            }
            self.capped += 1;
            return;
        }
        if self.kept_total >= MAX_KEEP_TOTAL {
            self.capped += 1;
            return;
        }
        q.push_back(ev);
        self.kept_total += 1;
    }

    fn merge(&mut self, o: Sink) {
        for (k, v) in o.counts {
            let st = self.counts.entry(k).or_insert_with(|| CountStat {
                channel: v.channel.clone(),
                ..Default::default()
            });
            st.count += v.count;
            st.first = match (st.first, v.first) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            st.last = match (st.last, v.last) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        self.capped += o.capped;
        let room = MAX_TIMES.saturating_sub(self.times.len());
        self.times.extend(o.times.into_iter().take(room));
        for (k, v) in o.kept {
            let q = self.kept.entry(k).or_default();
            for e in v {
                if q.len() < MAX_KEEP_PER_KEY && self.kept_total < MAX_KEEP_TOTAL {
                    q.push_back(e);
                    self.kept_total += 1;
                } else {
                    self.capped += 1;
                }
            }
        }
    }

    pub fn into_events(mut self) -> (Vec<Ev>, Counts, u64, Vec<Timestamp>) {
        self.times.sort();
        let mut v: Vec<Ev> = self.kept.into_values().flatten().collect();
        v.sort_by(|a, b| a.time.cmp(&b.time).then(a.id.cmp(&b.id)));
        (v, self.counts, self.capped, self.times)
    }
}

/// Read everything. `deadline`: stop parsing then (partial result).
pub fn load(a: &Archive, window: Window, deadline: Instant) -> Loaded {
    let mut files: Vec<(String, u64)> = a
        .files("events/raw/")
        .into_iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(".evtx"))
        .map(|f| (f.to_string(), a.size(f).unwrap_or(0)))
        .collect();
    // Biggest first, so the parallel workers finish at about the same time.
    files.sort_by_key(|x| std::cmp::Reverse(x.1));

    let results: Mutex<Vec<(FileStat, Sink)>> = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    let workers = files.len().clamp(0, MAX_WORKERS);
    std::thread::scope(|s| {
        for i in 0..workers {
            let files = &files;
            let next = &next;
            let results = &results;
            let spawned = std::thread::Builder::new()
                .name(format!("report:evtx{i}"))
                .stack_size(PARSER_STACK_BYTES)
                .spawn_scoped(s, move || {
                    loop {
                        let n = next.fetch_add(1, Ordering::Relaxed);
                        let Some((rel, bytes)) = files.get(n) else {
                            break;
                        };
                        let mut sink = Sink::default();
                        let mut st = FileStat {
                            file: rel.clone(),
                            channel: channel_of_file(rel),
                            bytes: *bytes,
                            ..Default::default()
                        };
                        if Instant::now() >= deadline {
                            st.stopped = true;
                            st.error = Some("not read: time limit reached".into());
                        } else {
                            let t = Instant::now();
                            read_evtx_file(&a.path(rel), &mut st, &mut sink, window, deadline);
                            st.ms = t.elapsed().as_millis() as u64;
                        }
                        if let Ok(mut r) = results.lock() {
                            r.push((st, sink));
                        }
                    }
                });
            if spawned.is_err() {
                // Could not start a big-stack thread: the files are reported as not read.
                break;
            }
        }
    });
    let mut results = results.into_inner().unwrap_or_default();
    results.sort_by(|x, y| x.0.file.cmp(&y.0.file));

    let mut total = Sink::default();
    let mut out = Loaded::default();
    let mut covered: BTreeSet<String> = BTreeSet::new();
    let read: BTreeSet<&str> = results.iter().map(|(s, _)| s.file.as_str()).collect();
    for (rel, bytes) in &files {
        if !read.contains(rel.as_str()) {
            out.files.push(FileStat {
                file: rel.clone(),
                channel: channel_of_file(rel),
                bytes: *bytes,
                error: Some("not read: parser thread could not start".into()),
                ..Default::default()
            });
        }
    }
    for (st, sink) in results {
        if st.records > 0 && !st.stopped {
            covered.insert(st.channel.to_ascii_lowercase());
        }
        out.partial |= st.stopped;
        total.merge(sink);
        out.files.push(st);
    }

    // key_events.jsonl for channels without a (complete) raw log.
    if a.exists(crate::model::KEY_EVENTS_JSONL) {
        let mut used = BTreeSet::new();
        let (ok, bad) = read_key_events_jsonl(
            &a.path(crate::model::KEY_EVENTS_JSONL),
            &covered,
            window,
            &mut total,
            &mut used,
        );
        out.jsonl_used = ok;
        out.jsonl_bad = bad;
        out.fallback_channels = used.into_iter().collect();
    }

    let (events, counts, capped, times) = total.into_events();
    out.times = times;
    out.oldest = events.first().map(|e| e.time);
    out.newest = events.last().map(|e| e.time);
    for c in counts.values() {
        out.oldest = match (out.oldest, c.first) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        out.newest = match (out.newest, c.last) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }
    out.events = events;
    out.counts = counts;
    out.capped = capped;
    out
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".into())
}

/// Parse one .evtx into `sink`. Never panics (parser panics end the file).
fn read_evtx_file(
    path: &std::path::Path,
    st: &mut FileStat,
    sink: &mut Sink,
    window: Window,
    deadline: Instant,
) {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            st.error = Some(format!("cannot open: {e}"));
            return;
        }
    };
    let reader = io::BufReader::with_capacity(1 << 20, file);
    // Single-threaded: the crate's rayon threads would have small stacks.
    let settings = evtx::ParserSettings::new()
        .indent(false)
        .num_threads(1)
        .separate_json_attributes(false);
    let parser = match panic::catch_unwind(AssertUnwindSafe(|| {
        evtx::EvtxParser::from_read_seek(reader)
    })) {
        Ok(Ok(p)) => p.with_configuration(settings),
        Ok(Err(e)) => {
            st.error = Some(format!("not a readable .evtx: {e}"));
            return;
        }
        Err(p) => {
            st.error = Some(format!(
                "parser panicked on the header: {}",
                panic_text(&*p)
            ));
            st.panicked = true;
            return;
        }
    };
    let mut parser = parser;
    let channel_hint = st.channel.clone();
    let mut records = parser.records_json_value();
    let mut i = 0u64;
    loop {
        if i.is_multiple_of(256) && Instant::now() >= deadline {
            st.stopped = true;
            break;
        }
        i += 1;
        let next = match panic::catch_unwind(AssertUnwindSafe(|| records.next())) {
            Ok(n) => n,
            Err(p) => {
                st.panicked = true;
                st.error = Some(format!(
                    "parser panicked after {} records: {}",
                    st.records,
                    panic_text(&*p)
                ));
                break;
            }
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
        let fallback = Timestamp::from_nanosecond(rec.timestamp.as_nanosecond()).ok();
        let conv = panic::catch_unwind(AssertUnwindSafe(|| {
            ev_from_json(&rec.data, &channel_hint, fallback, sink)
        }));
        match conv {
            Ok(Some(ev)) => {
                if !window.contains(ev.time) {
                    st.outside_window += 1;
                    continue;
                }
                let wanted = classify::wanted(&ev);
                sink.push(ev);
                if wanted {
                    st.kept += 1;
                }
            }
            Ok(None) | Err(_) => st.bad += 1,
        }
    }
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().filter_map(scalar).collect();
            Some(parts.join(", "))
        }
        Value::Object(o) => o.get("#text").and_then(scalar),
    }
}

/// Cut to [`MAX_VALUE_CHARS`] on a char boundary.
pub fn cap_value(mut s: String) -> String {
    if s.len() > MAX_VALUE_CHARS
        && let Some((i, _)) = s.char_indices().nth(MAX_VALUE_CHARS)
    {
        s.truncate(i);
        s.push_str("...");
    }
    s
}

/// One rendered record (evtx JSON) → [`Ev`]. `None` if it has no `Event.System`.
pub fn ev_from_json(
    v: &Value,
    channel_hint: &str,
    fallback_time: Option<Timestamp>,
    sink: &mut Sink,
) -> Option<Ev> {
    let ev = v.get("Event")?;
    let sys = ev.get("System")?;
    let provider = sys
        .get("Provider")
        .and_then(|p| p.get("#attributes"))
        .and_then(|a| a.get("Name").or_else(|| a.get("EventSourceName")))
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = sys
        .get("EventID")
        .and_then(scalar)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|n| (n & 0xFFFF) as u32)
        .unwrap_or(0);
    let level = sys
        .get("Level")
        .and_then(scalar)
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    let time = sys
        .get("TimeCreated")
        .and_then(|t| t.get("#attributes"))
        .and_then(|a| a.get("SystemTime"))
        .and_then(Value::as_str)
        .and_then(|s| s.trim().parse::<Timestamp>().ok())
        .or(fallback_time)?;
    let channel = sys
        .get("Channel")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .unwrap_or(channel_hint);
    let mut data: Vec<(String, String)> = Vec::new();
    let mut unnamed = 0usize;
    if let Some(ed) = ev.get("EventData") {
        flatten_event_data(ed, &mut data, &mut unnamed);
    }
    if let Some(ud) = ev.get("UserData") {
        flatten_leaves(ud, "", 0, &mut data);
    }
    Some(Ev {
        time,
        channel: sink.intern(channel),
        provider: sink.intern(provider),
        id,
        level,
        data,
        message: String::new(),
        kind: None,
    })
}

fn push_field(data: &mut Vec<(String, String)>, k: String, v: String) {
    if data.len() >= MAX_FIELDS {
        return;
    }
    let mut key = k.clone();
    let mut n = 1;
    while data.iter().any(|(x, _)| *x == key) {
        n += 1;
        key = format!("{k}_{n}");
    }
    data.push((key, cap_value(v)));
}

fn flatten_event_data(ed: &Value, data: &mut Vec<(String, String)>, unnamed: &mut usize) {
    let mut positional = |v: &Value, data: &mut Vec<(String, String)>| match v {
        Value::Array(a) => {
            for x in a {
                let s = scalar(x).unwrap_or_default();
                push_field(data, format!("Data{}", *unnamed), s);
                *unnamed += 1;
            }
        }
        other => {
            if let Some(s) = scalar(other) {
                push_field(data, format!("Data{}", *unnamed), s);
                *unnamed += 1;
            }
        }
    };
    match ed {
        Value::Object(o) => {
            for (k, v) in o {
                match k.as_str() {
                    "#attributes" | "Binary" => {}
                    "Data" | "#text" => {
                        let inner = v.get("#text").unwrap_or(v);
                        positional(inner, data);
                    }
                    _ => match v {
                        Value::Object(_) if v.get("#text").is_none() => {
                            flatten_leaves(v, k, 1, data);
                        }
                        _ => {
                            if let Some(s) = scalar(v) {
                                push_field(data, k.clone(), s);
                            } else {
                                push_field(data, k.clone(), String::new());
                            }
                        }
                    },
                }
            }
        }
        Value::Array(_) | Value::String(_) | Value::Number(_) => positional(ed, data),
        _ => {}
    }
}

/// Leaves of a UserData-like tree as `name → text` (`name.attr` for attributes).
fn flatten_leaves(v: &Value, name: &str, depth: usize, data: &mut Vec<(String, String)>) {
    if depth > MAX_DEPTH || data.len() >= MAX_FIELDS {
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, c) in o {
                if k == "#attributes" {
                    if let Value::Object(attrs) = c {
                        for (ak, av) in attrs {
                            if ak == "xmlns" || ak.starts_with("xmlns:") {
                                continue;
                            }
                            if let Some(s) = scalar(av) {
                                push_field(data, format!("{name}.{ak}"), s);
                            }
                        }
                    }
                } else if k == "#text" {
                    if let Some(s) = scalar(c) {
                        push_field(data, name.to_string(), s);
                    }
                } else {
                    flatten_leaves(c, k, depth + 1, data);
                }
            }
        }
        Value::Array(a) => {
            for c in a.iter().take(MAX_FIELDS) {
                flatten_leaves(c, name, depth + 1, data);
            }
        }
        Value::Null => {}
        other => {
            if let Some(s) = scalar(other) {
                push_field(data, name.to_string(), s);
            }
        }
    }
}

fn cap_message(mut s: String) -> String {
    if s.len() > 4096 {
        let mut i = 4096;
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        s.truncate(i);
    }
    s
}

fn level_num(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 1,
        "error" => 2,
        "warning" => 3,
        "information" => 4,
        "verbose" => 5,
        other => other.parse().unwrap_or(0),
    }
}

/// key_events.jsonl → `sink`, only channels not in `covered` (lowercase). Returns (used, bad).
pub fn read_key_events_jsonl(
    path: &std::path::Path,
    covered: &BTreeSet<String>,
    window: Window,
    sink: &mut Sink,
    used_channels: &mut BTreeSet<String>,
) -> (u64, u64) {
    let Ok(f) = std::fs::File::open(path) else {
        return (0, 0);
    };
    let mut r = io::BufReader::new(f);
    let mut buf = Vec::new();
    let (mut ok, mut bad) = (0u64, 0u64);
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if buf.len() > MAX_JSONL_LINE {
            bad += 1;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(k) = serde_json::from_str::<crate::model::KeyEvent>(line) else {
            bad += 1;
            continue;
        };
        if covered.contains(&k.channel.to_ascii_lowercase()) {
            continue;
        }
        let Ok(time) = k.time.trim().parse::<Timestamp>() else {
            bad += 1;
            continue;
        };
        if !window.contains(time) {
            continue;
        }
        used_channels.insert(k.channel.clone());
        let mut data: Vec<(String, String)> = Vec::new();
        // BTreeMap order puts Data10 before Data2: restore numeric order for positionals.
        let mut named: Vec<(String, String)> = Vec::new();
        let mut pos: BTreeMap<usize, String> = BTreeMap::new();
        for (key, v) in k.data {
            match key
                .strip_prefix("Data")
                .and_then(|n| n.parse::<usize>().ok())
            {
                Some(n) => {
                    pos.insert(n, v);
                }
                None => named.push((key, v)),
            }
        }
        for (n, v) in pos {
            push_field(&mut data, format!("Data{n}"), v);
        }
        for (key, v) in named {
            push_field(&mut data, key, v);
        }
        let ev = Ev {
            time,
            channel: sink.intern(&k.channel),
            provider: sink.intern(&k.provider),
            id: k.event_id,
            level: level_num(&k.level),
            data,
            message: cap_message(k.message),
            kind: None,
        };
        sink.push(ev);
        ok += 1;
    }
    (ok, bad)
}
