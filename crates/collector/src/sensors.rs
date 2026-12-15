//! Driver-free background sensor sampler: one CSV row every interval.
//!
//! Sources (each optional: a source that fails leaves its columns empty, nothing panics):
//! - PDH (`pdh.dll`, loaded at run time so a WinPE without it still starts the exe), English
//!   counter names via `PdhAddEnglishCounterW`:
//!   `\Processor Information(_Total)\% Processor Utility` (fallback
//!   `\Processor(_Total)\% Processor Time`), `... \% Processor Performance`,
//!   `... \Processor Frequency` (effective MHz = frequency x performance / 100) and
//!   `\Thermal Zone Information(*)\Temperature` (Kelvin, converted to C).
//! - `CallNtPowerInformation(ProcessorInformation)` (`powrprof.dll`, also loaded at run
//!   time): per logical processor current/max MHz. Many systems report a static value here.
//! - `GlobalMemoryStatusEx`: available physical memory and commit charge.
//!
//! Used by main.rs during collection (`system/sensors.csv` + `system/sensors_summary.json`)
//! and by the stress test (which reads [`Sampler::latest`] for live throttle/thermal checks).

use std::ffi::{CStr, c_void};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::HMODULE;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::GetActiveProcessorCount;
use windows::core::{PCSTR, PCWSTR};

use crate::runner::THREAD_PREFIX;

/// How long [`Sampler::stop`] waits for the sampling thread before giving up on it.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// One reading of every source. `None` / empty = that source is unavailable.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample {
    /// Milliseconds since [`Sampler::start`].
    pub t_ms: u64,
    /// `% Processor Utility` (may exceed 100 when boosting, like Task Manager's raw value).
    pub cpu_util_pct: Option<f64>,
    /// `% Processor Performance` (100 = nominal clock; > 100 = boost, < 100 = throttled/idle).
    pub cpu_perf_pct: Option<f64>,
    /// `Processor Frequency` x `% Processor Performance` / 100.
    pub effective_mhz: Option<f64>,
    /// Highest `MaxMhz` of `CallNtPowerInformation(ProcessorInformation)` (rated clock).
    pub max_mhz: Option<u32>,
    /// Lowest / highest per-processor `CurrentMhz` of the same call.
    pub min_core_mhz: Option<u32>,
    pub max_core_mhz: Option<u32>,
    /// ACPI thermal zones (instance name, degrees C), as reported (may be implausible).
    pub thermal_zones_c: Vec<(String, f64)>,
    pub avail_mem_mb: u64,
    /// Commit charge as % of the commit limit.
    pub commit_pct: f64,
    /// Wall clock time of the sample, RFC3339 UTC.
    pub time: String,
}

/// One ACPI thermal zone over the whole run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ZoneSummary {
    pub name: String,
    pub min_c: f64,
    pub max_c: f64,
    pub samples: usize,
    /// False for readings that can't be real (constant 27.8 C placeholder, < 5 C or > 125 C).
    pub plausible: bool,
    /// Why it is implausible, or "constant" when it never changed over >= 10 samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What [`Sampler::stop`] returns; written as `system/sensors_summary.json` by main.rs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SamplerSummary {
    pub samples: usize,
    pub interval_ms: u64,
    pub duration_ms: u64,
    /// Highest reading of the plausible thermal zones only.
    pub max_thermal_c: Option<f64>,
    pub min_effective_mhz: Option<f64>,
    pub max_effective_mhz: Option<f64>,
    pub avg_effective_mhz: Option<f64>,
    /// Rated clock (`MaxMhz`), for comparing with the effective clock.
    pub rated_mhz: Option<u32>,
    pub min_core_mhz: Option<u32>,
    pub max_core_mhz: Option<u32>,
    pub max_cpu_util_pct: Option<f64>,
    pub avg_cpu_util_pct: Option<f64>,
    pub min_cpu_perf_pct: Option<f64>,
    pub max_cpu_perf_pct: Option<f64>,
    pub min_avail_mem_mb: Option<u64>,
    pub max_commit_pct: Option<f64>,
    pub thermal_zones: Vec<ZoneSummary>,
    /// Sources that worked (`pdh`, `pdh-thermal`, `power`, `memory`).
    pub sources: Vec<String>,
    /// Sources that failed or anything else that went wrong (never fatal).
    pub errors: Vec<String>,
}

/// Background sampler; see the module docs.
pub struct Sampler {
    stop_tx: Option<mpsc::Sender<()>>,
    done_rx: Option<mpsc::Receiver<SamplerSummary>>,
    latest: Arc<Mutex<Option<Sample>>>,
    interval: Duration,
}

impl Sampler {
    /// Starts a background thread that appends one CSV row every `every` to `csv` (header
    /// first). Only creating the file can fail; every sensor source is optional.
    pub fn start(csv: &Path, every: Duration) -> io::Result<Sampler> {
        let every = every.max(Duration::from_millis(50));
        let file = File::create(csv)?;
        let latest = Arc::new(Mutex::new(None));
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let (done_tx, done_rx) = mpsc::channel::<SamplerSummary>();
        let shared = Arc::clone(&latest);
        thread::Builder::new()
            .name(format!("{THREAD_PREFIX}sensors"))
            .spawn(move || {
                let summary = run(BufWriter::new(file), every, &stop_rx, &shared);
                let _ = done_tx.send(summary);
            })?;
        Ok(Sampler {
            stop_tx: Some(stop_tx),
            done_rx: Some(done_rx),
            latest,
            interval: every,
        })
    }

    /// Stops the thread, flushes, returns a summary. Waits at most 10 s for the thread; a
    /// summary with an error is returned if it does not finish in time.
    pub fn stop(mut self) -> SamplerSummary {
        drop(self.stop_tx.take());
        let Some(rx) = self.done_rx.take() else {
            return SamplerSummary::default();
        };
        match rx.recv_timeout(STOP_TIMEOUT) {
            Ok(s) => s,
            Err(e) => SamplerSummary {
                interval_ms: self.interval.as_millis() as u64,
                errors: vec![format!("sampler thread did not stop: {e}")],
                ..Default::default()
            },
        }
    }

    /// Latest sample (for live throttle/thermal checks by the stress test).
    pub fn latest(&self) -> Option<Sample> {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        // Dropping the sender wakes the thread; it finishes on its own.
        drop(self.stop_tx.take());
    }
}

/// The sampling thread. Never panics on sensor errors.
fn run(
    mut out: BufWriter<File>,
    every: Duration,
    stop: &mpsc::Receiver<()>,
    latest: &Mutex<Option<Sample>>,
) -> SamplerSummary {
    let t0 = Instant::now();
    let mut acc = Acc::new(every);
    let mut src = Sources::init(&mut acc.errors);
    acc.sources = src.names();
    let zones = src.zone_names();
    if let Err(e) = out
        .write_all(csv_header(&zones).as_bytes())
        .and_then(|_| out.flush())
    {
        acc.errors.push(format!("writing the CSV header: {e}"));
    }
    let mut write_failed = false;
    let mut take = |src: &mut Sources, acc: &mut Acc, out: &mut BufWriter<File>| {
        let s = src.sample(t0);
        if !write_failed
            && let Err(e) = out
                .write_all(csv_row(&s, &zones).as_bytes())
                .and_then(|_| out.flush())
        {
            write_failed = true;
            acc.errors.push(format!("writing the CSV: {e}"));
        }
        acc.add(&s);
        *latest.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
    };
    let mut next = t0 + every;
    let mut last = None::<Instant>;
    loop {
        let wait = next.saturating_duration_since(Instant::now());
        match stop.recv_timeout(wait) {
            Err(RecvTimeoutError::Timeout) => {}
            // Stop requested (sender dropped or a message).
            _ => break,
        }
        take(&mut src, &mut acc, &mut out);
        last = Some(Instant::now());
        next += every;
        let now = Instant::now();
        if next < now {
            // Fell behind (slow PDH call, suspended machine): skip the missed slots.
            next = now + every;
        }
    }
    // A last row when the previous one is old (or there was none: short runs).
    if last.is_none_or(|l| l.elapsed() >= every / 2) {
        take(&mut src, &mut acc, &mut out);
    }
    let _ = out.flush();
    acc.finish(t0.elapsed())
}

// ---------------------------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------------------------

const CSV_FIXED: &str = "time,t_ms,cpu_util_pct,cpu_perf_pct,effective_mhz,max_mhz,min_core_mhz,max_core_mhz,avail_mem_mb,commit_pct";

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Header: the fixed columns, then `thermal_<zone>_c` per zone known at start.
fn csv_header(zones: &[String]) -> String {
    let mut h = CSV_FIXED.to_string();
    for z in zones {
        h.push(',');
        h.push_str(&csv_field(&format!("thermal_{z}_c")));
    }
    h.push('\n');
    h
}

fn csv_row(s: &Sample, zones: &[String]) -> String {
    fn f1(v: Option<f64>) -> String {
        v.map(|v| format!("{v:.1}")).unwrap_or_default()
    }
    fn u(v: Option<u32>) -> String {
        v.map(|v| v.to_string()).unwrap_or_default()
    }
    let mut cols = vec![
        csv_field(&s.time),
        s.t_ms.to_string(),
        f1(s.cpu_util_pct),
        f1(s.cpu_perf_pct),
        s.effective_mhz
            .map(|v| format!("{v:.0}"))
            .unwrap_or_default(),
        u(s.max_mhz),
        u(s.min_core_mhz),
        u(s.max_core_mhz),
        s.avail_mem_mb.to_string(),
        format!("{:.1}", s.commit_pct),
    ];
    for z in zones {
        cols.push(f1(s
            .thermal_zones_c
            .iter()
            .find(|(n, _)| n == z)
            .map(|(_, c)| *c)));
    }
    let mut line = cols.join(",");
    line.push('\n');
    line
}

// ---------------------------------------------------------------------------------------------
// Summary accumulator
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct MinMax {
    min: Option<f64>,
    max: Option<f64>,
    sum: f64,
    n: usize,
}

impl MinMax {
    fn add(&mut self, v: Option<f64>) {
        let Some(v) = v.filter(|v| v.is_finite()) else {
            return;
        };
        self.min = Some(self.min.map_or(v, |m| m.min(v)));
        self.max = Some(self.max.map_or(v, |m| m.max(v)));
        self.sum += v;
        self.n += 1;
    }
    fn avg(&self) -> Option<f64> {
        (self.n > 0).then(|| self.sum / self.n as f64)
    }
}

struct Acc {
    interval: Duration,
    samples: usize,
    eff: MinMax,
    util: MinMax,
    perf: MinMax,
    commit: MinMax,
    core: MinMax,
    rated: Option<u32>,
    min_avail: Option<u64>,
    /// name → readings
    zones: Vec<(String, Vec<f64>)>,
    sources: Vec<String>,
    errors: Vec<String>,
}

impl Acc {
    fn new(interval: Duration) -> Acc {
        Acc {
            interval,
            samples: 0,
            eff: MinMax::default(),
            util: MinMax::default(),
            perf: MinMax::default(),
            commit: MinMax::default(),
            core: MinMax::default(),
            rated: None,
            min_avail: None,
            zones: Vec::new(),
            sources: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn add(&mut self, s: &Sample) {
        self.samples += 1;
        self.eff.add(s.effective_mhz);
        self.util.add(s.cpu_util_pct);
        self.perf.add(s.cpu_perf_pct);
        self.core.add(s.min_core_mhz.map(f64::from));
        self.core.add(s.max_core_mhz.map(f64::from));
        if let Some(m) = s.max_mhz {
            self.rated = Some(self.rated.map_or(m, |r| r.max(m)));
        }
        if s.avail_mem_mb > 0 {
            self.commit.add(Some(s.commit_pct));
            self.min_avail = Some(
                self.min_avail
                    .map_or(s.avail_mem_mb, |m| m.min(s.avail_mem_mb)),
            );
        }
        for (name, c) in &s.thermal_zones_c {
            match self.zones.iter_mut().find(|(n, _)| n == name) {
                Some((_, v)) => v.push(*c),
                None => self.zones.push((name.clone(), vec![*c])),
            }
        }
    }

    fn finish(self, elapsed: Duration) -> SamplerSummary {
        let thermal_zones: Vec<ZoneSummary> = self
            .zones
            .iter()
            .map(|(name, v)| zone_summary(name, v))
            .collect();
        let max_thermal_c = thermal_zones
            .iter()
            .filter(|z| z.plausible)
            .map(|z| z.max_c)
            .fold(None, |a: Option<f64>, b| Some(a.map_or(b, |a| a.max(b))));
        SamplerSummary {
            samples: self.samples,
            interval_ms: self.interval.as_millis() as u64,
            duration_ms: elapsed.as_millis() as u64,
            max_thermal_c,
            min_effective_mhz: self.eff.min,
            max_effective_mhz: self.eff.max,
            avg_effective_mhz: self.eff.avg(),
            rated_mhz: self.rated,
            min_core_mhz: self.core.min.map(|v| v as u32),
            max_core_mhz: self.core.max.map(|v| v as u32),
            max_cpu_util_pct: self.util.max,
            avg_cpu_util_pct: self.util.avg(),
            min_cpu_perf_pct: self.perf.min,
            max_cpu_perf_pct: self.perf.max,
            min_avail_mem_mb: self.min_avail,
            max_commit_pct: self.commit.max,
            thermal_zones,
            sources: self.sources,
            errors: self.errors,
        }
    }
}

/// Firmware placeholder some boards report forever (301 K = 27.85 C, shown as 27.8).
fn is_placeholder(c: f64) -> bool {
    (c - 27.85).abs() < 0.11
}

fn zone_summary(name: &str, v: &[f64]) -> ZoneSummary {
    let min_c = v.iter().copied().fold(f64::INFINITY, f64::min);
    let max_c = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let constant = (max_c - min_c).abs() < 0.01;
    let note = if v.is_empty() {
        Some("no readings".to_string())
    } else if !(5.0..=125.0).contains(&min_c) || !(5.0..=125.0).contains(&max_c) {
        Some(format!(
            "implausible: {min_c:.1}..{max_c:.1} C is outside 5..125 C"
        ))
    } else if constant && is_placeholder(max_c) {
        Some("implausible: constant 27.8 C (firmware placeholder, not a sensor)".into())
    } else if constant && v.len() >= 10 {
        Some("constant".into())
    } else {
        None
    };
    ZoneSummary {
        name: name.to_string(),
        min_c: if v.is_empty() { 0.0 } else { min_c },
        max_c: if v.is_empty() { 0.0 } else { max_c },
        samples: v.len(),
        plausible: !note
            .as_deref()
            .is_some_and(|n| n.starts_with("implausible"))
            && !v.is_empty(),
        note,
    }
}

// ---------------------------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------------------------

/// Load a DLL from System32 only (never from the exe's directory).
fn load_system_dll(name: &str) -> Option<HMODULE> {
    let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `w` is NUL-terminated and outlives the call.
    unsafe { LoadLibraryExW(PCWSTR(w.as_ptr()), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()
}

/// Look up an export and type it as the function pointer `T`.
///
/// # Safety
/// `T` must be an `unsafe extern "system" fn` type matching the export's real signature.
unsafe fn sym<T: Copy>(h: HMODULE, name: &CStr) -> Option<T> {
    const { assert!(std::mem::size_of::<T>() == std::mem::size_of::<usize>()) };
    // SAFETY: `name` is NUL-terminated.
    let p = unsafe { GetProcAddress(h, PCSTR(name.as_ptr().cast())) }?;
    // SAFETY: same size (checked above); the caller guarantees the signature.
    Some(unsafe { std::mem::transmute_copy(&p) })
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PdhFmtValue {
    status: u32,
    /// The union's `doubleValue` (8-byte aligned, so the C layout has 4 bytes of padding).
    value: f64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PdhFmtItem {
    name: *const u16,
    value: PdhFmtValue,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessorPowerInformation {
    number: u32,
    max_mhz: u32,
    current_mhz: u32,
    mhz_limit: u32,
    max_idle_state: u32,
    current_idle_state: u32,
}

type PdhOpenQueryW = unsafe extern "system" fn(*const u16, usize, *mut isize) -> u32;
type PdhAddEnglishCounterW = unsafe extern "system" fn(isize, *const u16, usize, *mut isize) -> u32;
type PdhCollectQueryData = unsafe extern "system" fn(isize) -> u32;
type PdhGetFormattedCounterValue =
    unsafe extern "system" fn(isize, u32, *mut u32, *mut PdhFmtValue) -> u32;
type PdhGetFormattedCounterArrayW =
    unsafe extern "system" fn(isize, u32, *mut u32, *mut u32, *mut PdhFmtItem) -> u32;
type PdhCloseQuery = unsafe extern "system" fn(isize) -> u32;
type CallNtPowerInformation =
    unsafe extern "system" fn(i32, *const c_void, u32, *mut c_void, u32) -> i32;

const PDH_FMT_DOUBLE: u32 = 0x0000_0200;
const PDH_FMT_NOCAP100: u32 = 0x0000_8000;
const PDH_MORE_DATA: u32 = 0x8000_07D2;
const PDH_CSTATUS_VALID_DATA: u32 = 0;
const PDH_CSTATUS_NEW_DATA: u32 = 1;
/// `POWER_INFORMATION_LEVEL::ProcessorInformation`.
const PROCESSOR_INFORMATION: i32 = 11;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;

struct PdhApi {
    add: PdhAddEnglishCounterW,
    collect: PdhCollectQueryData,
    value: PdhGetFormattedCounterValue,
    array: PdhGetFormattedCounterArrayW,
    close: PdhCloseQuery,
}

struct Pdh {
    api: PdhApi,
    query: isize,
    util: Option<isize>,
    perf: Option<isize>,
    freq: Option<isize>,
    thermal: Option<isize>,
    zones: Vec<String>,
}

impl Drop for Pdh {
    fn drop(&mut self) {
        // SAFETY: `query` came from PdhOpenQueryW and is closed once.
        unsafe { (self.api.close)(self.query) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

impl Pdh {
    fn open(errors: &mut Vec<String>) -> Option<Pdh> {
        let Some(h) = load_system_dll("pdh.dll") else {
            errors.push("pdh.dll not available".into());
            return None;
        };
        // SAFETY: the types match the documented PDH signatures.
        let api = unsafe {
            (|| {
                Some((
                    sym::<PdhOpenQueryW>(h, c"PdhOpenQueryW")?,
                    PdhApi {
                        add: sym(h, c"PdhAddEnglishCounterW")?,
                        collect: sym(h, c"PdhCollectQueryData")?,
                        value: sym(h, c"PdhGetFormattedCounterValue")?,
                        array: sym(h, c"PdhGetFormattedCounterArrayW")?,
                        close: sym(h, c"PdhCloseQuery")?,
                    },
                ))
            })()
        };
        let Some((open, api)) = api else {
            errors.push("pdh.dll lacks the needed exports".into());
            return None;
        };
        let mut query = 0isize;
        // SAFETY: out-pointer to a local; NULL data source = live data.
        let st = unsafe { open(std::ptr::null(), 0, &mut query) };
        if st != 0 || query == 0 {
            errors.push(format!("PdhOpenQueryW failed: 0x{st:08X}"));
            return None;
        }
        let mut pdh = Pdh {
            api,
            query,
            util: None,
            perf: None,
            freq: None,
            thermal: None,
            zones: Vec::new(),
        };
        pdh.util = pdh
            .add(
                r"\Processor Information(_Total)\% Processor Utility",
                errors,
            )
            .or_else(|| pdh.add(r"\Processor(_Total)\% Processor Time", errors));
        pdh.perf = pdh.add(
            r"\Processor Information(_Total)\% Processor Performance",
            errors,
        );
        pdh.freq = pdh.add(
            r"\Processor Information(_Total)\Processor Frequency",
            errors,
        );
        pdh.thermal = pdh.add(r"\Thermal Zone Information(*)\Temperature", errors);
        if pdh.util.is_none() && pdh.perf.is_none() && pdh.freq.is_none() && pdh.thermal.is_none() {
            return None;
        }
        // Rate counters need two collections; this is the first.
        pdh.collect(errors);
        pdh.zones = pdh.thermal_values().into_iter().map(|(n, _)| n).collect();
        Some(pdh)
    }

    fn add(&self, path: &str, errors: &mut Vec<String>) -> Option<isize> {
        let w = wide(path);
        let mut c = 0isize;
        // SAFETY: `w` is NUL-terminated; out-pointer to a local.
        let st = unsafe { (self.api.add)(self.query, w.as_ptr(), 0, &mut c) };
        if st != 0 || c == 0 {
            errors.push(format!("PDH counter {path}: 0x{st:08X}"));
            return None;
        }
        Some(c)
    }

    fn collect(&self, errors: &mut Vec<String>) -> bool {
        // SAFETY: valid query handle.
        let st = unsafe { (self.api.collect)(self.query) };
        if st != 0 {
            if errors.len() < 20 {
                errors.push(format!("PdhCollectQueryData: 0x{st:08X}"));
            }
            return false;
        }
        true
    }

    fn value(&self, c: Option<isize>) -> Option<f64> {
        let c = c?;
        let mut v = PdhFmtValue::default();
        // SAFETY: valid counter handle; out-pointer to a local.
        let st = unsafe {
            (self.api.value)(
                c,
                PDH_FMT_DOUBLE | PDH_FMT_NOCAP100,
                std::ptr::null_mut(),
                &mut v,
            )
        };
        (st == 0
            && matches!(v.status, PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA)
            && v.value.is_finite())
        .then_some(v.value)
    }

    /// (instance, degrees C) of every thermal zone.
    fn thermal_values(&self) -> Vec<(String, f64)> {
        let Some(c) = self.thermal else {
            return Vec::new();
        };
        let fmt = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100;
        let (mut bytes, mut count) = (0u32, 0u32);
        // SAFETY: size query with a NULL buffer.
        let st = unsafe { (self.api.array)(c, fmt, &mut bytes, &mut count, std::ptr::null_mut()) };
        if st != PDH_MORE_DATA || bytes == 0 {
            return Vec::new();
        }
        // u64 storage keeps the items 8-byte aligned.
        let mut buf = vec![0u64; (bytes as usize).div_ceil(8) + 1];
        let mut size = (buf.len() * 8) as u32;
        // SAFETY: `buf` holds `size` bytes, aligned for PdhFmtItem.
        let st = unsafe {
            (self.api.array)(
                c,
                fmt,
                &mut size,
                &mut count,
                buf.as_mut_ptr().cast::<PdhFmtItem>(),
            )
        };
        if st != 0 {
            return Vec::new();
        }
        let max_items = buf.len() * 8 / std::mem::size_of::<PdhFmtItem>();
        let n = (count as usize).min(max_items);
        // SAFETY: PDH wrote `count` items at the start of `buf` (bounded by its size).
        let items = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<PdhFmtItem>(), n) };
        let mut out = Vec::new();
        for it in items {
            if !matches!(
                it.value.status,
                PDH_CSTATUS_VALID_DATA | PDH_CSTATUS_NEW_DATA
            ) || !it.value.value.is_finite()
            {
                continue;
            }
            // SAFETY: `name` points to a NUL-terminated string inside `buf` (or is NULL).
            let name = unsafe { wide_ptr_to_string(it.name) };
            out.push((name, it.value.value - 273.15));
        }
        out
    }
}

/// # Safety
/// `p` is NULL or points to a NUL-terminated UTF-16 string.
unsafe fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return "?".into();
    }
    let mut len = 0;
    // SAFETY: NUL-terminated per contract; bounded to 512 chars.
    while len < 512 && unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` chars were just read.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

struct Power {
    call: CallNtPowerInformation,
    count: usize,
}

impl Power {
    fn open(errors: &mut Vec<String>) -> Option<Power> {
        let Some(h) = load_system_dll("powrprof.dll") else {
            errors.push("powrprof.dll not available".into());
            return None;
        };
        // SAFETY: matches the documented signature (NTSTATUS = i32).
        let Some(call) = (unsafe { sym::<CallNtPowerInformation>(h, c"CallNtPowerInformation") })
        else {
            errors.push("CallNtPowerInformation not found".into());
            return None;
        };
        // SAFETY: plain query.
        let n = unsafe { GetActiveProcessorCount(0xFFFF) } as usize;
        let p = Power {
            call,
            count: n.clamp(1, 4096),
        };
        if p.read().is_none() {
            errors.push("CallNtPowerInformation(ProcessorInformation) failed".into());
            return None;
        }
        Some(p)
    }

    /// (max MhzMax, min CurrentMhz, max CurrentMhz)
    fn read(&self) -> Option<(u32, u32, u32)> {
        let mut n = self.count;
        for _ in 0..4 {
            let mut buf = vec![ProcessorPowerInformation::default(); n];
            let bytes = std::mem::size_of_val(buf.as_slice()) as u32;
            // SAFETY: `buf` holds `bytes` bytes.
            let st = unsafe {
                (self.call)(
                    PROCESSOR_INFORMATION,
                    std::ptr::null(),
                    0,
                    buf.as_mut_ptr().cast(),
                    bytes,
                )
            };
            if st == STATUS_BUFFER_TOO_SMALL {
                n *= 2;
                continue;
            }
            if st != 0 {
                return None;
            }
            let used: Vec<_> = buf.iter().filter(|p| p.max_mhz > 0).collect();
            let max = used.iter().map(|p| p.max_mhz).max()?;
            let lo = used.iter().map(|p| p.current_mhz).min()?;
            let hi = used.iter().map(|p| p.current_mhz).max()?;
            return Some((max, lo, hi));
        }
        None
    }
}

struct Sources {
    pdh: Option<Pdh>,
    power: Option<Power>,
    memory: bool,
}

impl Sources {
    fn init(errors: &mut Vec<String>) -> Sources {
        let pdh = Pdh::open(errors);
        let power = Power::open(errors);
        let memory = read_memory().is_some();
        if !memory {
            errors.push("GlobalMemoryStatusEx failed".into());
        }
        Sources { pdh, power, memory }
    }

    fn names(&self) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(p) = &self.pdh {
            v.push("pdh".to_string());
            if !p.zones.is_empty() {
                v.push("pdh-thermal".to_string());
            }
        }
        if self.power.is_some() {
            v.push("power".to_string());
        }
        if self.memory {
            v.push("memory".to_string());
        }
        v
    }

    fn zone_names(&self) -> Vec<String> {
        self.pdh
            .as_ref()
            .map(|p| p.zones.clone())
            .unwrap_or_default()
    }

    fn sample(&mut self, t0: Instant) -> Sample {
        let mut s = Sample {
            t_ms: t0.elapsed().as_millis() as u64,
            time: jiff::Timestamp::now()
                .round(jiff::Unit::Second)
                .unwrap_or(jiff::Timestamp::now())
                .to_string(),
            ..Default::default()
        };
        if let Some(p) = &self.pdh {
            let mut scratch = Vec::new();
            if p.collect(&mut scratch) {
                s.cpu_util_pct = p.value(p.util);
                s.cpu_perf_pct = p.value(p.perf);
                let freq = p.value(p.freq);
                s.effective_mhz = match (freq, s.cpu_perf_pct) {
                    (Some(f), Some(pc)) if f > 0.0 => Some(f * pc / 100.0),
                    _ => None,
                };
                s.thermal_zones_c = p.thermal_values();
            }
        }
        if let Some(pw) = &self.power
            && let Some((max, lo, hi)) = pw.read()
        {
            s.max_mhz = Some(max);
            s.min_core_mhz = Some(lo);
            s.max_core_mhz = Some(hi);
        }
        if self.memory
            && let Some((avail, commit)) = read_memory()
        {
            s.avail_mem_mb = avail;
            s.commit_pct = commit;
        }
        s
    }
}

/// (available physical MB, commit charge % of the commit limit)
fn read_memory() -> Option<(u64, f64)> {
    let mut m = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: out-pointer to a properly sized local.
    unsafe { GlobalMemoryStatusEx(&mut m) }.ok()?;
    let commit = if m.ullTotalPageFile > 0 {
        (m.ullTotalPageFile.saturating_sub(m.ullAvailPageFile)) as f64 * 100.0
            / m.ullTotalPageFile as f64
    } else {
        0.0
    };
    Some((m.ullAvailPhys / (1024 * 1024), commit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_plausibility() {
        let z = zone_summary("TZ0", &[27.85; 12]);
        assert!(!z.plausible, "{z:?}");
        assert!(z.note.unwrap().contains("27.8"));
        let z = zone_summary("TZ1", &[2.0, 3.0]);
        assert!(!z.plausible);
        let z = zone_summary("TZ2", &[45.0, 61.5, 50.0]);
        assert!(z.plausible && z.note.is_none());
        assert_eq!(z.max_c, 61.5);
        let z = zone_summary("TZ3", &[40.0; 10]);
        assert!(z.plausible);
        assert_eq!(z.note.as_deref(), Some("constant"));
    }

    #[test]
    fn summary_math_and_csv() {
        let mut acc = Acc::new(Duration::from_secs(2));
        for (eff, util, tz) in [(3000.0, 10.0, 40.0), (5000.0, 90.0, 70.0)] {
            acc.add(&Sample {
                effective_mhz: Some(eff),
                cpu_util_pct: Some(util),
                max_mhz: Some(4200),
                min_core_mhz: Some(4200),
                max_core_mhz: Some(4200),
                avail_mem_mb: 1000,
                commit_pct: 50.0,
                thermal_zones_c: vec![("TZ00".into(), tz), ("TZ01".into(), 27.85)],
                ..Default::default()
            });
        }
        let s = acc.finish(Duration::from_secs(4));
        assert_eq!(s.samples, 2);
        assert_eq!(s.min_effective_mhz, Some(3000.0));
        assert_eq!(s.max_effective_mhz, Some(5000.0));
        assert_eq!(s.avg_cpu_util_pct, Some(50.0));
        assert_eq!(s.rated_mhz, Some(4200));
        // TZ01 is the placeholder: only TZ00 counts.
        assert_eq!(s.max_thermal_c, Some(70.0));

        let zones = vec!["TZ00".to_string(), "a,b".to_string()];
        assert_eq!(
            csv_header(&zones),
            format!("{CSV_FIXED},thermal_TZ00_c,\"thermal_a,b_c\"\n")
        );
        let row = csv_row(
            &Sample {
                t_ms: 2000,
                time: "2026-12-13T10:00:00Z".into(),
                effective_mhz: Some(4321.4),
                thermal_zones_c: vec![("TZ00".into(), 41.25)],
                avail_mem_mb: 512,
                ..Default::default()
            },
            &zones,
        );
        assert_eq!(row, "2026-12-13T10:00:00Z,2000,,,4321,,,,512,0.0,41.2,\n");
    }

    /// Runs the real sources (no admin needed) for a moment.
    #[test]
    fn live_sampler_smoke() {
        let dir = std::env::temp_dir().join(format!(
            "crashlogs-test-sensors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("sensors.csv");
        let s = Sampler::start(&csv, Duration::from_millis(200)).expect("start");
        thread::sleep(Duration::from_millis(1100));
        let latest = s.latest().expect("a sample");
        assert!(latest.avail_mem_mb > 0, "{latest:?}");
        let sum = s.stop();
        assert!(sum.samples >= 3, "{sum:?}");
        assert!(sum.sources.iter().any(|x| x == "memory"), "{sum:?}");
        let text = std::fs::read_to_string(&csv).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("time,t_ms,"));
        assert_eq!(lines.len(), sum.samples + 1, "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
