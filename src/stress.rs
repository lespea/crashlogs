//! CPU/memory stability test, run after the evidence archive is finished (and synced:
//! `ArchiveWriter::finish` calls `File::sync_all` on every part before renaming it), or on
//! its own with `crashlogs stress [--minutes N]`.
//!
//! Three phases, time split 45/25/30 % of `--stress-minutes` (default 5):
//! 1. **memory**: logical CPUs - 1 threads, together ~`--stress-mem-pct` (70) % of the
//!    available RAM (VirtualAlloc per thread, halving on failure). Patterns: moving inversions
//!    (all 0/1 and walking ones), random-address XOR (applied twice = must restore the fill),
//!    block copy + compare between the two halves. All accesses are volatile.
//! 2. **mixed**: one thread per logical CPU; an integer hash chain over a 64 MiB buffer and an
//!    FMA-heavy f64 matrix kernel, both compared bit-exactly with references computed
//!    single-threaded (twice, must agree) before the load starts.
//! 3. **per-core**: one thread pinned to each logical CPU in turn (SetThreadGroupAffinity),
//!    in-cache verified math: catches Curve Optimizer / boost-clock errors on single cores.
//!
//! Every mismatch is counted; the first [`MAX_RECORDED`] per phase are recorded with thread,
//! logical CPU, offset, expected/actual value and flipped bits. Afterwards new WHEA-Logger
//! events in the System log are counted: any new one also fails the test.
//!
//! # `<archive base>-stress.txt`
//!
//! Written next to the archive (fallback: the other output locations), APPEND-ONLY, every
//! write followed by `File::sync_all`, so a crash mid-test leaves a file that says where it
//! stopped. Lines (`KEY value`; parsed by [`parse`]):
//!
//! ```text
//! crashlogs stability test
//! VERSION 0.1.0
//! HOST MYPC
//! ARCHIVE crashlogs-MYPC-20261213-153440.tar.zst      ("none" for `crashlogs stress`)
//! STARTED 2026-12-13T15:40:02Z
//! PLANNED 5 min: memory 135s (31 threads, 20.1 GiB), mixed 75s (32 threads), per-core 90s (32 logical CPUs)
//! WHEA_BEFORE 3 WHEA-Logger events in the System log
//! PHASE memory START 2026-12-13T15:40:03Z
//! ERROR memory: thread 3, CPU 7, moving inversions, offset 0x1234560, expected 0x..., actual 0x..., flipped bits 0x8 (1 bit)
//! NOTE memory: ...
//! PHASE memory END FAIL 135.0s, 1 error(s), 512.3 GiB verified (3.80 GiB/s)
//! THERMAL ABORT 96 C at 2026-12-13T15:41:00Z               (only when it happened)
//! THROTTLING clock at 42% of max for 10s or more             (only when it happened)
//! WHEA_DURING 0 (17:0 18:0 19:0 47:0)                         (or WHEA_DURING ? <error>)
//! CAUSE none|memory|cpu|whea|thermal
//! VERDICT <one line for the human>
//! FINISHED 2026-12-13T15:45:10Z RESULT: PASS|FAIL|ABORTED
//! ```
//!
//! A file without `FINISHED` means the PC crashed (or the window was closed) during the test.
//! The next run's "Previous stress tests" collector archives these files and analysis.rs
//! reports them.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use jiff::Timestamp;

use crate::cli::Cli;
use crate::ctx::human_bytes;
use crate::runner::THREAD_PREFIX;
use crate::target::{self, Detection};

/// Mismatches recorded in detail per phase (all are counted).
pub const MAX_RECORDED: u64 = 100;
/// Stop the test at this temperature (degrees C).
pub const THERMAL_ABORT_C: f64 = 95.0;
/// Effective/max clock ratio below which the CPU counts as throttling.
pub const THROTTLE_RATIO: f64 = 0.5;
/// How long the ratio must stay below [`THROTTLE_RATIO`] to be reported.
const THROTTLE_SUSTAINED: Duration = Duration::from_secs(10);
/// Env var for fault injection: `mem`, `mixed` or `core` flips one bit in that phase.
pub const INJECT_ENV: &str = "CRASHLOGS_STRESS_INJECT";
/// WHEA-Logger events are logged with a polling delay: wait this long after the load.
const WHEA_SETTLE: Duration = Duration::from_secs(5);

const MIB: usize = 1 << 20;
/// Words between stop-flag checks / progress accounting (512 KiB).
const CHUNK: usize = 1 << 16;
/// Smallest memory block a thread falls back to.
const MIN_REGION: usize = MIB;
/// Mixed-phase buffer per thread (upper bound).
const MIXED_BUF_MAX: usize = 64 * MIB;
/// Per-core phase in-cache integer buffer (fits in L2).
const CORE_BUF: usize = 256 * 1024;
/// FP kernel: matrix size and how many deterministic inputs cycle.
const FP_N: usize = 48;
const FP_SEEDS: usize = 8;

// =============================================================================================
// Win32 bits not covered by the windows crate features in Cargo.toml (kept local on purpose)
// =============================================================================================

mod ffi {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    pub struct SystemPowerStatus {
        pub ac_line_status: u8,
        pub battery_flag: u8,
        pub battery_life_percent: u8,
        pub system_status_flag: u8,
        pub battery_life_time: u32,
        pub battery_full_life_time: u32,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct ProcessorNumber {
        pub group: u16,
        pub number: u8,
        pub reserved: u8,
    }

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
        pub fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32)
        -> *mut c_void;
        pub fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
        pub fn GetCurrentProcessorNumberEx(out: *mut ProcessorNumber);
    }
}

/// True only when Windows reports "on battery" (ACLineStatus 0); unknown counts as AC.
pub fn on_battery() -> bool {
    let mut s = ffi::SystemPowerStatus::default();
    // SAFETY: `s` is a valid, writable SYSTEM_POWER_STATUS.
    let ok = unsafe { ffi::GetSystemPowerStatus(&mut s) } != 0;
    ok && s.ac_line_status == 0
}

/// (available physical, available commit) bytes.
fn mem_status() -> Option<(u64, u64)> {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut m = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `m` is a valid MEMORYSTATUSEX with dwLength set.
    unsafe { GlobalMemoryStatusEx(&mut m) }.ok()?;
    Some((m.ullAvailPhys, m.ullAvailPageFile))
}

/// Logical CPUs as (group, number), in global index order.
pub fn logical_cpus() -> Vec<(u16, u8)> {
    use windows::Win32::System::Threading::{
        GetActiveProcessorCount, GetActiveProcessorGroupCount,
    };
    let mut v = Vec::new();
    // SAFETY: plain queries without pointers.
    let groups = unsafe { GetActiveProcessorGroupCount() };
    for g in 0..groups {
        // SAFETY: as above.
        let n = unsafe { GetActiveProcessorCount(g) }.min(64);
        v.extend((0..n).map(|i| (g, i as u8)));
    }
    if v.is_empty() {
        let n = thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(64);
        v.extend((0..n).map(|i| (0u16, i as u8)));
    }
    v
}

/// First global CPU index of each processor group.
fn group_prefix() -> &'static [u32] {
    static PREFIX: OnceLock<Vec<u32>> = OnceLock::new();
    PREFIX.get_or_init(|| {
        let mut p: Vec<u32> = Vec::new();
        for (i, (g, _)) in logical_cpus().iter().enumerate() {
            while p.len() <= *g as usize {
                p.push(i as u32);
            }
        }
        p
    })
}

/// Global index of the logical CPU this thread runs on right now.
fn current_cpu() -> Option<u32> {
    let mut pn = ffi::ProcessorNumber::default();
    // SAFETY: `pn` is a valid PROCESSOR_NUMBER.
    unsafe { ffi::GetCurrentProcessorNumberEx(&mut pn) };
    group_prefix()
        .get(pn.group as usize)
        .map(|p| p + pn.number as u32)
}

/// Pin the calling thread to one logical CPU.
fn pin_current(group: u16, number: u8) -> bool {
    use windows::Win32::System::SystemInformation::GROUP_AFFINITY;
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadGroupAffinity};
    let ga = GROUP_AFFINITY {
        Mask: 1usize << number,
        Group: group,
        Reserved: [0; 3],
    };
    // SAFETY: `ga` outlives the call; the pseudo handle needs no closing.
    let ok = unsafe { SetThreadGroupAffinity(GetCurrentThread(), &ga, None) }.as_bool();
    if ok {
        // The scheduler moves the thread right away; give it a moment anyway.
        thread::yield_now();
    }
    ok
}

fn set_low_priority() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
    };
    // SAFETY: pseudo handle of the current thread.
    let _ = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
}

/// A committed block of u64 words, accessed only through volatile reads/writes.
struct Region {
    ptr: *mut u64,
    words: usize,
}

// SAFETY: the region is owned by exactly one thread at a time (moved, never shared).
unsafe impl Send for Region {}

impl Region {
    fn alloc(bytes: usize) -> Option<Region> {
        let bytes = bytes & !7;
        if bytes < 16 {
            return None;
        }
        // SAFETY: plain allocation request; the result is checked for null.
        let p = unsafe {
            ffi::VirtualAlloc(
                ptr::null_mut(),
                bytes,
                ffi::MEM_COMMIT | ffi::MEM_RESERVE,
                ffi::PAGE_READWRITE,
            )
        };
        (!p.is_null()).then_some(Region {
            ptr: p.cast(),
            words: bytes / 8,
        })
    }

    /// `bytes`, else halves down to [`MIN_REGION`].
    fn alloc_fallback(bytes: usize) -> Option<Region> {
        let mut b = bytes;
        loop {
            if let Some(r) = Region::alloc(b) {
                return Some(r);
            }
            if b / 2 < MIN_REGION {
                return None;
            }
            b /= 2;
        }
    }

    #[inline(always)]
    fn get(&self, i: usize) -> u64 {
        debug_assert!(i < self.words);
        // SAFETY: every caller passes i < self.words; the memory is committed and owned.
        unsafe { ptr::read_volatile(self.ptr.add(i)) }
    }

    #[inline(always)]
    fn set(&self, i: usize, v: u64) {
        debug_assert!(i < self.words);
        // SAFETY: as in `get`.
        unsafe { ptr::write_volatile(self.ptr.add(i), v) }
    }

    fn bytes(&self) -> usize {
        self.words * 8
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from VirtualAlloc and is released exactly once.
        unsafe {
            ffi::VirtualFree(self.ptr.cast::<c_void>(), 0, ffi::MEM_RELEASE);
        }
    }
}

// =============================================================================================
// Configuration
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Memory,
    Mixed,
    Core,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Phase::Memory => "memory",
            Phase::Mixed => "mixed",
            Phase::Core => "per-core",
        }
    }
    fn title(self) -> &'static str {
        match self {
            Phase::Memory => "Memory test",
            Phase::Mixed => "CPU+memory load",
            Phase::Core => "Per-core test",
        }
    }
}

/// Fault injection (testing only): flip one bit in the given phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inject {
    Mem,
    Mixed,
    Core,
}

impl Inject {
    pub fn parse(s: &str) -> Option<Inject> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mem" | "memory" => Some(Inject::Mem),
            "mixed" => Some(Inject::Mixed),
            "core" | "per-core" => Some(Inject::Core),
            _ => None,
        }
    }
    pub fn from_env() -> Option<Inject> {
        Inject::parse(&std::env::var(INJECT_ENV).ok()?)
    }
    fn phase(self) -> Phase {
        match self {
            Inject::Mem => Phase::Memory,
            Inject::Mixed => Phase::Mixed,
            Inject::Core => Phase::Core,
        }
    }
}

/// Thermal / clock readings during the test. The real implementation is the sensors
/// sampler; [`NoMonitor`] reports nothing.
pub trait Monitor {
    /// Hottest current temperature in degrees C (CPU package or thermal zone).
    fn thermal_c(&self) -> Option<f64>;
    /// Effective clock / max clock (1.0 = full speed).
    fn clock_ratio(&self) -> Option<f64>;
}

pub struct NoMonitor;

/// [`Monitor`] backed by the background [`crate::sensors::Sampler`].
struct SamplerMonitor<'a>(&'a crate::sensors::Sampler);

/// A thermal-zone reading that can be real (not the 27.85 C firmware placeholder).
fn plausible_zone_c(c: f64) -> bool {
    (5.0..=125.0).contains(&c) && (c - 27.85).abs() > 0.01
}

impl Monitor for SamplerMonitor<'_> {
    fn thermal_c(&self) -> Option<f64> {
        let s = self.0.latest()?;
        s.thermal_zones_c
            .iter()
            .map(|(_, c)| *c)
            .filter(|c| plausible_zone_c(*c))
            .reduce(f64::max)
    }
    fn clock_ratio(&self) -> Option<f64> {
        let s = self.0.latest()?;
        let max = f64::from(s.max_mhz.filter(|m| *m > 0)?);
        Some(s.effective_mhz? / max)
    }
}

/// One `SENSORS ...` line for the stress file.
fn sensor_line(s: &crate::sensors::SamplerSummary) -> String {
    let f = |v: Option<f64>| v.map_or("?".to_string(), |x| format!("{x:.0}"));
    let zones = if s.thermal_zones.is_empty() {
        "no ACPI thermal zones".to_string()
    } else {
        s.thermal_zones
            .iter()
            .map(|z| {
                format!(
                    "{} {:.0}-{:.0} C{}",
                    z.name,
                    z.min_c,
                    z.max_c,
                    if z.plausible { "" } else { " (implausible)" }
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "SENSORS {} samples: effective clock {}-{} MHz (avg {}, rated {}), load max {}%, {}",
        s.samples,
        f(s.min_effective_mhz),
        f(s.max_effective_mhz),
        f(s.avg_effective_mhz),
        s.rated_mhz.map_or("?".to_string(), |m| m.to_string()),
        f(s.max_cpu_util_pct),
        zones
    )
}
impl Monitor for NoMonitor {
    fn thermal_c(&self) -> Option<f64> {
        None
    }
    fn clock_ratio(&self) -> Option<f64> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    /// "5 min" / "30s": used in the verdict.
    pub label: String,
    pub memory: Duration,
    pub mixed: Duration,
    pub core: Duration,
    pub mem_threads: usize,
    pub mem_bytes_per_thread: usize,
    pub mixed_threads: usize,
    pub mixed_buf_bytes: usize,
    /// Logical CPUs for the per-core phase, in order.
    pub cpus: Vec<(u16, u8)>,
    pub inject: Option<Inject>,
    /// Report progress through [`crate::ui`] (console status line or the window).
    pub progress: bool,
    /// Set to stop the test early (the window's "Skip test" / close button,
    /// [`request_cancel`]): the result is then CANCELLED (unless errors were found).
    pub cancel: Arc<AtomicBool>,
}

impl Plan {
    /// The real plan for `minutes` (45/25/30 % split) and `mem_pct` % of the available RAM.
    pub fn new(minutes: u32, mem_pct: u32) -> Plan {
        let total = Duration::from_secs(u64::from(minutes) * 60);
        let cpus = logical_cpus();
        let n = cpus.len().max(1);
        let mem_threads = n.saturating_sub(1).max(1);
        let (avail, commit) = mem_status().unwrap_or((1 << 30, 1 << 30));
        let want = avail / 100 * u64::from(mem_pct.min(90));
        // Leave commit headroom: never ask for more than 80% of the available commit.
        let total_bytes = want.min(commit / 10 * 8);
        let per = ((total_bytes / mem_threads as u64) as usize & !(MIB - 1)).max(MIN_REGION);
        let mixed_buf = ((avail / 4 / n as u64) as usize & !(MIB - 1)).clamp(MIB, MIXED_BUF_MAX);
        let memory = total * 45 / 100;
        let mixed = total * 25 / 100;
        Plan {
            label: format!("{minutes} min"),
            memory,
            mixed,
            core: total.saturating_sub(memory + mixed),
            mem_threads,
            mem_bytes_per_thread: per,
            mixed_threads: n,
            mixed_buf_bytes: mixed_buf,
            cpus,
            inject: Inject::from_env(),
            progress: true,
            cancel: Arc::default(),
        }
    }

    pub fn total(&self) -> Duration {
        self.memory + self.mixed + self.core
    }

    pub fn describe(&self) -> String {
        format!(
            "{}: memory {}s ({} threads, {}), mixed {}s ({} threads), per-core {}s ({} logical CPUs)",
            self.label,
            self.memory.as_secs(),
            self.mem_threads,
            human_bytes((self.mem_bytes_per_thread * self.mem_threads) as u64),
            self.mixed.as_secs(),
            self.mixed_threads,
            self.core.as_secs(),
            self.cpus.len()
        )
    }
}

// =============================================================================================
// Results
// =============================================================================================

#[derive(Debug, Clone)]
pub struct Mismatch {
    pub phase: Phase,
    pub thread: usize,
    pub cpu: Option<u32>,
    pub test: &'static str,
    pub offset: u64,
    pub expected: u64,
    pub actual: u64,
}

impl Mismatch {
    pub fn line(&self) -> String {
        let flip = self.expected ^ self.actual;
        let n = flip.count_ones();
        format!(
            "ERROR {}: thread {}, CPU {}, {}, offset 0x{:x}, expected 0x{:016x}, actual 0x{:016x}, flipped bits 0x{flip:x} ({n} bit{})",
            self.phase.name(),
            self.thread,
            self.cpu.map_or("?".into(), |c| c.to_string()),
            self.test,
            self.offset,
            self.expected,
            self.actual,
            if n == 1 { "" } else { "s" }
        )
    }
}

#[derive(Debug, Clone)]
pub struct PhaseOutcome {
    pub phase: Phase,
    pub planned: Duration,
    pub elapsed: Duration,
    pub errors: u64,
    pub recorded: Vec<Mismatch>,
    /// Bytes verified (memory) or chained (mixed/per-core).
    pub work_bytes: u64,
    /// Kernel results compared.
    pub checks: u64,
    pub notes: Vec<String>,
    /// Per-core phase: global CPU index → errors.
    pub cpu_errors: BTreeMap<u32, u64>,
    /// Set when the phase was stopped early (thermal).
    pub aborted: Option<String>,
    /// Stopped early by the person running the test.
    pub cancelled: bool,
}

impl PhaseOutcome {
    fn status(&self) -> &'static str {
        if self.errors > 0 {
            "FAIL"
        } else if self.cancelled {
            "CANCELLED"
        } else if self.aborted.is_some() {
            "ABORTED"
        } else {
            "PASS"
        }
    }

    pub fn end_line(&self) -> String {
        let secs = self.elapsed.as_secs_f64();
        let mut s = format!(
            "PHASE {} END {} {secs:.1}s, {} error(s)",
            self.phase.name(),
            self.status(),
            self.errors
        );
        match self.phase {
            Phase::Memory => s.push_str(&format!(
                ", {} verified ({:.2} GiB/s)",
                human_bytes(self.work_bytes),
                self.work_bytes as f64 / (1u64 << 30) as f64 / secs.max(0.001)
            )),
            _ => s.push_str(&format!(
                ", {} checks, {} chained",
                self.checks,
                human_bytes(self.work_bytes)
            )),
        }
        if !self.cpu_errors.is_empty() {
            let list: Vec<String> = self
                .cpu_errors
                .iter()
                .map(|(c, n)| format!("{c} (x{n})"))
                .collect();
            s.push_str(&format!(", failed CPUs: {}", list.join(", ")));
        }
        s
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WheaCount {
    pub total: u32,
    pub by_id: BTreeMap<u32, u32>,
}

impl WheaCount {
    fn id(&self, id: u32) -> u32 {
        self.by_id.get(&id).copied().unwrap_or(0)
    }
}

/// WHEA-Logger event IDs counted individually.
const WHEA_IDS: [u32; 4] = [17, 18, 19, 47];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    None,
    Memory,
    Cpu,
    Whea,
    Thermal,
}

impl Cause {
    pub fn name(self) -> &'static str {
        match self {
            Cause::None => "none",
            Cause::Memory => "memory",
            Cause::Cpu => "cpu",
            Cause::Whea => "whea",
            Cause::Thermal => "thermal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// PASS | FAIL | ABORTED | CANCELLED (window closed / Ctrl+C)
    pub result: &'static str,
    pub cause: Cause,
    pub verdict: String,
}

pub const MEMORY_VERDICT: &str = "Memory/memory-controller instability likely: disable EXPO/XMP (or lower the RAM speed) and test again";

/// The verdict from the phase results, the WHEA events logged during the test and a
/// thermal abort.
pub fn judge(
    phases: &[PhaseOutcome],
    whea: Option<&WheaCount>,
    thermal: Option<&str>,
    label: &str,
) -> Judgement {
    let errs = |p: Phase| -> u64 {
        phases
            .iter()
            .filter(|x| x.phase == p)
            .map(|x| x.errors)
            .sum()
    };
    let (mem, mixed, core) = (errs(Phase::Memory), errs(Phase::Mixed), errs(Phase::Core));
    let whea_mem = whea.map_or(0, |w| w.id(19) + w.id(47));
    let whea_all = whea.map_or(0, |w| w.total);
    let mut cpus: Vec<u32> = phases
        .iter()
        .flat_map(|p| p.cpu_errors.keys().copied())
        .collect();
    cpus.sort_unstable();
    cpus.dedup();
    let cpu_list = if cpus.is_empty() {
        "?".to_string()
    } else {
        cpus.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let core_verdict = format!(
        "CPU core instability on logical CPU(s) {cpu_list}: reduce Curve Optimizer/PBO/overclock"
    );
    let fail = |cause, verdict| Judgement {
        result: "FAIL",
        cause,
        verdict,
    };
    if mem > 0 || whea_mem > 0 || (mixed > 0 && core == 0) {
        let mut v = MEMORY_VERDICT.to_string();
        if core > 0 {
            v.push_str(&format!(". Also: {core_verdict}"));
        }
        return fail(Cause::Memory, v);
    }
    if core > 0 {
        let mut v = core_verdict;
        if mixed > 0 {
            v.push_str(" (the mixed CPU+memory load failed too)");
        }
        return fail(Cause::Cpu, v);
    }
    if whea_all > 0 {
        return fail(
            Cause::Whea,
            format!(
                "Windows logged {whea_all} hardware error(s) (WHEA) during the test: the PC is not stable at these settings. Load BIOS defaults (EXPO/XMP and PBO/overclock off) and test again"
            ),
        );
    }
    if let Some(t) = thermal {
        return Judgement {
            result: "ABORTED",
            cause: Cause::Thermal,
            verdict: format!(
                "Test stopped: {t}. The CPU is overheating: check the CPU cooler, fans and thermal paste, then test again"
            ),
        };
    }
    Judgement {
        result: "PASS",
        cause: Cause::None,
        verdict: format!(
            "No errors in {label}. This does NOT prove the PC is stable (memory errors can take hours to show)"
        ),
    }
}

// =============================================================================================
// stress.txt writer and parser
// =============================================================================================

/// The stress file of the running test, for [`on_console_close`].
static ACTIVE_LOG: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
/// Set once the console handler wrote the CANCELLED line: no more writes after it.
static CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Closing the window / Ctrl+C / logoff / shutdown during the test: append a CANCELLED
/// FINISHED line so the next run doesn't mistake it for a crash. A real crash (BSOD, freeze,
/// power loss) never gets here, so it still leaves the file without FINISHED.
unsafe extern "system" fn on_console_close(_ctrl: u32) -> windows::core::BOOL {
    mark_cancelled("window closed or Ctrl+C");
    // Not handled: let Windows end the process as usual.
    windows::core::BOOL(0)
}

/// Append `FINISHED <now> RESULT: CANCELLED (<why>)` to the running test's file (once) and
/// stop all further writes to it: the process is about to be ended from outside.
fn mark_cancelled(why: &str) {
    let path = ACTIVE_LOG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(p) = path
        && !CANCELLED.swap(true, std::sync::atomic::Ordering::SeqCst)
        && let Ok(mut f) = OpenOptions::new().append(true).open(&p)
    {
        let _ = writeln!(f, "FINISHED {} RESULT: CANCELLED ({why})", Timestamp::now());
        let _ = f.sync_all();
    }
}

/// Logoff/shutdown while the window is up (WM_ENDSESSION): like closing the console.
pub fn session_ending() {
    mark_cancelled("logoff or shutdown");
}

/// Cancel flag of the test that is running now (see [`request_cancel`]).
static ACTIVE_CANCEL: std::sync::Mutex<Option<Arc<AtomicBool>>> = std::sync::Mutex::new(None);

/// Stop the running stability test gracefully (the window's "Skip test" button or close
/// box): the workers stop, the phase is logged as CANCELLED and the file ends with
/// `FINISHED <t> RESULT: CANCELLED (skipped by user)` (or FAIL if errors were already
/// found). No-op when no test is running.
pub fn request_cancel() {
    if let Some(c) = ACTIVE_CANCEL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
    {
        c.store(true, Ordering::SeqCst);
    }
}

fn set_active_cancel(c: Option<&Arc<AtomicBool>>) {
    *ACTIVE_CANCEL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = c.cloned();
}

/// Mark `log` as the running test's file (None = test over) and install the handler once.
fn set_active_log(path: Option<&Path>) {
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        // SAFETY: the handler is a plain extern fn that lives for the whole process.
        unsafe {
            let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(
                Some(on_console_close),
                true,
            );
        }
    });
    *ACTIVE_LOG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = path.map(Path::to_path_buf);
}

/// Append-only, fsynced after every write. Write errors are remembered, never fatal.
pub struct StressLog {
    path: Option<PathBuf>,
    file: Option<File>,
    pub write_error: Option<String>,
}

impl StressLog {
    /// Create `name` in the first directory where that works.
    pub fn create(dirs: &[PathBuf], name: &str) -> StressLog {
        let mut last = None;
        for d in dirs {
            let p = d.join(name);
            match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)
            {
                Ok(f) => {
                    return StressLog {
                        path: Some(p),
                        file: Some(f),
                        write_error: None,
                    };
                }
                Err(e) => last = Some(format!("{}: {e}", p.display())),
            }
        }
        StressLog {
            path: None,
            file: None,
            write_error: Some(last.unwrap_or_else(|| "no output directory".into())),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn lines<S: AsRef<str>>(&mut self, lines: &[S]) {
        if CANCELLED.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let Some(f) = &mut self.file else { return };
        let mut buf = String::new();
        for l in lines {
            buf.push_str(l.as_ref());
            buf.push('\n');
        }
        let res = f.write_all(buf.as_bytes()).and_then(|()| f.sync_all());
        if let Err(e) = res
            && self.write_error.is_none()
        {
            self.write_error = Some(e.to_string());
        }
    }

    pub fn line(&mut self, s: impl AsRef<str>) {
        self.lines(&[s]);
    }
}

/// A parsed `-stress.txt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StressFile {
    pub archive: Option<String>,
    pub started: Option<String>,
    pub planned: Option<String>,
    pub finished: Option<String>,
    /// PASS | FAIL | ABORTED | CANCELLED (window closed / Ctrl+C)
    pub result: Option<String>,
    pub cause: Option<String>,
    pub verdict: Option<String>,
    /// Phases that were started, in order.
    pub phases_started: Vec<String>,
    /// `PHASE x END ...` lines without the `PHASE ` prefix.
    pub phases_ended: Vec<String>,
    pub error_lines: usize,
    pub thermal_abort: Option<String>,
    pub throttling: Option<String>,
    pub whea_during: Option<String>,
    /// `NOTE fault injection active`: a deliberate test, not a real error.
    pub injected: bool,
}

impl StressFile {
    pub fn started_time(&self) -> Option<Timestamp> {
        self.started.as_deref()?.trim().parse().ok()
    }
    /// The phase that was running when the file stopped (no END line).
    pub fn running_phase(&self) -> Option<&str> {
        let last = self.phases_started.last()?;
        let ended = self
            .phases_ended
            .iter()
            .any(|l| l.split_whitespace().next() == Some(last.as_str()));
        (!ended).then_some(last.as_str())
    }
}

pub fn parse(text: &str) -> StressFile {
    let mut f = StressFile::default();
    for raw in text.lines() {
        let l = raw.trim();
        let (key, rest) = l.split_once(' ').unwrap_or((l, ""));
        let rest = rest.trim().to_string();
        match key {
            "ARCHIVE" => f.archive = Some(rest),
            "STARTED" => f.started = Some(rest),
            "PLANNED" => f.planned = Some(rest),
            "CAUSE" => f.cause = Some(rest),
            "VERDICT" => f.verdict = Some(rest),
            "WHEA_DURING" => f.whea_during = Some(rest),
            "THROTTLING" => f.throttling = Some(rest),
            "THERMAL" => f.thermal_abort = Some(rest),
            "ERROR" => f.error_lines += 1,
            "NOTE" if rest.starts_with("fault injection") => f.injected = true,
            "PHASE" => {
                let mut w = rest.split_whitespace();
                match (w.next(), w.next()) {
                    (Some(name), Some("START")) => f.phases_started.push(name.to_string()),
                    (Some(_), Some("END")) => f.phases_ended.push(rest.clone()),
                    _ => {}
                }
            }
            "FINISHED" => {
                let (t, res) = match rest.split_once("RESULT:") {
                    Some((t, r)) => (t.trim().to_string(), Some(r.trim().to_string())),
                    None => (rest.clone(), None),
                };
                f.finished = Some(t);
                f.result = res;
            }
            _ => {}
        }
    }
    f
}

/// `<archive file name without .tar.zst>-stress.txt`.
pub fn stress_file_name(archive: &Path) -> String {
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crashlogs".into());
    let stem = name.strip_suffix(".tar.zst").unwrap_or(&name);
    format!("{stem}-stress.txt")
}

/// Does `name` look like a file written by [`StressLog`]?
pub fn is_stress_file_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.starts_with("crashlogs-") && l.ends_with("-stress.txt")
}

/// `strftime` in UTC without the panic `to_string()` would have on a formatting error.
fn fmt_utc(t: Timestamp, f: &str) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if write!(s, "{}", t.strftime(f)).is_err() {
        return t.to_string();
    }
    s
}

fn now_utc() -> String {
    fmt_utc(Timestamp::now(), "%Y-%m-%dT%H:%M:%SZ")
}

// =============================================================================================
// Workers
// =============================================================================================

#[derive(Default)]
struct Ctl {
    stop: AtomicBool,
    errors: AtomicU64,
    recorded: AtomicU64,
    work_bytes: AtomicU64,
    checks: AtomicU64,
    /// Per-core phase: index (in the plan's CPU list) being tested.
    current: AtomicU32,
    /// Fault injection still pending.
    inject: AtomicBool,
}

struct Reporter {
    ctl: Arc<Ctl>,
    tx: Option<mpsc::Sender<Mismatch>>,
    phase: Phase,
    thread: usize,
}

impl Reporter {
    /// For computing references: own control block, nothing is reported anywhere.
    fn detached(phase: Phase) -> Reporter {
        Reporter {
            ctl: Arc::new(Ctl::default()),
            tx: None,
            phase,
            thread: 0,
        }
    }

    #[inline(always)]
    fn stopped(&self) -> bool {
        self.ctl.stop.load(Ordering::Relaxed)
    }

    fn take_inject(&self) -> bool {
        self.ctl.inject.swap(false, Ordering::Relaxed)
    }

    fn work(&self, bytes: usize) {
        self.ctl
            .work_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cold]
    fn report(&self, test: &'static str, offset: u64, expected: u64, actual: u64) {
        self.ctl.errors.fetch_add(1, Ordering::Relaxed);
        if self.ctl.recorded.fetch_add(1, Ordering::Relaxed) < MAX_RECORDED
            && let Some(tx) = &self.tx
        {
            let _ = tx.send(Mismatch {
                phase: self.phase,
                thread: self.thread,
                cpu: current_cpu(),
                test,
                offset,
                expected,
                actual,
            });
        }
    }
}

#[derive(Default)]
struct WorkerOut {
    notes: Vec<String>,
    cpu_errors: Vec<(u32, u64)>,
}

#[inline(always)]
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

struct XorShift(u64);

impl XorShift {
    #[inline(always)]
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Write `f(i)` to every word; false if stopped.
fn fill(reg: &Region, r: &Reporter, f: impl Fn(usize) -> u64) -> bool {
    let n = reg.words;
    let mut s = 0;
    while s < n {
        if r.stopped() {
            return false;
        }
        let e = (s + CHUNK).min(n);
        for i in s..e {
            reg.set(i, f(i));
        }
        s = e;
    }
    true
}

/// Moving inversions with pattern `p`: fill p; ascending check p / write !p; descending
/// check !p / write p.
fn moving_inversions(reg: &Region, p: u64, r: &Reporter) {
    let n = reg.words;
    if !fill(reg, r, |_| p) {
        return;
    }
    if r.take_inject() {
        let i = n / 2;
        reg.set(i, reg.get(i) ^ (1 << 3));
    }
    let test = if p == 0 || p == !0 {
        "moving inversions 0/1"
    } else {
        "moving inversions walking ones"
    };
    let mut s = 0;
    while s < n {
        if r.stopped() {
            return;
        }
        let e = (s + CHUNK).min(n);
        for i in s..e {
            let v = reg.get(i);
            if v != p {
                r.report(test, (i * 8) as u64, p, v);
            }
            reg.set(i, !p);
        }
        r.work((e - s) * 8);
        s = e;
    }
    let mut e = n;
    while e > 0 {
        if r.stopped() {
            return;
        }
        let s = e.saturating_sub(CHUNK);
        for i in (s..e).rev() {
            let v = reg.get(i);
            if v != !p {
                r.report(test, (i * 8) as u64, !p, v);
            }
            reg.set(i, p);
        }
        r.work((e - s) * 8);
        e = s;
    }
}

/// Fill with a hash of the index, XOR random words with random values, replay the same
/// sequence (restores the fill), verify.
fn random_xor(reg: &Region, seed: u64, r: &Reporter) {
    let n = reg.words;
    if !fill(reg, r, |i| mix(i as u64 ^ seed)) {
        return;
    }
    for _ in 0..2 {
        let mut rng = XorShift(seed | 1);
        let mut k = 0;
        while k < n {
            if r.stopped() {
                return;
            }
            let e = (k + CHUNK).min(n);
            for _ in k..e {
                let idx = (rng.next() % n as u64) as usize;
                let v = rng.next();
                reg.set(idx, reg.get(idx) ^ v);
            }
            k = e;
        }
    }
    let mut s = 0;
    while s < n {
        if r.stopped() {
            return;
        }
        let e = (s + CHUNK).min(n);
        for i in s..e {
            let want = mix(i as u64 ^ seed);
            let v = reg.get(i);
            if v != want {
                r.report("random-address XOR", (i * 8) as u64, want, v);
            }
        }
        r.work((e - s) * 8);
        s = e;
    }
}

/// Fill the first half, copy it to the second half, compare both with the expected values.
fn block_copy(reg: &Region, seed: u64, r: &Reporter) {
    let half = reg.words / 2;
    if half == 0 {
        return;
    }
    let mut s = 0;
    while s < half {
        if r.stopped() {
            return;
        }
        let e = (s + CHUNK).min(half);
        for i in s..e {
            reg.set(i, mix(i as u64 ^ seed));
        }
        s = e;
    }
    let mut s = 0;
    while s < half {
        if r.stopped() {
            return;
        }
        let e = (s + CHUNK).min(half);
        // SAFETY: [s, e) and [half + s, half + e) are inside the region and don't overlap.
        unsafe { ptr::copy_nonoverlapping(reg.ptr.add(s), reg.ptr.add(half + s), e - s) };
        s = e;
    }
    let mut s = 0;
    while s < half {
        if r.stopped() {
            return;
        }
        let e = (s + CHUNK).min(half);
        for i in s..e {
            let want = mix(i as u64 ^ seed);
            let a = reg.get(i);
            let b = reg.get(half + i);
            if a != want {
                r.report("block copy (source)", (i * 8) as u64, want, a);
            }
            if b != want {
                r.report("block copy (copy)", ((half + i) * 8) as u64, want, b);
            }
        }
        r.work((e - s) * 16);
        s = e;
    }
}

fn memory_worker(r: Reporter, bytes: usize) -> WorkerOut {
    set_low_priority();
    let mut out = WorkerOut::default();
    let Some(reg) = Region::alloc_fallback(bytes) else {
        out.notes.push(format!(
            "thread {}: could not allocate {} (not tested)",
            r.thread,
            human_bytes(bytes as u64)
        ));
        return out;
    };
    if reg.bytes() < bytes {
        out.notes.push(format!(
            "thread {}: only {} of {} could be allocated",
            r.thread,
            human_bytes(reg.bytes() as u64),
            human_bytes(bytes as u64)
        ));
    }
    let mut round: u64 = 0;
    while !r.stopped() {
        let seed = mix(round ^ ((r.thread as u64) << 32));
        match round % 4 {
            0 => moving_inversions(&reg, 0, &r),
            1 => moving_inversions(&reg, 1u64 << ((round / 4 + r.thread as u64) % 64), &r),
            2 => random_xor(&reg, seed, &r),
            _ => block_copy(&reg, seed, &r),
        }
        round += 1;
    }
    out
}

/// Data-dependent random walk over the region: every step's address depends on the
/// previous value. `None` if stopped.
fn int_chain(reg: &Region, steps: usize, seed: u64, r: &Reporter) -> Option<u64> {
    let n = reg.words as u64;
    let mut idx = (seed % n) as usize;
    let mut acc = seed;
    let mut s = 0;
    while s < steps {
        if r.stopped() {
            return None;
        }
        let e = (s + CHUNK).min(steps);
        for k in s..e {
            let v = reg.get(idx);
            acc = (acc ^ v)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(23)
                ^ k as u64;
            idx = (acc % n) as usize;
        }
        r.work((e - s) * 8);
        s = e;
    }
    Some(acc)
}

const INT_SEED: u64 = 0x005E_ED0F_C4A5_4106;

fn chain_steps(words: usize) -> usize {
    (words / 2).clamp(1, 8 << 20)
}

/// Fill + chain; `None` if stopped.
fn int_round(reg: &Region, r: &Reporter) -> Option<u64> {
    if !fill(reg, r, |i| mix(i as u64 ^ INT_SEED)) {
        return None;
    }
    int_chain(reg, chain_steps(reg.words), INT_SEED, r)
}

/// Reference integer result for a buffer of `bytes`: computed twice (must agree, else a
/// third time and the majority wins). `None` if the buffer can't be allocated.
fn int_reference(bytes: usize) -> Option<u64> {
    let reg = Region::alloc(bytes)?;
    let r = Reporter::detached(Phase::Mixed);
    let a = int_round(&reg, &r)?;
    let b = int_round(&reg, &r)?;
    if a == b {
        return Some(a);
    }
    let c = int_round(&reg, &r)?;
    Some(if c == b { b } else { a })
}

#[inline(always)]
fn fp_body<const FMA: bool>(seed: u64) -> u64 {
    let mut a = [0f64; FP_N * FP_N];
    let mut b = [0f64; FP_N * FP_N];
    let mut c = [0f64; FP_N * FP_N];
    let unit = |x: u64| (x >> 11) as f64 * (1.0 / (1u64 << 53) as f64) * 2.0 - 1.0;
    for i in 0..FP_N * FP_N {
        a[i] = unit(mix(seed ^ i as u64));
        b[i] = unit(mix(!seed ^ (i as u64) << 1));
    }
    let scale = 1.0 / FP_N as f64;
    for _rep in 0..4 {
        for i in 0..FP_N {
            for j in 0..FP_N {
                let mut acc = 0.0f64;
                for k in 0..FP_N {
                    let x = a[i * FP_N + k];
                    let y = b[k * FP_N + j];
                    acc = if FMA { x.mul_add(y, acc) } else { x * y + acc };
                }
                c[i * FP_N + j] = acc;
            }
        }
        for i in 0..FP_N * FP_N {
            a[i] = c[i] * scale;
        }
    }
    c.iter()
        .fold(seed, |h, v| mix(h ^ v.to_bits()).rotate_left(7))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn fp_fma(seed: u64) -> u64 {
    fp_body::<true>(seed)
}

fn fp_plain(seed: u64) -> u64 {
    fp_body::<false>(seed)
}

fn use_fma() -> bool {
    static FMA: OnceLock<bool> = OnceLock::new();
    *FMA.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            std::arch::is_x86_feature_detected!("fma")
                && std::arch::is_x86_feature_detected!("avx2")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    })
}

/// The FP kernel (FMA path when the CPU has it; references use the same path).
fn fp_kernel(seed: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if use_fma() {
        // SAFETY: the CPU supports AVX2 and FMA (checked at runtime).
        return unsafe { fp_fma(seed) };
    }
    fp_plain(seed)
}

fn fp_seed(k: usize) -> u64 {
    mix(0xF00D ^ k as u64)
}

/// Reference FP results, each computed twice (majority of three on disagreement).
fn fp_references() -> [u64; FP_SEEDS] {
    let mut out = [0u64; FP_SEEDS];
    for (k, o) in out.iter_mut().enumerate() {
        let a = fp_kernel(fp_seed(k));
        let b = fp_kernel(fp_seed(k));
        *o = if a == b {
            a
        } else {
            let c = fp_kernel(fp_seed(k));
            if c == b { b } else { a }
        };
    }
    out
}

/// One FP check; reports and returns false on mismatch.
fn fp_check(k: usize, refs: &[u64; FP_SEEDS], r: &Reporter, inject: bool) -> bool {
    let s = k % FP_SEEDS;
    let mut got = fp_kernel(fp_seed(s));
    if inject {
        got ^= 1 << 7;
    }
    r.ctl.checks.fetch_add(1, Ordering::Relaxed);
    if got != refs[s] {
        r.report("FP matrix kernel", s as u64, refs[s], got);
        return false;
    }
    true
}

fn mixed_worker(
    r: Reporter,
    buf_bytes: usize,
    int_ref: Option<u64>,
    fp_refs: [u64; FP_SEEDS],
) -> WorkerOut {
    set_low_priority();
    let mut out = WorkerOut::default();
    // Exactly the reference size, or no integer part (a smaller buffer gives another result).
    let reg = match int_ref {
        Some(_) => Region::alloc(buf_bytes),
        None => None,
    };
    if reg.is_none() {
        out.notes.push(format!(
            "thread {}: no {} buffer, FP kernel only",
            r.thread,
            human_bytes(buf_bytes as u64)
        ));
    }
    let mut k = r.thread;
    while !r.stopped() {
        if let (Some(reg), Some(want)) = (&reg, int_ref) {
            match int_round(reg, &r) {
                Some(got) => {
                    r.ctl.checks.fetch_add(1, Ordering::Relaxed);
                    if got != want {
                        r.report("integer hash chain", 0, want, got);
                    }
                }
                None => break,
            }
        }
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(100) && !r.stopped() {
            let inject = r.take_inject();
            fp_check(k, &fp_refs, &r, inject);
            k += 1;
        }
    }
    out
}

fn core_worker(
    r: Reporter,
    cpus: Vec<(u16, u8)>,
    slice: Duration,
    small_ref: Option<u64>,
    fp_refs: [u64; FP_SEEDS],
) -> WorkerOut {
    set_low_priority();
    let mut out = WorkerOut::default();
    let reg = small_ref.and_then(|_| Region::alloc(CORE_BUF));
    let inject_at = if cpus.len() > 1 { 1 } else { 0 };
    let mut not_pinned: Vec<String> = Vec::new();
    for (idx, &(g, n)) in cpus.iter().enumerate() {
        if r.stopped() {
            break;
        }
        r.ctl.current.store(idx as u32, Ordering::Relaxed);
        let global = group_prefix()
            .get(g as usize)
            .map_or(idx as u32, |p| p + n as u32);
        if !pin_current(g, n) || current_cpu() != Some(global) {
            not_pinned.push(global.to_string());
        }
        let before = r.ctl.errors.load(Ordering::Relaxed);
        let until = Instant::now() + slice;
        let mut k = 0usize;
        while Instant::now() < until && !r.stopped() {
            let inject = idx == inject_at && r.take_inject();
            fp_check(k, &fp_refs, &r, inject);
            k += 1;
            if let (Some(reg), Some(want)) = (&reg, small_ref) {
                match int_round(reg, &r) {
                    Some(got) => {
                        r.ctl.checks.fetch_add(1, Ordering::Relaxed);
                        if got != want {
                            r.report("in-cache integer chain", 0, want, got);
                        }
                    }
                    None => break,
                }
            }
        }
        let after = r.ctl.errors.load(Ordering::Relaxed);
        if after > before {
            out.cpu_errors.push((global, after - before));
        }
    }
    if !not_pinned.is_empty() {
        out.notes.push(format!(
            "could not pin the test thread to CPU(s) {}",
            not_pinned.join(", ")
        ));
    }
    out
}

// =============================================================================================
// Phase runner
// =============================================================================================

#[derive(Default)]
struct Safety {
    thermal_abort: Option<String>,
    low_clock_since: Option<Instant>,
    min_ratio: f64,
    throttling: Option<String>,
}

impl Safety {
    /// Returns true when the test must stop now.
    fn check(&mut self, mon: &dyn Monitor) -> bool {
        if let Some(t) = mon.thermal_c()
            && t >= THERMAL_ABORT_C
        {
            self.thermal_abort = Some(format!("{t:.0} C at {}", now_utc()));
            return true;
        }
        match mon.clock_ratio() {
            Some(r) if r < THROTTLE_RATIO => {
                let since = *self.low_clock_since.get_or_insert_with(Instant::now);
                self.min_ratio = if self.min_ratio == 0.0 {
                    r
                } else {
                    self.min_ratio.min(r)
                };
                if self.throttling.is_none() && since.elapsed() >= THROTTLE_SUSTAINED {
                    self.throttling = Some(format!(
                        "clock at {:.0}% of max for {}s or more",
                        self.min_ratio * 100.0,
                        THROTTLE_SUSTAINED.as_secs()
                    ));
                }
            }
            _ => self.low_clock_since = None,
        }
        false
    }
}

type Spawner<'a> = Box<dyn FnOnce(&Arc<Ctl>, &mpsc::Sender<Mismatch>) -> SpawnResult + 'a>;

struct SpawnResult {
    handles: Vec<JoinHandle<WorkerOut>>,
    notes: Vec<String>,
}

fn spawn_named(
    name: String,
    f: impl FnOnce() -> WorkerOut + Send + 'static,
) -> std::io::Result<JoinHandle<WorkerOut>> {
    thread::Builder::new()
        .name(format!("{THREAD_PREFIX}{name}"))
        .stack_size(4 * MIB)
        .spawn(f)
}

#[allow(clippy::too_many_arguments)]
fn run_phase(
    phase: Phase,
    planned: Duration,
    step: (usize, usize),
    inject: bool,
    report: bool,
    cancel: &AtomicBool,
    later: Duration,
    log: &mut StressLog,
    mon: &dyn Monitor,
    safety: &mut Safety,
    spawn: Spawner<'_>,
    progress: &dyn Fn(&Ctl, Duration) -> String,
) -> PhaseOutcome {
    let ctl = Arc::new(Ctl::default());
    ctl.inject.store(inject, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<Mismatch>();
    let start = Instant::now();
    let deadline = start + planned;
    let SpawnResult { handles, mut notes } = spawn(&ctl, &tx);
    drop(tx);
    let mut recorded: Vec<Mismatch> = Vec::new();
    let mut last_print = Instant::now() - Duration::from_secs(1);
    let mut last_check = Instant::now() - Duration::from_secs(1);
    let mut aborted = None;
    let mut cancelled = false;
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(m) => {
                if recorded.is_empty() {
                    log.line(m.line());
                }
                recorded.push(m);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        if now.duration_since(last_check) >= Duration::from_secs(1) {
            last_check = now;
            if safety.check(mon) {
                aborted = safety.thermal_abort.clone();
                break;
            }
        }
        if report && now.duration_since(last_print) >= Duration::from_millis(500) {
            last_print = now;
            let left = deadline.saturating_duration_since(now);
            crate::ui::emit(crate::ui::UiEvent::StressProgress {
                step: step.0,
                steps: step.1,
                phase: phase.title().to_string(),
                phase_left: left.as_secs(),
                phase_total: planned.as_secs(),
                total_left: (left + later).as_secs(),
                detail: progress(&ctl, now.duration_since(start)),
                errors: ctl.errors.load(Ordering::Relaxed),
            });
        }
    }
    ctl.stop.store(true, Ordering::Relaxed);
    let mut cpu_errors: BTreeMap<u32, u64> = BTreeMap::new();
    for h in handles {
        match h.join() {
            Ok(w) => {
                notes.extend(w.notes);
                for (c, n) in w.cpu_errors {
                    *cpu_errors.entry(c).or_insert(0) += n;
                }
            }
            Err(_) => notes.push("a test thread panicked".into()),
        }
    }
    recorded.extend(rx.try_iter());
    PhaseOutcome {
        phase,
        planned,
        elapsed: start.elapsed(),
        errors: ctl.errors.load(Ordering::Relaxed),
        recorded,
        work_bytes: ctl.work_bytes.load(Ordering::Relaxed),
        checks: ctl.checks.load(Ordering::Relaxed),
        notes,
        cpu_errors,
        aborted,
        cancelled,
    }
}

/// Everything [`run_plan`] measured.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub phases: Vec<PhaseOutcome>,
    pub thermal_abort: Option<String>,
    pub throttling: Option<String>,
    /// Stopped early through [`Plan::cancel`].
    pub cancelled: bool,
}

/// Run the three phases (writing START/ERROR/NOTE/END lines to `log` as they happen).
pub fn run_plan(plan: &Plan, log: &mut StressLog, mon: &dyn Monitor) -> Outcome {
    let fp_refs = fp_references();
    let mut safety = Safety::default();
    let mut phases = Vec::new();
    let steps: Vec<(Phase, Duration)> = [
        (Phase::Memory, plan.memory),
        (Phase::Mixed, plan.mixed),
        (Phase::Core, plan.core),
    ]
    .into_iter()
    .filter(|(_, d)| !d.is_zero())
    .collect();
    let count = steps.len();
    let durations: Vec<Duration> = steps.iter().map(|s| s.1).collect();
    for (n, (phase, dur)) in steps.into_iter().enumerate() {
        if safety.thermal_abort.is_some() {
            log.line(format!("NOTE {}: skipped (thermal abort)", phase.name()));
            continue;
        }
        if plan.cancel.load(Ordering::SeqCst) {
            log.line(format!("NOTE {}: skipped by user", phase.name()));
            continue;
        }
        let later: Duration = durations[n + 1..].iter().sum();
        log.line(format!("PHASE {} START {}", phase.name(), now_utc()));
        let inject = plan.inject.is_some_and(|i| i.phase() == phase);
        let spawner: Spawner<'_> = match phase {
            Phase::Memory => {
                let (threads, bytes) = (plan.mem_threads.max(1), plan.mem_bytes_per_thread);
                Box::new(move |ctl, tx| {
                    let mut res = SpawnResult {
                        handles: Vec::new(),
                        notes: Vec::new(),
                    };
                    for t in 0..threads {
                        let r = Reporter {
                            ctl: Arc::clone(ctl),
                            tx: Some(tx.clone()),
                            phase,
                            thread: t,
                        };
                        match spawn_named(format!("stress-mem-{t}"), move || {
                            memory_worker(r, bytes)
                        }) {
                            Ok(h) => res.handles.push(h),
                            Err(e) => res.notes.push(format!("thread {t}: not started: {e}")),
                        }
                    }
                    res
                })
            }
            Phase::Mixed => {
                let (threads, bytes) = (plan.mixed_threads.max(1), plan.mixed_buf_bytes);
                Box::new(move |ctl, tx| {
                    let mut res = SpawnResult {
                        handles: Vec::new(),
                        notes: Vec::new(),
                    };
                    let int_ref = int_reference(bytes);
                    if int_ref.is_none() {
                        res.notes
                            .push("integer reference buffer not available: FP kernel only".into());
                    }
                    for t in 0..threads {
                        let r = Reporter {
                            ctl: Arc::clone(ctl),
                            tx: Some(tx.clone()),
                            phase,
                            thread: t,
                        };
                        match spawn_named(format!("stress-mixed-{t}"), move || {
                            mixed_worker(r, bytes, int_ref, fp_refs)
                        }) {
                            Ok(h) => res.handles.push(h),
                            Err(e) => res.notes.push(format!("thread {t}: not started: {e}")),
                        }
                    }
                    res
                })
            }
            Phase::Core => {
                let cpus = plan.cpus.clone();
                let slice = dur / cpus.len().max(1) as u32;
                Box::new(move |ctl, tx| {
                    let mut res = SpawnResult {
                        handles: Vec::new(),
                        notes: Vec::new(),
                    };
                    let small_ref = int_reference(CORE_BUF);
                    let r = Reporter {
                        ctl: Arc::clone(ctl),
                        tx: Some(tx.clone()),
                        phase,
                        thread: 0,
                    };
                    match spawn_named("stress-core".into(), move || {
                        core_worker(r, cpus, slice, small_ref, fp_refs)
                    }) {
                        Ok(h) => res.handles.push(h),
                        Err(e) => res.notes.push(format!("test thread not started: {e}")),
                    }
                    res
                })
            }
        };
        let ncpu = plan.cpus.len();
        let progress = move |ctl: &Ctl, el: Duration| -> String {
            let w = ctl.work_bytes.load(Ordering::Relaxed);
            match phase {
                Phase::Memory => format!(
                    "{} verified ({:.1} GiB/s)",
                    human_bytes(w),
                    w as f64 / (1u64 << 30) as f64 / el.as_secs_f64().max(0.001)
                ),
                Phase::Mixed => format!("{} checks", ctl.checks.load(Ordering::Relaxed)),
                Phase::Core => format!("CPU {}/{}", ctl.current.load(Ordering::Relaxed) + 1, ncpu),
            }
        };
        let o = run_phase(
            phase,
            dur,
            (n + 1, count),
            inject,
            plan.progress,
            &plan.cancel,
            later,
            log,
            mon,
            &mut safety,
            spawner,
            &progress,
        );
        let mut lines: Vec<String> = o.recorded.iter().skip(1).map(Mismatch::line).collect();
        if o.errors > o.recorded.len() as u64 {
            lines.push(format!(
                "NOTE {}: {} more error(s) not listed",
                phase.name(),
                o.errors - o.recorded.len() as u64
            ));
        }
        lines.extend(
            o.notes
                .iter()
                .map(|n| format!("NOTE {}: {n}", phase.name())),
        );
        if let Some(a) = &o.aborted {
            lines.push(format!("THERMAL ABORT {a}"));
        }
        lines.push(o.end_line());
        log.lines(&lines);
        if plan.progress {
            crate::ui::emit(crate::ui::UiEvent::StressPhaseDone {
                step: n + 1,
                steps: count,
                phase: phase.title().to_string(),
                summary: o
                    .end_line()
                    .trim_start_matches("PHASE ")
                    .trim_start_matches(phase.name())
                    .trim_start_matches(" END ")
                    .to_string(),
            });
        }
        phases.push(o);
    }
    Outcome {
        phases,
        thermal_abort: safety.thermal_abort,
        throttling: safety.throttling,
        cancelled: plan.cancel.load(Ordering::SeqCst),
    }
}

// =============================================================================================
// WHEA (System log, Microsoft-Windows-WHEA-Logger)
// =============================================================================================

const WHEA_PROVIDER: &str = "Microsoft-Windows-WHEA-Logger";

fn count_events(channel: &str, xpath: &str) -> Result<u32, String> {
    use windows::Win32::System::EventLog::{
        EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    };
    use windows::core::HSTRING;
    struct H(EVT_HANDLE);
    impl Drop for H {
        fn drop(&mut self) {
            // SAFETY: owned handle, closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
    // SAFETY: the HSTRINGs outlive the call.
    let q = unsafe {
        EvtQuery(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(xpath),
            EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
        )
    }
    .map_err(|e| e.message())?;
    let q = H(q);
    let mut n: u32 = 0;
    let mut handles = [0isize; 128];
    loop {
        let mut returned = 0u32;
        // SAFETY: valid output array and out-pointer.
        match unsafe { EvtNext(q.0, &mut handles, 5000, 0, &mut returned) } {
            Ok(()) => {
                for &h in &handles[..(returned as usize).min(handles.len())] {
                    drop(H(EVT_HANDLE(h)));
                }
                n = n.saturating_add(returned);
                if n >= 1_000_000 {
                    break;
                }
            }
            // ERROR_NO_MORE_ITEMS
            Err(e) if (e.code().0 as u32 & 0xFFFF) == 259 => break,
            Err(e) => return Err(e.message()),
        }
    }
    Ok(n)
}

/// WHEA-Logger events in the System log (all, or since `since`), with per-ID counts.
pub fn whea_count(since: Option<Timestamp>) -> Result<WheaCount, String> {
    let time = since
        .map(|t| {
            format!(
                " and TimeCreated[@SystemTime>='{}']",
                fmt_utc(t, "%Y-%m-%dT%H:%M:%S.000Z")
            )
        })
        .unwrap_or_default();
    let q = |extra: &str| format!("*[System[Provider[@Name='{WHEA_PROVIDER}']{time}{extra}]]");
    let total = count_events("System", &q(""))?;
    let mut by_id = BTreeMap::new();
    if total > 0 {
        for id in WHEA_IDS {
            by_id.insert(
                id,
                count_events("System", &q(&format!(" and EventID={id}")))?,
            );
        }
    }
    Ok(WheaCount { total, by_id })
}

fn whea_line(w: &Result<WheaCount, String>) -> String {
    match w {
        Ok(w) => {
            let ids: Vec<String> = WHEA_IDS
                .iter()
                .map(|i| format!("{i}:{}", w.id(*i)))
                .collect();
            format!("WHEA_DURING {} ({})", w.total, ids.join(" "))
        }
        Err(e) => format!("WHEA_DURING ? could not read the System log: {e}"),
    }
}

// =============================================================================================
// Entry points (main.rs)
// =============================================================================================

/// Header, phases, WHEA, verdict; returns the judgement.
fn execute(plan: &Plan, log: &mut StressLog, archive: Option<&Path>) -> Judgement {
    let started = Timestamp::now();
    let before = whea_count(None);
    log.lines(&[
        "crashlogs stability test".to_string(),
        format!("VERSION {}", env!("CARGO_PKG_VERSION")),
        format!(
            "HOST {}",
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "?".into())
        ),
        format!(
            "ARCHIVE {}",
            archive
                .and_then(Path::file_name)
                .map_or("none".into(), |n| n.to_string_lossy().into_owned())
        ),
        format!("STARTED {}", now_utc()),
        format!("PLANNED {}", plan.describe()),
        match &before {
            Ok(w) => format!(
                "WHEA_BEFORE {} WHEA-Logger events in the System log",
                w.total
            ),
            Err(e) => format!("WHEA_BEFORE ? {e}"),
        },
    ]);
    if let Some(i) = plan.inject {
        log.line(format!("NOTE fault injection active ({INJECT_ENV}={i:?})"));
    }
    // Clocks and ACPI thermal zones during the load (no driver: no real CPU temperature).
    // The CSV goes to %TEMP% and is deleted; its summary goes into the stress file.
    let csv = std::env::temp_dir().join(format!(
        "crashlogs-stress-sensors-{}.csv",
        std::process::id()
    ));
    set_active_log(log.path());
    let sampler = crate::sensors::Sampler::start(&csv, Duration::from_secs(2)).ok();
    let outcome = match &sampler {
        Some(s) => run_plan(plan, log, &SamplerMonitor(s)),
        None => run_plan(plan, log, &NoMonitor),
    };
    if let Some(s) = sampler {
        log.line(sensor_line(&s.stop()));
    }
    let _ = std::fs::remove_file(&csv);
    if plan.progress {
        crate::ui::emit(crate::ui::UiEvent::StressChecking(true));
    }
    if !outcome.cancelled {
        thread::sleep(WHEA_SETTLE);
    }
    let during = whea_count(Some(started));
    if plan.progress {
        crate::ui::emit(crate::ui::UiEvent::StressChecking(false));
    }
    let mut lines = Vec::new();
    if let Some(t) = &outcome.throttling {
        lines.push(format!("THROTTLING {t}"));
    }
    lines.push(whea_line(&during));
    let mut j = judge(
        &outcome.phases,
        during.as_ref().ok(),
        outcome.thermal_abort.as_deref(),
        &plan.label,
    );
    // Skipped by the person: no result, unless errors were already found (those stand).
    let mut finished = j.result.to_string();
    if outcome.cancelled && j.result == "PASS" {
        let secs = Timestamp::now().duration_since(started).as_secs().max(0);
        j = Judgement {
            result: "CANCELLED",
            cause: Cause::None,
            verdict: format!(
                "Stability test skipped by the user after {}:{:02} of {}: no result",
                secs / 60,
                secs % 60,
                plan.label
            ),
        };
        finished = "CANCELLED (skipped by user)".into();
    }
    lines.push(format!("CAUSE {}", j.cause.name()));
    lines.push(format!("VERDICT {}", j.verdict));
    lines.push(format!("FINISHED {} RESULT: {finished}", now_utc()));
    log.lines(&lines);
    set_active_log(None);
    j
}

/// The test's phases as (title, seconds) for the UI.
fn phase_list(plan: &Plan) -> Vec<(String, u64)> {
    [
        (Phase::Memory, plan.memory),
        (Phase::Mixed, plan.mixed),
        (Phase::Core, plan.core),
    ]
    .into_iter()
    .filter(|(_, d)| !d.is_zero())
    .map(|(p, d)| (p.title().to_string(), d.as_secs()))
    .collect()
}

fn intro(minutes: u32, log: &StressLog, plan: &Plan) {
    crate::ui::emit(crate::ui::UiEvent::StressPlanned {
        minutes,
        log: log.path().map(Path::to_path_buf),
        log_error: log.write_error.clone(),
        phases: phase_list(plan),
    });
}

fn result_box(j: &Judgement, send: &[PathBuf]) {
    crate::ui::emit(crate::ui::UiEvent::StressDone {
        result: j.result.to_string(),
        verdict: j.verdict.clone(),
        files: send.to_vec(),
    });
}

fn skipped(console: &[&str], why: &str) {
    for l in console {
        outln!("{l}");
    }
    crate::ui::emit(crate::ui::UiEvent::StressSkipped(why.to_string()));
}
/// Output dirs for the stress file: `first`, then the default output locations.
fn dirs_with_fallbacks(first: Option<PathBuf>, det: &Detection) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = first.into_iter().collect();
    for (d, _) in target::output_candidates(det) {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    dirs
}

/// main.rs, after "DONE": run the test unless skipped (offline/WinRE, --stress-minutes 0,
/// --lite without --stress-minutes, on battery, the window was closed). `parts` = the
/// archive file(s) just written.
pub fn after_archive(cli: &Cli, det: &Detection, parts: &[PathBuf]) {
    let Some(first) = parts.first() else { return };
    let minutes = cli.stress_minutes();
    if cli.lite && cli.stress_minutes.is_none() {
        skipped(
            &["\n(Stability test skipped: --lite)"],
            "quick test run (--lite)",
        );
        return;
    }
    if minutes == 0 {
        crate::ui::emit(crate::ui::UiEvent::StressSkipped(
            "turned off (--stress-minutes 0)".into(),
        ));
        return;
    }
    if det.target.is_offline() || det.winpe {
        skipped(
            &["\n(Stability test skipped: offline/WinRE mode)"],
            "not done in Windows Recovery / offline mode",
        );
        return;
    }
    if on_battery() {
        skipped(
            &[
                "\nStability test skipped: the PC is running on battery. Plug in the charger and",
                "run \"crashlogs.exe stress\" to run it.",
            ],
            "the PC is running on battery (plug in the charger and run \"crashlogs.exe stress\")",
        );
        return;
    }
    if crate::ui::close_requested() {
        crate::ui::emit(crate::ui::UiEvent::StressSkipped(
            "the window was closed".into(),
        ));
        return;
    }
    let dirs = dirs_with_fallbacks(first.parent().map(Path::to_path_buf), det);
    let mut log = StressLog::create(&dirs, &stress_file_name(first));
    outln!("\nThe archive is saved: {}", first.display());
    let plan = Plan::new(minutes, cli.stress_mem_pct);
    set_active_cancel(Some(&plan.cancel));
    if crate::ui::close_requested() {
        // Closed in the moment between the check above and now.
        plan.cancel.store(true, Ordering::SeqCst);
    }
    intro(minutes, &log, &plan);
    let j = execute(&plan, &mut log, Some(first));
    set_active_cancel(None);
    let mut send = parts.to_vec();
    send.extend(log.path().map(Path::to_path_buf));
    if let Some(e) = &log.write_error {
        outln!("WARNING: the test log could not be written completely: {e}");
    }
    result_box(&j, &send);
}
/// `crashlogs stress [--minutes N]`.
pub fn standalone(cli: &Cli, minutes: u32) -> ExitCode {
    let det = target::detect(cli.offline.as_deref());
    let out = match target::choose_output_dir(cli.out.as_deref(), &det) {
        Ok(o) => Some(o.dir),
        Err(e) => {
            outln!("WARNING: {e:#}");
            None
        }
    };
    if on_battery() {
        outln!("NOTE: the PC is running on battery; results may differ from mains power.");
    }
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let stamp = jiff::ZonedDateTime::now()
        .strftime("%Y%m%d-%H%M%S")
        .to_string();
    let dirs = dirs_with_fallbacks(out, &det);
    let mut log = StressLog::create(&dirs, &format!("crashlogs-{host}-{stamp}-stress.txt"));
    let plan = Plan::new(minutes, cli.stress_mem_pct);
    intro(minutes, &log, &plan);
    let j = execute(&plan, &mut log, None);
    let send: Vec<PathBuf> = log.path().map(Path::to_path_buf).into_iter().collect();
    if let Some(e) = &log.write_error {
        outln!("WARNING: the test log could not be written completely: {e}");
    }
    result_box(&j, &send);
    if j.result == "PASS" {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny(inject: Option<Inject>) -> Plan {
        let cpus: Vec<(u16, u8)> = logical_cpus().into_iter().take(2).collect();
        Plan {
            label: "1 s".into(),
            memory: Duration::from_millis(300),
            mixed: Duration::from_millis(300),
            core: Duration::from_millis(300),
            mem_threads: 2,
            mem_bytes_per_thread: 4 * MIB,
            mixed_threads: 2,
            mixed_buf_bytes: MIB,
            cpus,
            inject,
            progress: false,
            cancel: Arc::default(),
        }
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "crashlogs-stress-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn phase(o: &Outcome, p: Phase) -> &PhaseOutcome {
        o.phases.iter().find(|x| x.phase == p).unwrap()
    }

    #[test]
    fn clean_run_has_no_errors() {
        let dir = tmp_dir("clean");
        let mut log = StressLog::create(std::slice::from_ref(&dir), "crashlogs-T-1-stress.txt");
        let o = run_plan(&tiny(None), &mut log, &NoMonitor);
        assert_eq!(o.phases.len(), 3);
        for p in &o.phases {
            assert_eq!(p.errors, 0, "{p:?}");
        }
        assert!(phase(&o, Phase::Memory).work_bytes > 0);
        assert!(phase(&o, Phase::Mixed).checks > 0);
        assert!(phase(&o, Phase::Core).checks > 0);
        let j = judge(&o.phases, Some(&WheaCount::default()), None, "1 s");
        assert_eq!((j.result, j.cause), ("PASS", Cause::None));
        assert!(j.verdict.contains("does NOT prove"));
        let text = std::fs::read_to_string(log.path().unwrap()).unwrap();
        let f = parse(&text);
        assert_eq!(f.phases_started, ["memory", "mixed", "per-core"]);
        assert_eq!(f.phases_ended.len(), 3);
        assert!(f.running_phase().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cancel_ends_the_test_with_a_cancelled_line() {
        // The window's "Skip test": workers stop, the running phase ends CANCELLED, later
        // phases are skipped, and the file ends with FINISHED ... CANCELLED (skipped by user).
        let dir = tmp_dir("cancel");
        let mut log = StressLog::create(std::slice::from_ref(&dir), "crashlogs-T-2-stress.txt");
        let mut plan = tiny(None);
        plan.memory = Duration::from_secs(60);
        let cancel = Arc::clone(&plan.cancel);
        let t = Instant::now();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            cancel.store(true, Ordering::SeqCst);
        });
        let j = execute(&plan, &mut log, None);
        let _ = stopper.join();
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
        assert_eq!(j.result, "CANCELLED");
        let text = std::fs::read_to_string(log.path().unwrap()).unwrap();
        let f = parse(&text);
        assert_eq!(
            f.result.as_deref(),
            Some("CANCELLED (skipped by user)"),
            "{text}"
        );
        assert!(text.contains("PHASE memory END CANCELLED"), "{text}");
        assert!(text.contains("NOTE mixed: skipped by user"), "{text}");
        assert!(f.running_phase().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn injected_memory_error_is_detected() {
        let mut plan = tiny(Some(Inject::Mem));
        plan.mixed = Duration::ZERO;
        plan.core = Duration::ZERO;
        let o = run_plan(&plan, &mut StressLog::create(&[], "x"), &NoMonitor);
        let m = phase(&o, Phase::Memory);
        assert_eq!(m.errors, 1, "{m:?}");
        let e = &m.recorded[0];
        assert_eq!((e.expected ^ e.actual).count_ones(), 1);
        assert!(
            e.line().contains("flipped bits 0x8 (1 bit)"),
            "{}",
            e.line()
        );
        let j = judge(&o.phases, None, None, "1 s");
        assert_eq!((j.result, j.cause), ("FAIL", Cause::Memory));
        assert_eq!(j.verdict, MEMORY_VERDICT);
    }

    #[test]
    fn injected_mixed_error_is_detected() {
        let mut plan = tiny(Some(Inject::Mixed));
        plan.memory = Duration::ZERO;
        plan.core = Duration::ZERO;
        let o = run_plan(&plan, &mut StressLog::create(&[], "x"), &NoMonitor);
        let m = phase(&o, Phase::Mixed);
        assert_eq!(m.errors, 1, "{m:?}");
        assert_eq!(m.recorded[0].test, "FP matrix kernel");
        assert_eq!(judge(&o.phases, None, None, "x").cause, Cause::Memory);
    }

    #[test]
    fn injected_core_error_names_the_cpu() {
        let mut plan = tiny(Some(Inject::Core));
        plan.memory = Duration::ZERO;
        plan.mixed = Duration::ZERO;
        let o = run_plan(&plan, &mut StressLog::create(&[], "x"), &NoMonitor);
        let c = phase(&o, Phase::Core);
        assert_eq!(c.errors, 1, "{c:?}");
        let want = if plan.cpus.len() > 1 { 1 } else { 0 };
        assert_eq!(c.cpu_errors.keys().copied().collect::<Vec<_>>(), [want]);
        let j = judge(&o.phases, None, None, "x");
        assert_eq!((j.result, j.cause), ("FAIL", Cause::Cpu));
        assert!(
            j.verdict.contains(&format!("logical CPU(s) {want}:")),
            "{}",
            j.verdict
        );
    }

    #[test]
    fn memory_patterns_are_clean_and_reproducible() {
        // Detection itself is covered by the injection tests; here: no false positives.
        let reg = Region::alloc(2 * MIB).unwrap();
        let r = Reporter::detached(Phase::Memory);
        moving_inversions(&reg, 0, &r);
        moving_inversions(&reg, 1 << 5, &r);
        random_xor(&reg, 42, &r);
        block_copy(&reg, 7, &r);
        assert_eq!(r.ctl.errors.load(Ordering::Relaxed), 0);
        assert!(r.ctl.work_bytes.load(Ordering::Relaxed) >= 4 * 2 * MIB as u64);
        // References are reproducible.
        assert_eq!(int_reference(MIB), int_reference(MIB));
        assert_eq!(fp_references(), fp_references());
    }

    #[test]
    fn thermal_abort_stops_the_test() {
        struct Hot;
        impl Monitor for Hot {
            fn thermal_c(&self) -> Option<f64> {
                Some(97.0)
            }
            fn clock_ratio(&self) -> Option<f64> {
                Some(0.3)
            }
        }
        let mut plan = tiny(None);
        plan.memory = Duration::from_secs(30);
        let t = Instant::now();
        let o = run_plan(&plan, &mut StressLog::create(&[], "x"), &Hot);
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(o.phases.len(), 1, "later phases are skipped");
        assert!(o.thermal_abort.as_deref().unwrap().starts_with("97 C"));
        let j = judge(&o.phases, None, o.thermal_abort.as_deref(), "x");
        assert_eq!((j.result, j.cause), ("ABORTED", Cause::Thermal));
    }

    #[test]
    fn judge_rules() {
        let mk = |phase, errors, cpus: &[u32]| PhaseOutcome {
            phase,
            planned: Duration::ZERO,
            elapsed: Duration::ZERO,
            errors,
            recorded: vec![],
            work_bytes: 0,
            checks: 0,
            notes: vec![],
            cpu_errors: cpus.iter().map(|c| (*c, 1)).collect(),
            aborted: None,
            cancelled: false,
        };
        let whea = |id: u32| WheaCount {
            total: 1,
            by_id: [(id, 1)].into_iter().collect(),
        };
        let core = [mk(Phase::Core, 2, &[3, 7])];
        let j = judge(&core, None, None, "5 min");
        assert_eq!(j.cause, Cause::Cpu);
        assert!(
            j.verdict
                .starts_with("CPU core instability on logical CPU(s) 3, 7: reduce Curve")
        );
        assert_eq!(
            judge(&core, Some(&whea(47)), None, "x").cause,
            Cause::Memory
        );
        assert_eq!(judge(&[], Some(&whea(19)), None, "x").cause, Cause::Memory);
        assert_eq!(judge(&[], Some(&whea(17)), None, "x").cause, Cause::Whea);
        let both = [mk(Phase::Mixed, 1, &[]), mk(Phase::Core, 1, &[2])];
        assert_eq!(judge(&both, None, None, "x").cause, Cause::Cpu);
        let j = judge(&[mk(Phase::Memory, 1, &[])], None, Some("97 C"), "x");
        assert_eq!(j.cause, Cause::Memory, "errors win over a thermal abort");
        let j = judge(&[], Some(&WheaCount::default()), None, "5 min");
        assert_eq!(j.result, "PASS");
        assert!(j.verdict.starts_with("No errors in 5 min."));
    }

    #[test]
    fn log_writer_and_parser() {
        let dir = tmp_dir("log");
        let missing = dir.join("does-not-exist");
        let mut log = StressLog::create(
            &[missing, dir.clone()],
            "crashlogs-PC-20261213-153440-stress.txt",
        );
        assert_eq!(log.path().unwrap().parent().unwrap(), dir, "falls back");
        log.lines(&[
            "crashlogs stability test",
            "ARCHIVE crashlogs-PC-20261213-153440.tar.zst",
            "STARTED 2026-12-13T15:40:02Z",
            "PLANNED 5 min: memory 135s",
            "PHASE memory START 2026-12-13T15:40:03Z",
        ]);
        // As left by a crash: no END, no FINISHED.
        let f = parse(&std::fs::read_to_string(log.path().unwrap()).unwrap());
        assert_eq!(f.started_time(), "2026-12-13T15:40:02Z".parse().ok());
        assert_eq!(f.running_phase(), Some("memory"));
        assert!(f.finished.is_none() && f.result.is_none());
        log.lines(&[
            "ERROR memory: thread 1, CPU 2, moving inversions 0/1, offset 0x8, expected 0x0, actual 0x8, flipped bits 0x8 (1 bit)",
            "PHASE memory END FAIL 1.0s, 1 error(s)",
            "WHEA_DURING 0 (17:0 18:0 19:0 47:0)",
            "CAUSE memory",
            &format!("VERDICT {MEMORY_VERDICT}"),
            "FINISHED 2026-12-13T15:45:10Z RESULT: FAIL",
        ]);
        let f = parse(&std::fs::read_to_string(log.path().unwrap()).unwrap());
        assert_eq!(f.running_phase(), None);
        assert_eq!(f.result.as_deref(), Some("FAIL"));
        assert_eq!(f.finished.as_deref(), Some("2026-12-13T15:45:10Z"));
        assert_eq!(f.cause.as_deref(), Some("memory"));
        assert_eq!(f.verdict.as_deref(), Some(MEMORY_VERDICT));
        assert_eq!(f.error_lines, 1);
        assert_eq!(
            f.archive.as_deref(),
            Some("crashlogs-PC-20261213-153440.tar.zst")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names() {
        assert_eq!(
            stress_file_name(Path::new(r"D:\x\crashlogs-MYPC-20261213-153440.tar.zst")),
            "crashlogs-MYPC-20261213-153440-stress.txt"
        );
        assert!(is_stress_file_name(
            "crashlogs-MYPC-20261213-153440-stress.txt"
        ));
        assert!(!is_stress_file_name(
            "crashlogs-MYPC-20261213-153440.tar.zst"
        ));
        assert_eq!(Inject::parse(" Core "), Some(Inject::Core));
        assert_eq!(Inject::parse("nope"), None);
    }

    #[test]
    fn plan_split() {
        let p = Plan::new(5, 70);
        assert_eq!(p.total(), Duration::from_secs(300));
        assert_eq!(p.memory, Duration::from_secs(135));
        assert_eq!(p.mixed, Duration::from_secs(75));
        assert!(p.mem_threads >= 1 && p.mem_bytes_per_thread >= MIN_REGION);
        assert!(!p.cpus.is_empty() && p.mixed_threads == p.cpus.len());
    }

    #[test]
    fn whea_query_works() {
        // Reading the System log works unelevated; an error here is a query bug.
        let w = whea_count(None).unwrap();
        let since = whea_count(Some(Timestamp::now())).unwrap();
        assert!(since.total <= w.total);
    }
}
