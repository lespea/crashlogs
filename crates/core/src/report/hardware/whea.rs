//! WHEA decoding: WHEA-Logger events (17/18/19/20/46/47 and the Kernel-WHEA channels) →
//! error source, type, APIC id (core), MCA bank (component), MCi_STATUS bits, corrected vs
//! fatal, counts per source/core; bugcheck 0x124 parameters; Windows Memory Diagnostic results.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use jiff::Timestamp;
use serde::Serialize;
use serde_json::json;

use super::Out;
use super::events::Ev;
use super::platform::{Platform, Vendor};
use super::util::{cut, fmt_ts, hex_or_dec, table};
use crate::report::{Finding, Severity, TimelineEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Class {
    /// Core / cache / TLB / internal (per-core: Curve Optimizer, degradation, Vcore).
    Core,
    /// Bus/interconnect: AMD Infinity Fabric (FCLK/VSOC), Intel ring/uncore.
    Interconnect,
    /// Memory controller / DRAM.
    Memory,
    Pcie,
    Other,
}

impl Class {
    pub fn label(self) -> &'static str {
        match self {
            Class::Core => "CPU core/cache",
            Class::Interconnect => "bus/interconnect (Infinity Fabric / uncore)",
            Class::Memory => "memory controller / RAM",
            Class::Pcie => "PCI Express",
            Class::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WheaRec {
    pub time: Option<Timestamp>,
    pub id: u32,
    pub fatal: bool,
    pub source: String,
    pub etype: Option<String>,
    pub component: Option<String>,
    pub apic: Option<u64>,
    pub bank: Option<u64>,
    pub bank_name: Option<String>,
    pub status: Option<u64>,
    pub decoded: Option<String>,
    pub pcie: Option<String>,
    pub class: Class,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct WheaFacts {
    pub total: usize,
    pub fatal: usize,
    pub corrected: usize,
    pub by_class: BTreeMap<String, usize>,
    pub core_errors: usize,
    pub interconnect_errors: usize,
    pub memory_errors: usize,
    pub pcie_errors: usize,
    /// (APIC id, count) of the most affected processor and its share of core errors.
    pub top_apic: Option<(u64, usize)>,
    pub bugcheck_124: usize,
    pub memdiag_errors: usize,
    pub memdiag_clean: usize,
}

pub fn whea_source_name(n: u64) -> &'static str {
    match n {
        0 => "Machine Check Exception",
        1 => "Corrected Machine Check",
        2 => "Corrected Platform Error",
        3 => "NMI",
        4 => "PCI Express",
        5 => "Generic",
        6 => "INIT",
        7 => "BOOT",
        8 => "SCI Generic",
        12 => "Generic v2",
        13 => "SCI Generic v2",
        14 => "BMC",
        15 => "PMEM",
        16 => "Device Driver",
        _ => "other",
    }
}

fn id_meaning(id: u32) -> &'static str {
    match id {
        1 => "fatal hardware error",
        17 => "corrected PCIe error",
        18 => "FATAL machine check",
        19 => "corrected machine check",
        20 => "FATAL PCIe error",
        46 => "FATAL memory error",
        47 => "corrected memory error",
        _ => "hardware error event",
    }
}

/// Typical MCA bank layout. AMD Zen (Ryzen desktop, SMCA): the per-core banks are fixed;
/// the SoC banks (UMC, Infinity Fabric PIE/CS, PCIe/NBIO, PSP/SMU) vary by CPU.
pub fn bank_name(vendor: Vendor, bank: u64) -> String {
    match vendor {
        Vendor::Amd => match bank {
            0 => "LS (load/store unit, L1 data cache)".into(),
            1 => "IF (instruction fetch, L1 instruction cache)".into(),
            2 => "L2 cache".into(),
            3 => "DE (decode, op cache)".into(),
            5 => "EX (execution units)".into(),
            6 => "FP (floating point unit)".into(),
            7..=14 => "L3 cache slice".into(),
            _ => format!(
                "SoC bank {bank} (memory controller UMC, Infinity Fabric, PCIe or PSP/SMU; varies by CPU)"
            ),
        },
        Vendor::Intel => match bank {
            0 => "IFU (instruction fetch, core)".into(),
            1 => "DCU (L1 data cache, core)".into(),
            2 => "DTLB (core)".into(),
            3 => "MLC (L2 cache, core)".into(),
            4 => "PCU (power control unit)".into(),
            _ => format!("uncore bank {bank} (ring/LLC/memory controller; varies by CPU)"),
        },
        Vendor::Unknown => format!("bank {bank}"),
    }
}

/// Decode an MCi_STATUS / MCA_STATUS value: flags and the architectural MCA error code.
/// Returns (text, class from the error code).
pub fn decode_status(st: u64, vendor: Vendor) -> (String, Option<Class>) {
    let mut flags = Vec::new();
    if st >> 63 & 1 == 0 {
        flags.push("not valid");
    }
    if st >> 62 & 1 == 1 {
        flags.push("overflow (more errors were lost)");
    }
    flags.push(if st >> 61 & 1 == 1 {
        "uncorrected"
    } else {
        "corrected"
    });
    if st >> 57 & 1 == 1 {
        flags.push("processor context corrupt");
    }
    if st >> 58 & 1 == 1 {
        flags.push("address valid");
    }
    if vendor == Vendor::Amd {
        if st >> 44 & 1 == 1 {
            flags.push("deferred");
        }
        if st >> 43 & 1 == 1 {
            flags.push("poison");
        }
    }
    let code = (st & 0xFFFF) as u16;
    let (what, class) = mca_code(code);
    let ext = if vendor == Vendor::Amd {
        format!(", extended code 0x{:x}", (st >> 16) & 0x3F)
    } else {
        format!(", model-specific 0x{:x}", (st >> 16) & 0xFFFF)
    };
    (
        format!("{what} (MCA code 0x{code:04x}{ext}); {}", flags.join(", ")),
        class,
    )
}

const LEVEL: [&str; 4] = ["L0", "L1", "L2", "generic level"];
const TT: [&str; 4] = ["instruction", "data", "generic", "?"];

fn rrrr(r: u16) -> &'static str {
    match r {
        0 => "generic",
        1 => "read",
        2 => "write",
        3 => "data read",
        4 => "data write",
        5 => "instruction fetch",
        6 => "prefetch",
        7 => "eviction",
        8 => "snoop",
        _ => "?",
    }
}

/// Architectural (simple + compound) MCA error codes, Intel SDM vol. 3 ch. 16 / AMD APM.
pub fn mca_code(code: u16) -> (String, Option<Class>) {
    let c = code & !0x1000; // F (correction report filtering) bit
    match c {
        0 => return ("no error".into(), None),
        1 => return ("unclassified error".into(), Some(Class::Other)),
        2 => return ("microcode ROM parity error".into(), Some(Class::Core)),
        3 => {
            return (
                "external error (from another processor/agent)".into(),
                Some(Class::Other),
            );
        }
        4 => return ("FRC error".into(), Some(Class::Core)),
        5 => return ("internal parity error".into(), Some(Class::Core)),
        6 => {
            return (
                "SMM handler code access violation".into(),
                Some(Class::Other),
            );
        }
        0x400 => {
            return (
                "internal timer error (watchdog: a core stopped responding)".into(),
                Some(Class::Core),
            );
        }
        _ => {}
    }
    if c & 0xFC00 == 0x0400 {
        return ("internal unclassified error".into(), Some(Class::Core));
    }
    if c & 0xF800 == 0x0800 {
        let ll = (c & 3) as usize;
        let r = (c >> 4) & 0xF;
        return (
            format!("bus/interconnect error ({}, {})", rrrr(r), LEVEL[ll]),
            Some(Class::Interconnect),
        );
    }
    if c & 0xFF00 == 0x0100 {
        let ll = (c & 3) as usize;
        let tt = ((c >> 2) & 3) as usize;
        let r = (c >> 4) & 0xF;
        return (
            format!(
                "cache hierarchy error ({} cache, {} {})",
                LEVEL[ll],
                TT[tt],
                rrrr(r)
            ),
            Some(Class::Core),
        );
    }
    if c & 0xFF80 == 0x0080 {
        return ("memory controller error".into(), Some(Class::Memory));
    }
    if c & 0xFFF0 == 0x0010 {
        let ll = (c & 3) as usize;
        return (format!("TLB error ({})", LEVEL[ll]), Some(Class::Core));
    }
    (format!("error code 0x{code:04x}"), Some(Class::Other))
}

fn class_from_text(t: &str) -> Option<Class> {
    let l = t.to_ascii_lowercase();
    if l.contains("bus/interconnect") || l.contains("interconnect") {
        Some(Class::Interconnect)
    } else if l.contains("memory controller") || l.contains("memory error") || l == "memory" {
        Some(Class::Memory)
    } else if l.contains("pci") {
        Some(Class::Pcie)
    } else if l.contains("cache")
        || l.contains("tlb")
        || l.contains("internal")
        || l.contains("processor core")
        || l.contains("microcode")
    {
        Some(Class::Core)
    } else {
        None
    }
}

pub fn decode(e: &Ev, vendor: Vendor) -> WheaRec {
    let source = e
        .get("ErrorSource")
        .map(|s| match hex_or_dec(s) {
            Some(n) => whea_source_name(n).to_string(),
            None => s.to_string(),
        })
        .or_else(|| e.msg("Error Source"))
        .unwrap_or_else(|| "?".into());
    let etype = e.msg("Error Type").or_else(|| {
        e.get("ErrorType")
            .filter(|s| s.chars().any(|c| c.is_ascii_alphabetic() && c != 'x'))
            .map(str::to_string)
    });
    let component = e
        .msg("Reported by component")
        .or_else(|| e.msg("Component"));
    let apic = e
        .get_any(&["ApicId", "ProcessorApicId", "APICId", "ProcessorId"])
        .and_then(hex_or_dec)
        .or_else(|| e.msg("Processor APIC ID").and_then(|s| hex_or_dec(&s)));
    let bank = e
        .get_any(&["MCABank", "MciBank", "Bank", "BankNumber"])
        .and_then(hex_or_dec);
    let status = e
        .get_any(&["MciStat", "MCiStatus", "MciStatus", "Status"])
        .and_then(hex_or_dec);
    let pcie = {
        let dev = e
            .msg("Primary Device Name")
            .or_else(|| e.msg("Device Name"))
            .or_else(|| {
                e.data
                    .iter()
                    .find(|(_, v)| v.to_ascii_uppercase().contains("VEN_"))
                    .map(|(_, v)| v.clone())
            });
        let bdf = match (e.get("Bus"), e.get("Device"), e.get("Function")) {
            (Some(b), Some(d), Some(f)) => Some(format!("{b}:{d}.{f}")),
            _ => e.msg("Primary Bus:Device:Function"),
        };
        match (bdf, dev) {
            (Some(b), Some(d)) => Some(format!("{b} {d}")),
            (Some(b), None) => Some(b),
            (None, Some(d)) => Some(d),
            (None, None) => None,
        }
    };
    let fatal =
        matches!(e.id, 1 | 18 | 20 | 46) || (e.is_error_level() && !matches!(e.id, 17 | 19 | 47));
    let (decoded, status_class) = match status {
        Some(s) if s != 0 => {
            let (t, c) = decode_status(s, vendor);
            (Some(t), c)
        }
        _ => (None, None),
    };
    let class = if matches!(e.id, 17 | 20) || source.to_ascii_lowercase().contains("pci") {
        Class::Pcie
    } else if matches!(e.id, 46 | 47) {
        Class::Memory
    } else if let Some(c) = etype.as_deref().and_then(class_from_text) {
        c
    } else if let Some(c) = status_class {
        c
    } else if let Some(c) = component.as_deref().and_then(class_from_text) {
        c
    } else if matches!(e.id, 18 | 19) {
        Class::Core
    } else {
        Class::Other
    };
    WheaRec {
        time: e.time,
        id: e.id,
        fatal,
        source,
        etype,
        component,
        apic,
        bank_name: bank.map(|b| bank_name(vendor, b)),
        bank,
        status,
        decoded,
        pcie,
        class,
    }
}

/// Bugcheck 0x124 parameter 1 → error source type.
fn bc124_type(p1: u64) -> &'static str {
    match p1 {
        0 => "machine check exception (CPU/cache/memory controller/fabric)",
        1 => "corrected machine check",
        2 => "corrected platform error",
        3 => "NMI",
        4 => "PCI Express error",
        5 => "generic error",
        6 => "INIT",
        7 => "boot error record",
        8 => "SCI generic",
        _ => "other",
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Bc124 {
    pub time: Option<Timestamp>,
    pub params: Vec<String>,
    pub meaning: String,
}

/// 0x124 from WER-SystemErrorReporting 1001 (`param1` = `0x00000124 (p1, p2, p3, p4)`) or
/// Kernel-Power 41 (`BugcheckCode` 292 + `BugcheckParameter1..4`).
fn bugcheck_124(e: &Ev, vendor: Vendor) -> Option<Bc124> {
    let params: Vec<String> = if e.prov == "kernel-power" && e.id == 41 {
        let code = e.get("BugcheckCode").and_then(hex_or_dec)?;
        if code != 0x124 {
            return None;
        }
        (1..=4)
            .map(|i| {
                e.get(&format!("BugcheckParameter{i}"))
                    .unwrap_or("?")
                    .to_string()
            })
            .collect()
    } else if e.prov == "wer-systemerrorreporting" {
        let text = e
            .data
            .iter()
            .map(|(_, v)| v.as_str())
            .find(|v| v.to_ascii_lowercase().contains("0x00000124"))
            .map(str::to_string)
            .or_else(|| {
                let l = e.message.to_ascii_lowercase();
                let p = l.find("0x00000124")?;
                Some(e.message.get(p..)?.to_string())
            })?;
        let (code, params) = crate::analysis::parse_bugcheck_text(&text)?;
        if code != 0x124 {
            return None;
        }
        params
    } else {
        return None;
    };
    let p = |i: usize| params.get(i).and_then(|s| hex_or_dec(s));
    let mut meaning = match p(0) {
        Some(t) => bc124_type(t).to_string(),
        None => "WHEA_UNCORRECTABLE_ERROR".into(),
    };
    if p(0) == Some(0)
        && let (Some(hi), Some(lo)) = (p(2), p(3))
    {
        let st = (hi << 32) | (lo & 0xFFFF_FFFF);
        if st != 0 {
            meaning.push_str(&format!(
                "; MCi_STATUS 0x{st:016x}: {}",
                decode_status(st, vendor).0
            ));
        }
    }
    Some(Bc124 {
        time: e.time,
        params,
        meaning,
    })
}

fn is_whea(e: &Ev) -> bool {
    e.prov == "whea-logger" || e.prov == "kernel-whea"
}

pub fn run(events: &[Ev], present: bool, p: &Platform, out: &mut Out) -> (WheaFacts, String) {
    let mut md = String::new();
    let mut facts = WheaFacts::default();
    let _ = writeln!(md, "### WHEA hardware errors\n");
    if !present {
        let _ = writeln!(
            md,
            "_events/key_events.jsonl missing: WHEA events unknown._\n"
        );
        return (facts, md);
    }
    let recs: Vec<WheaRec> = events
        .iter()
        .filter(|e| is_whea(e))
        .map(|e| decode(e, p.cpu_vendor))
        .collect();
    let bcs: Vec<Bc124> = events
        .iter()
        .filter_map(|e| bugcheck_124(e, p.cpu_vendor))
        .collect();
    facts.bugcheck_124 = bcs.len();
    memdiag(events, &mut facts, out, &mut md);
    facts.total = recs.len();
    facts.fatal = recs.iter().filter(|r| r.fatal).count();
    facts.corrected = facts.total - facts.fatal;
    for r in &recs {
        *facts.by_class.entry(r.class.label().into()).or_default() += 1;
        match r.class {
            Class::Core => facts.core_errors += 1,
            Class::Interconnect => facts.interconnect_errors += 1,
            Class::Memory => facts.memory_errors += 1,
            Class::Pcie => facts.pcie_errors += 1,
            Class::Other => {}
        }
    }
    let mut per_apic: BTreeMap<u64, usize> = BTreeMap::new();
    for r in recs.iter().filter(|r| r.class == Class::Core) {
        if let Some(a) = r.apic {
            *per_apic.entry(a).or_default() += 1;
        }
    }
    facts.top_apic = per_apic
        .iter()
        .max_by_key(|(_, n)| **n)
        .map(|(a, n)| (*a, *n));

    if recs.is_empty() && bcs.is_empty() {
        let _ = writeln!(
            md,
            "No WHEA-Logger events in the collected window (good sign for CPU/RAM/PCIe).\n"
        );
        out.findings.push(Finding::new(
            Severity::Info,
            "No WHEA hardware errors logged in the collected window",
        ));
        return (facts, md);
    }

    // Groups: (id, source, class, bank, etype) → count, first, last, apics.
    #[derive(Default)]
    struct G {
        n: usize,
        first: Option<Timestamp>,
        last: Option<Timestamp>,
        apics: BTreeMap<u64, usize>,
        sample: Option<WheaRec>,
    }
    let mut groups: BTreeMap<(u32, String, Class, Option<u64>, String), G> = BTreeMap::new();
    for r in &recs {
        let g = groups
            .entry((
                r.id,
                r.source.clone(),
                r.class,
                r.bank,
                r.etype.clone().unwrap_or_default(),
            ))
            .or_default();
        g.n += 1;
        if g.first.is_none() {
            g.first = r.time;
        }
        if r.time.is_some() {
            g.last = r.time;
        }
        if let Some(a) = r.apic {
            *g.apics.entry(a).or_default() += 1;
        }
        if g.sample.is_none() {
            g.sample = Some(r.clone());
        }
    }
    let mut rows = Vec::new();
    for ((id, source, class, bank, etype), g) in &groups {
        let apics: Vec<String> = {
            let mut v: Vec<(&u64, &usize)> = g.apics.iter().collect();
            v.sort_by(|a, b| b.1.cmp(a.1));
            v.iter()
                .take(6)
                .map(|(a, n)| format!("{a} (x{n})"))
                .collect()
        };
        let s = g.sample.as_ref();
        rows.push(vec![
            format!("{id} {}", id_meaning(*id)),
            g.n.to_string(),
            source.clone(),
            class.label().to_string(),
            if etype.is_empty() {
                "-".into()
            } else {
                etype.clone()
            },
            match (bank, s.and_then(|s| s.bank_name.clone())) {
                (Some(b), Some(n)) => format!("{b}: {n}"),
                _ => "-".into(),
            },
            if apics.is_empty() {
                "-".into()
            } else {
                apics.join(", ")
            },
            s.and_then(|s| s.decoded.clone().or_else(|| s.pcie.clone()))
                .map_or("-".into(), |t| cut(&t, 160)),
            format!(
                "{} .. {}",
                g.first.map_or("?".into(), fmt_ts),
                g.last.map_or("?".into(), fmt_ts)
            ),
        ]);
    }
    let _ = writeln!(
        md,
        "{} WHEA events: {} fatal, {} corrected.\n",
        facts.total, facts.fatal, facts.corrected
    );
    table(
        &mut md,
        &[
            "event",
            "count",
            "source",
            "class",
            "error type",
            "MCA bank",
            "APIC id (x count)",
            "decoded status / device",
            "first .. last",
        ],
        &rows,
    );
    if p.cpu_vendor == Vendor::Amd {
        let _ = writeln!(
            md,
            "_APIC id → core: with SMT on, logical CPUs 2n and 2n+1 share core n on Ryzen (APIC ids of the second CCD may skip numbers on 6-core CCDs). Bank names are the typical Zen layout._\n"
        );
    } else {
        let _ = writeln!(
            md,
            "_APIC ids are not core numbers on Intel hybrid CPUs (P-cores and E-cores use separate ranges); HWiNFO shows the mapping._\n"
        );
    }
    if !bcs.is_empty() {
        let _ = writeln!(md, "**Bugcheck 0x124 (WHEA_UNCORRECTABLE_ERROR):**\n");
        for b in bcs.iter().take(20) {
            let _ = writeln!(
                md,
                "- {}: ({}) → {}",
                b.time.map_or("?".into(), fmt_ts),
                b.params.join(", "),
                b.meaning
            );
        }
        md.push('\n');
    }

    // Findings.
    let fatal_core = recs
        .iter()
        .filter(|r| r.fatal && r.class == Class::Core)
        .count();
    if facts.fatal > 0 || !bcs.is_empty() {
        let mut f = Finding::new(
            Severity::Bad,
            format!(
                "{} fatal WHEA error(s){}: uncorrectable hardware errors crash the PC",
                facts.fatal,
                if bcs.is_empty() {
                    String::new()
                } else {
                    format!(", {} bugcheck 0x124", bcs.len())
                }
            ),
        )
        .score(9);
        for r in recs.iter().filter(|r| r.fatal).take(4) {
            f = f.detail(describe(r));
        }
        for b in bcs.iter().take(3) {
            f = f.detail(format!("0x124 {}", b.meaning));
        }
        if fatal_core > 0 {
            f = f.detail("fatal core/cache errors: CPU instability (overclock/undervolt/Curve Optimizer, degraded CPU, or too little Vcore) - or RAM errors surfacing in the cache");
        }
        out.findings.push(f);
    }
    if facts.interconnect_errors > 0 {
        let mut f = Finding::new(
            if facts.interconnect_errors >= 5 {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!(
                "{} WHEA bus/interconnect error(s){}",
                facts.interconnect_errors,
                if p.cpu_vendor == Vendor::Amd {
                    ": Infinity Fabric (FCLK/memory controller) instability"
                } else {
                    ": CPU uncore/ring instability"
                }
            ),
        )
        .score(if facts.interconnect_errors >= 5 { 7 } else { 4 });
        if p.cpu_vendor == Vendor::Amd {
            f = f.detail(if p.is_am5() {
                "AM5: usually FCLK/UCLK too high for the memory controller (EXPO, FCLK > 2000) or VSOC too low: run memory at JEDEC or set FCLK 2000 / UCLK 1:1 at 6000"
            } else {
                "Ryzen 3000/5000: the classic WHEA 19 FCLK error - lower FCLK to 1800 (DDR4-3600) or 1600, raise VSOC/VDDG slightly, update AGESA"
            });
        }
        if p.memory_oc {
            f = f.detail(format!("memory is overclocked: {}", p.ram_line()));
        }
        out.findings.push(f);
    }
    if facts.memory_errors > 0 {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "{} WHEA memory error(s) (ECC/memory controller)",
                facts.memory_errors
            ),
        )
        .score(8)
        .detail(
            "RAM or memory controller errors: test with memtest86 / TestMem5, run at JEDEC speed",
        );
        if p.memory_oc {
            f = f.detail(format!("memory is overclocked: {}", p.ram_line()));
        }
        out.findings.push(f);
    }
    let corrected_core = recs
        .iter()
        .filter(|r| !r.fatal && r.class == Class::Core)
        .count();
    if corrected_core > 0 {
        let mut f = Finding::new(
            if corrected_core >= 3 {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!("{corrected_core} corrected CPU core/cache machine check(s) (WHEA 19)"),
        )
        .score(if corrected_core >= 3 { 7 } else { 4 });
        if let Some((apic, n)) = facts.top_apic {
            let share = n * 100 / facts.core_errors.max(1);
            if share >= 70 && n >= 2 {
                f = f.detail(format!(
                    "{share}% on APIC id {apic}{}: one weak core - typical of a too aggressive Curve Optimizer/undervolt on that core, or (Intel 13th/14th gen) a degraded core",
                    if p.cpu_vendor == Vendor::Amd {
                        format!(" (core ~{})", apic / 2)
                    } else {
                        String::new()
                    }
                ));
            } else {
                f = f.detail("spread over several cores: global Vcore/clock/RAM instability rather than one bad core");
            }
        }
        if p.is_raptor_affected() {
            f = f.detail("Intel 13th/14th gen: corrected core errors are an early sign of Vmin-shift degradation");
        }
        f = f.detail("try: reset PBO/Curve Optimizer/undervolt to defaults; test per core with CoreCycler (y-cruncher or Prime95 SSE, 6-12 min per core)");
        out.findings.push(f);
    }
    if facts.pcie_errors > 0 {
        let mut devs: BTreeMap<String, usize> = BTreeMap::new();
        for r in recs.iter().filter(|r| r.class == Class::Pcie) {
            *devs
                .entry(r.pcie.clone().unwrap_or_else(|| "?".into()))
                .or_default() += 1;
        }
        let mut f = Finding::new(
            if facts.pcie_errors >= 10 {
                Severity::Warn
            } else {
                Severity::Note
            },
            format!("{} WHEA PCI Express error(s)", facts.pcie_errors),
        )
        .score(if facts.pcie_errors >= 10 { 5 } else { 2 });
        for (d, n) in devs.iter().take(5) {
            f = f.detail(format!("{} x{n}", cut(d, 120)));
        }
        f = f.detail("try: reseat the GPU/NVMe, force the slot to PCIe Gen4 (or Gen3) in the BIOS, check riser cables, disable ASPM");
        out.findings.push(f);
    }

    // Timeline: bursts (events within 10 minutes of each other).
    let mut burst: Vec<&WheaRec> = Vec::new();
    let mut emitted = 0usize;
    let flush = |burst: &mut Vec<&WheaRec>, out: &mut Out, emitted: &mut usize| {
        let (Some(first), true) = (burst.first().and_then(|r| r.time), *emitted < 300) else {
            burst.clear();
            return;
        };
        let fatal = burst.iter().any(|r| r.fatal);
        let mut ids: BTreeMap<u32, usize> = BTreeMap::new();
        for r in burst.iter() {
            *ids.entry(r.id).or_default() += 1;
        }
        let what: Vec<String> = ids.iter().map(|(i, n)| format!("{i} x{n}")).collect();
        let s = burst[0];
        out.timeline.push(TimelineEvent::new(
            first,
            if fatal { Severity::Bad } else { Severity::Warn },
            "WHEA",
            format!(
                "WHEA {} - {}{}{}",
                what.join(", "),
                s.class.label(),
                s.bank.map_or(String::new(), |b| format!(", bank {b}")),
                s.apic.map_or(String::new(), |a| format!(", APIC {a}"))
            ),
        ));
        *emitted += 1;
        burst.clear();
    };
    for r in &recs {
        let gap = match (burst.last().and_then(|l| l.time), r.time) {
            (Some(a), Some(b)) => (b.as_second() - a.as_second()).abs() > 600,
            _ => !burst.is_empty(),
        };
        if gap {
            flush(&mut burst, out, &mut emitted);
        }
        burst.push(r);
    }
    flush(&mut burst, out, &mut emitted);
    for b in &bcs {
        if let Some(t) = b.time {
            out.timeline.push(TimelineEvent::new(
                t,
                Severity::Bad,
                "0x124",
                format!("WHEA_UNCORRECTABLE_ERROR: {}", cut(&b.meaning, 200)),
            ));
        }
    }
    out.data.insert(
        "whea".into(),
        json!({
            "facts": facts,
            "events": recs.iter().take(2000).collect::<Vec<_>>(),
            "bugcheck_124": bcs,
        }),
    );
    (facts, md)
}

fn describe(r: &WheaRec) -> String {
    let mut s = format!(
        "{} WHEA {} {}: {}",
        r.time.map_or("?".into(), fmt_ts),
        r.id,
        r.source,
        r.etype.clone().unwrap_or_else(|| r.class.label().into())
    );
    if let Some(b) = r.bank {
        s.push_str(&format!(", bank {b}"));
        if let Some(n) = &r.bank_name {
            s.push_str(&format!(" ({n})"));
        }
    }
    if let Some(a) = r.apic {
        s.push_str(&format!(", APIC {a}"));
    }
    if let Some(d) = &r.decoded {
        s.push_str(&format!("; {}", cut(d, 120)));
    }
    s
}

fn memdiag(events: &[Ev], facts: &mut WheaFacts, out: &mut Out, md: &mut String) {
    let res: Vec<(&Ev, bool)> = events
        .iter()
        .filter(|e| e.prov == "memorydiagnostics-results")
        .filter_map(|e| {
            let bad = match e.id {
                1101 | 1201 => false,
                1102 | 1202 => true,
                _ => {
                    let t = e.text_lower();
                    if t.contains("no errors") {
                        false
                    } else if t.contains("detected hardware errors")
                        || t.contains("detected errors")
                    {
                        true
                    } else {
                        return None;
                    }
                }
            };
            Some((e, bad))
        })
        .collect();
    if res.is_empty() {
        return;
    }
    facts.memdiag_errors = res.iter().filter(|r| r.1).count();
    facts.memdiag_clean = res.len() - facts.memdiag_errors;
    let _ = writeln!(md, "**Windows Memory Diagnostic results:**\n");
    for (e, bad) in &res {
        let _ = writeln!(
            md,
            "- {}: {}",
            e.time.map_or("?".into(), fmt_ts),
            if *bad { "ERRORS detected" } else { "no errors" }
        );
        if let Some(t) = e.time {
            out.timeline.push(TimelineEvent::new(
                t,
                if *bad { Severity::Bad } else { Severity::Info },
                "memory test",
                if *bad {
                    "Windows Memory Diagnostic found errors"
                } else {
                    "Windows Memory Diagnostic: no errors"
                },
            ));
        }
    }
    md.push('\n');
    if facts.memdiag_errors > 0 {
        out.findings.push(
            Finding::new(
                Severity::Bad,
                format!(
                    "Windows Memory Diagnostic found RAM errors ({} run(s))",
                    facts.memdiag_errors
                ),
            )
            .score(10)
            .detail("RAM or memory controller is faulty or unstable: retest at JEDEC speed (EXPO/XMP off), then one module at a time"),
        );
    } else {
        out.findings.push(
            Finding::new(
                Severity::Note,
                format!(
                    "Windows Memory Diagnostic passed ({} run(s)) - it is a weak test",
                    facts.memdiag_clean
                ),
            )
            .detail("a pass does not clear overclocked RAM: use memtest86 (4 passes) or TestMem5 (anta777 extreme)"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(prov: &str, id: u32, level: &str, msg: &str, data: &[(&str, &str)]) -> Ev {
        Ev {
            time: "2026-12-01T10:00:00Z".parse().ok(),
            channel: "System".into(),
            prov: prov.into(),
            id,
            level: level.into(),
            message: msg.into(),
            data: data
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn mca_codes() {
        assert_eq!(mca_code(0x0150).1, Some(Class::Core)); // cache, read, L0
        assert!(mca_code(0x0150).0.contains("cache hierarchy"));
        assert_eq!(mca_code(0x0E0B).1, Some(Class::Interconnect));
        assert_eq!(mca_code(0x0090).1, Some(Class::Memory));
        assert_eq!(mca_code(0x0010).1, Some(Class::Core));
        assert!(mca_code(0x0400).0.contains("timer"));
        assert_eq!(mca_code(0x0005).1, Some(Class::Core));
        let (t, _) = decode_status(0xBE00_0000_0001_0150, Vendor::Amd);
        assert!(t.contains("uncorrected"), "{t}");
        assert!(t.contains("processor context corrupt"), "{t}");
        let (t, _) = decode_status(0x9800_0000_0002_0E0B, Vendor::Amd);
        assert!(
            t.contains("corrected") && t.contains("bus/interconnect"),
            "{t}"
        );
    }

    #[test]
    fn decode_events() {
        let e = ev(
            "whea-logger",
            19,
            "Warning",
            "A corrected hardware error has occurred.\r\n\r\nReported by component: Processor Core\r\nError Source: Corrected Machine Check\r\nError Type: Bus/Interconnect Error\r\nProcessor APIC ID: 0\r\n",
            &[
                ("ErrorSource", "1"),
                ("ApicId", "0"),
                ("MCABank", "5"),
                ("MciStat", "0x9800000000020e0b"),
            ],
        );
        let r = decode(&e, Vendor::Amd);
        assert!(!r.fatal);
        assert_eq!(r.class, Class::Interconnect);
        assert_eq!(r.source, "Corrected Machine Check");
        assert_eq!(r.apic, Some(0));
        assert_eq!(r.bank, Some(5));
        assert!(r.bank_name.as_deref().unwrap().contains("EX"));
        // Data only, offline (no message).
        let e = ev(
            "whea-logger",
            18,
            "Error",
            "",
            &[
                ("ErrorSource", "0"),
                ("ApicId", "0x8"),
                ("MCABank", "0"),
                ("MciStat", "0xbc00000000010150"),
            ],
        );
        let r = decode(&e, Vendor::Intel);
        assert!(r.fatal);
        assert_eq!(r.class, Class::Core);
        assert_eq!(r.apic, Some(8));
        assert!(r.bank_name.unwrap().contains("IFU"));
        let e = ev(
            "whea-logger",
            17,
            "Warning",
            "",
            &[
                ("ErrorSource", "4"),
                ("Bus", "0x1"),
                ("Device", "0x0"),
                ("Function", "0x0"),
            ],
        );
        assert_eq!(decode(&e, Vendor::Amd).class, Class::Pcie);
    }

    #[test]
    fn bugcheck_124_decoding() {
        let e = ev(
            "wer-systemerrorreporting",
            1001,
            "Error",
            "",
            &[(
                "param1",
                "0x00000124 (0x0000000000000000, 0xffffa00000000000, 0x00000000bc000000, 0x0000000000010150)",
            )],
        );
        let b = bugcheck_124(&e, Vendor::Amd).unwrap();
        assert!(b.meaning.contains("machine check"));
        assert!(b.meaning.contains("cache hierarchy"), "{}", b.meaning);
        let e = ev(
            "kernel-power",
            41,
            "Critical",
            "",
            &[("BugcheckCode", "292"), ("BugcheckParameter1", "0x4")],
        );
        assert!(
            bugcheck_124(&e, Vendor::Amd)
                .unwrap()
                .meaning
                .contains("PCI")
        );
        let e = ev("kernel-power", 41, "Critical", "", &[("BugcheckCode", "0")]);
        assert!(bugcheck_124(&e, Vendor::Amd).is_none());
    }

    #[test]
    fn run_counts_and_single_core() {
        let p = super::super::platform::tests_platform("AMD Ryzen 7 7800X3D 8-Core Processor");
        let mut evs = Vec::new();
        for i in 0..6 {
            let mut e = ev(
                "whea-logger",
                19,
                "Warning",
                "",
                &[
                    ("ErrorSource", "1"),
                    ("ApicId", "6"),
                    ("MCABank", "0"),
                    ("MciStat", "0x9800000000010150"),
                ],
            );
            e.time = Timestamp::from_second(1_800_000_000 + i * 60).ok();
            evs.push(e);
        }
        let mut out = Out::default();
        let (f, md) = run(&evs, true, &p, &mut out);
        assert_eq!(f.total, 6);
        assert_eq!(f.core_errors, 6);
        assert_eq!(f.top_apic, Some((6, 6)));
        assert!(md.contains("LS (load/store"));
        let core = out
            .findings
            .iter()
            .find(|f| f.title.contains("corrected CPU core"))
            .unwrap();
        assert!(
            core.details.iter().any(|d| d.contains("core ~3")),
            "{:?}",
            core.details
        );
        assert_eq!(out.timeline.len(), 1);
    }
}
