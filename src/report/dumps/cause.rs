//! "Probably caused by" without symbols: map the code addresses a bugcheck carries (faulting
//! IP, exception address, responsible driver, saved CONTEXT/trap frame RIP) and the values
//! on the saved stack into the triage dump's driver ranges, and rank non-Windows drivers.
//!
//! Confidence:
//! - `direct`: a documented code-address parameter (or saved RIP) is inside the driver.
//! - `stack`: only found as a value on the saved stack (heuristic: return addresses, but
//!   also stale data pointers).
//! - `none`: nothing points at a non-Windows driver.

use std::collections::BTreeMap;

use serde::Serialize;

use super::bugcheck;
use super::kernel::KernelDump;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    None,
    Stack,
    Direct,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Direct => "direct (faulting address)",
            Confidence::Stack => "stack scan (heuristic)",
            Confidence::None => "-",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub module: String,
    pub windows: bool,
    /// Number of stack values inside it.
    pub stack_hits: usize,
    /// Index of the first stack value inside it (0 = closest to the crash).
    pub first_stack_pos: Option<usize>,
    /// Which direct addresses hit it.
    pub direct: Vec<String>,
    pub unloaded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Attribution {
    /// Best guess, e.g. "nvlddmkm.sys".
    pub probable: Option<String>,
    pub confidence: Confidence,
    /// Why (one line).
    pub reason: String,
    /// All modules that something pointed at, best first.
    pub candidates: Vec<Candidate>,
    /// Direct addresses and where they point ("module+0xoff" or "?").
    pub addresses: Vec<String>,
}

/// Windows' own kernel modules: usually where a crash surfaces, rarely its cause.
const WINDOWS_MODULES: &[&str] = &[
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrnlpa.exe",
    "ntkrpamp.exe",
    "nt",
    "hal.dll",
    "halmacpi.dll",
    "halacpi.dll",
    "kd.dll",
    "kdcom.dll",
    "kdnet.dll",
    "pshed.dll",
    "bootvid.dll",
    "ci.dll",
    "clfs.sys",
    "tm.sys",
    "cng.sys",
    "ksecdd.sys",
    "ksecpkg.sys",
    "msrpc.sys",
    "werkernel.sys",
    "clipsp.sys",
    "fltmgr.sys",
    "fltmgr",
    "ndis.sys",
    "netio.sys",
    "tcpip.sys",
    "afd.sys",
    "afunix.sys",
    "http.sys",
    "mup.sys",
    "rdbss.sys",
    "mrxsmb.sys",
    "mrxsmb20.sys",
    "srv2.sys",
    "srvnet.sys",
    "ntfs.sys",
    "refs.sys",
    "fastfat.sys",
    "exfat.sys",
    "storport.sys",
    "stornvme.sys",
    "storahci.sys",
    "classpnp.sys",
    "disk.sys",
    "partmgr.sys",
    "volmgr.sys",
    "volmgrx.sys",
    "volsnap.sys",
    "volume.sys",
    "mountmgr.sys",
    "fvevol.sys",
    "iorate.sys",
    "acpi.sys",
    "pci.sys",
    "pdc.sys",
    "wdf01000.sys",
    "wdfldr.sys",
    "dxgkrnl.sys",
    "dxgmms1.sys",
    "dxgmms2.sys",
    "watchdog.sys",
    "basicdisplay.sys",
    "basicrender.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "win32kns.sys",
    "cdd.dll",
    "usbxhci.sys",
    "ucx01000.sys",
    "usbhub3.sys",
    "usbport.sys",
    "usbhub.sys",
    "usbccgp.sys",
    "hidclass.sys",
    "hidparse.sys",
    "kbdclass.sys",
    "mouclass.sys",
    "ks.sys",
    "portcls.sys",
    "hdaudbus.sys",
    "fwpkclnt.sys",
    "wfplwfs.sys",
    "ndu.sys",
    "nsiproxy.sys",
    "netbt.sys",
    "tdx.sys",
    "wd.sys",
    "wdfilter.sys",
    "wdboot.sys",
    "wdnisdrv.sys",
    "msseccore.sys",
    "cimfs.sys",
    "bindflt.sys",
    "wcifs.sys",
    "storqosflt.sys",
    "fileinfo.sys",
    "luafv.sys",
    "npfs.sys",
    "msfs.sys",
    "cldflt.sys",
    "intelppm.sys",
    "amdppm.sys",
    "processr.sys",
    "vdrvroot.sys",
    "hvsocket.sys",
    "vmbus.sys",
    "winhvr.sys",
    "winhv.sys",
    "securekernel.exe",
    "spaceport.sys",
    "pcw.sys",
    "condrv.sys",
    "null.sys",
    "beep.sys",
    "peauth.sys",
    "rdyboost.sys",
    "mssmbios.sys",
    "acpiex.sys",
    "ehstorclass.sys",
    "dumpstorport.sys",
    "crashdmp.sys",
    "dumpfve.sys",
];

pub fn is_windows_module(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    WINDOWS_MODULES.contains(&n.as_str())
        || n.starts_with("dump_")
        || n.starts_with("win32k")
        || n.starts_with("ntkrnl")
}

/// Well-known third-party drivers (lowercase name prefix → what it is).
const KNOWN_DRIVERS: &[(&str, &str)] = &[
    ("nvlddmkm", "NVIDIA display driver"),
    ("nvhda", "NVIDIA HD audio"),
    ("nvvad", "NVIDIA virtual audio"),
    ("amdkmdag", "AMD display driver"),
    ("atikmdag", "AMD display driver (legacy)"),
    ("atikmpag", "AMD display miniport"),
    ("amdkmpfd", "AMD display filter"),
    ("igdkmd", "Intel display driver"),
    ("rt640x64", "Realtek Ethernet"),
    ("rt68cx", "Realtek Ethernet"),
    ("rtwlane", "Realtek Wi-Fi"),
    ("rtkvhd64", "Realtek audio"),
    ("e1d", "Intel Ethernet"),
    ("e2f", "Intel Ethernet (I225/I226)"),
    ("netwtw", "Intel Wi-Fi"),
    ("netwbw", "Intel Wi-Fi"),
    ("rtux64w10", "Realtek USB Ethernet"),
    ("iastor", "Intel Rapid Storage"),
    ("rcraid", "AMD RAID"),
    ("amdpsp", "AMD PSP"),
    ("amdgpio", "AMD GPIO"),
    ("amdi2c", "AMD I2C"),
    ("amdsafd", "AMD storage filter"),
    ("asio", "ASUS hardware I/O (Armoury Crate/AI Suite)"),
    ("asupio", "ASUS hardware I/O"),
    ("asusfan", "ASUS fan control"),
    ("glckio", "ASUS/Gigabyte hardware I/O"),
    ("gdrv", "Gigabyte hardware I/O"),
    ("rtcore64", "MSI Afterburner / RivaTuner hardware I/O"),
    ("winring0", "WinRing0 hardware I/O (monitoring/RGB tools)"),
    ("cpuz", "CPU-Z hardware I/O"),
    ("hwinfo", "HWiNFO hardware I/O"),
    ("inpoutx64", "generic port I/O driver (RGB tools)"),
    ("easyanticheat", "Easy Anti-Cheat"),
    ("beddaisy", "BattlEye anti-cheat"),
    ("bedaisy", "BattlEye anti-cheat"),
    ("vgk", "Riot Vanguard anti-cheat"),
    ("faceit", "FACEIT anti-cheat"),
    ("aswsp", "Avast/AVG self-protection"),
    ("aswsnx", "Avast/AVG"),
    ("klif", "Kaspersky"),
    ("bdselfpr", "Bitdefender"),
    ("mbam", "Malwarebytes"),
    ("epfw", "ESET"),
    ("ehdrv", "ESET"),
    ("dtsoftbus", "DAEMON Tools virtual bus"),
    ("vboxdrv", "VirtualBox"),
    ("vmx86", "VMware"),
    ("wintun", "WireGuard/VPN tunnel"),
    ("tap0901", "OpenVPN TAP"),
    ("lgcorebus", "Logitech"),
    ("logi", "Logitech"),
    ("razer", "Razer"),
    ("corsair", "Corsair"),
    ("cvusbdrv", "Corsair"),
    ("mvvad", "virtual audio"),
    ("vbaudio", "VB-Audio virtual cable"),
];

/// What a driver is, if well known.
pub fn describe_driver(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    KNOWN_DRIVERS
        .iter()
        .find(|(p, _)| n.starts_with(p))
        .map(|(_, d)| *d)
}

/// How many stack values to scan at most.
const MAX_STACK_VALUES: usize = 64 * 1024;

pub fn attribute(d: &KernelDump) -> Attribution {
    let mut addresses = Vec::new();
    let mut cands: BTreeMap<String, Candidate> = BTreeMap::new();
    let Some(t) = &d.triage else {
        return Attribution {
            probable: None,
            confidence: Confidence::None,
            reason: "no driver list in this dump (not a minidump, or unreadable)".into(),
            candidates: Vec::new(),
            addresses: bugcheck::code_address_params(d.bugcheck, &d.params)
                .into_iter()
                .map(|(what, a)| format!("{what}: 0x{a:X}"))
                .collect(),
        };
    };
    let entry = |cands: &mut BTreeMap<String, Candidate>, name: &str, unloaded: bool| {
        let key = name.to_ascii_lowercase();
        cands.entry(key).or_insert_with(|| Candidate {
            module: name.to_string(),
            windows: is_windows_module(name),
            stack_hits: 0,
            first_stack_pos: None,
            direct: Vec::new(),
            unloaded,
        });
        name.to_ascii_lowercase()
    };

    // Direct addresses.
    let mut direct: Vec<(String, u64)> = bugcheck::code_address_params(d.bugcheck, &d.params)
        .into_iter()
        .map(|(w, a)| (w.to_string(), a))
        .collect();
    for s in &d.saved_ips {
        direct.push((s.what.to_string(), s.ip));
    }
    for (what, a) in &direct {
        let hit = if let Some(m) = t.driver_at(*a) {
            Some((m.name.clone(), a - m.base, false))
        } else {
            t.unloaded_at(*a)
                .map(|u| (format!("{} (unloaded)", u.name), a - u.start, true))
        };
        match hit {
            Some((name, off, unl)) => {
                addresses.push(format!("{what}: 0x{a:X} = {name}+0x{off:X}"));
                let k = entry(&mut cands, &name, unl);
                if let Some(c) = cands.get_mut(&k) {
                    c.direct.push(what.clone());
                }
            }
            None => addresses.push(format!("{what}: 0x{a:X} (not inside any listed driver)")),
        }
    }

    // Stack scan.
    let (word, kmin) = if d.is_64() {
        (8, d.kernel_min())
    } else {
        (4, d.kernel_min())
    };
    for (pos, chunk) in t
        .stack
        .chunks_exact(word)
        .take(MAX_STACK_VALUES)
        .enumerate()
    {
        let v = if word == 8 {
            u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]))
        } else {
            u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4])) as u64
        };
        if v < kmin {
            continue;
        }
        let Some(m) = t.driver_at(v) else { continue };
        // A pointer to the image header is data, not a return address.
        if v == m.base {
            continue;
        }
        let k = entry(&mut cands, &m.name, false);
        if let Some(c) = cands.get_mut(&k) {
            c.stack_hits += 1;
            c.first_stack_pos.get_or_insert(pos);
        }
    }

    let mut candidates: Vec<Candidate> = cands.into_values().collect();
    candidates.sort_by(|a, b| {
        // Third-party first, then direct hits, then nearest to the crash, then most hits.
        a.windows
            .cmp(&b.windows)
            .then(a.direct.is_empty().cmp(&b.direct.is_empty()))
            .then(
                a.first_stack_pos
                    .unwrap_or(usize::MAX)
                    .cmp(&b.first_stack_pos.unwrap_or(usize::MAX)),
            )
            .then(b.stack_hits.cmp(&a.stack_hits))
    });

    let third_direct = candidates
        .iter()
        .find(|c| !c.windows && !c.direct.is_empty());
    let third_stack = candidates.iter().find(|c| !c.windows && c.stack_hits > 0);
    let win_direct = candidates
        .iter()
        .find(|c| c.windows && !c.direct.is_empty());

    let (probable, confidence, reason) = if d.bugcheck == 0x124 {
        (
            None,
            Confidence::None,
            "WHEA: the hardware reported the error; drivers on the stack are bystanders".into(),
        )
    } else if let Some(c) = third_direct {
        (
            Some(c.module.clone()),
            Confidence::Direct,
            format!("{} points into it", c.direct.join(", ")),
        )
    } else if let Some(c) = third_stack {
        let mut r = format!(
            "{} value(s) on the saved stack point into it (nearest at slot {})",
            c.stack_hits,
            c.first_stack_pos.unwrap_or(0)
        );
        if let Some(w) = win_direct {
            r.push_str(&format!("; the faulting address itself is in {}", w.module));
        }
        (Some(c.module.clone()), Confidence::Stack, r)
    } else if let Some(w) = win_direct {
        (
            None,
            Confidence::None,
            format!(
                "only Windows modules involved (faulting address in {}): typical of memory corruption, or a driver that left no trace",
                w.module
            ),
        )
    } else if t.stack.is_empty() && direct.is_empty() {
        (
            None,
            Confidence::None,
            "no faulting address parameter and no saved stack".into(),
        )
    } else {
        (
            None,
            Confidence::None,
            "nothing points at a non-Windows driver".into(),
        )
    };
    Attribution {
        probable,
        confidence,
        reason,
        candidates,
        addresses,
    }
}

#[cfg(test)]
mod tests {
    use super::super::bytes::FileSrc;
    use super::super::kernel::fixture::*;
    use super::super::kernel::{self, DUMP_TYPE_TRIAGE};
    use super::*;
    use crate::report::test_util::TempArchive;

    const NT: u64 = 0xFFFF_F800_1000_0000;
    const NV: u64 = 0xFFFF_F800_4000_0000;
    const RT: u64 = 0xFFFF_F800_5000_0000;

    fn dump(code: u32, params: [u64; 4], stack: &[u64]) -> KernelDump {
        let drivers = [
            Drv {
                name: "ntoskrnl.exe",
                base: NT,
                size: 0x100_0000,
                ts: 1,
            },
            Drv {
                name: "nvlddmkm.sys",
                base: NV,
                size: 0x200_0000,
                ts: 2,
            },
            Drv {
                name: "rt640x64.sys",
                base: RT,
                size: 0x10_0000,
                ts: 3,
            },
        ];
        let b = build64(&Spec {
            code,
            params,
            time: 0,
            build: 22631,
            drivers: &drivers,
            stack,
            unloaded: &[],
            dump_type: DUMP_TYPE_TRIAGE,
        });
        let t = TempArchive::new(&format!("cause{code:x}{}", stack.len()));
        t.put("a.dmp", &b);
        kernel::parse(&mut FileSrc::open(&t.0.join("a.dmp")).unwrap()).unwrap()
    }

    #[test]
    fn direct_hit_wins() {
        let d = dump(0xD1, [0, 2, 0, RT + 0x10], &[NV + 5, NV + 6]);
        let a = attribute(&d);
        assert_eq!(a.probable.as_deref(), Some("rt640x64.sys"));
        assert_eq!(a.confidence, Confidence::Direct);
        assert!(a.addresses[0].contains("rt640x64.sys+0x10"));
    }

    #[test]
    fn stack_scan_when_ip_in_kernel() {
        let d = dump(
            0x50,
            [0, 0, NT + 0x99, 0],
            &[NT + 1, NV, NV + 0x40, RT + 1, NV + 0x41],
        );
        let a = attribute(&d);
        assert_eq!(a.probable.as_deref(), Some("nvlddmkm.sys"));
        assert_eq!(a.confidence, Confidence::Stack);
        let nv = a
            .candidates
            .iter()
            .find(|c| c.module == "nvlddmkm.sys")
            .unwrap();
        // The pointer to the image base is ignored.
        assert_eq!(nv.stack_hits, 2);
        assert!(a.reason.contains("ntoskrnl.exe"));
    }

    #[test]
    fn whea_is_not_blamed_on_drivers() {
        let d = dump(0x124, [0, 0, 0, 0], &[NV + 1]);
        let a = attribute(&d);
        assert!(a.probable.is_none());
        assert!(a.reason.contains("WHEA"));
    }

    #[test]
    fn windows_only() {
        let d = dump(0x1A, [0x41790, 0, 0, 0], &[NT + 1]);
        let a = attribute(&d);
        assert!(a.probable.is_none());
        assert!(is_windows_module("NTOSKRNL.EXE"));
        assert!(!is_windows_module("nvlddmkm.sys"));
        assert_eq!(
            describe_driver("nvlddmkm.sys"),
            Some("NVIDIA display driver")
        );
    }
}
