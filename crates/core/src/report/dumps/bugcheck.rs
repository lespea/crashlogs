//! Bugcheck (stop code) knowledge: names, what they usually mean, typical causes, parameter
//! decoding, and which parameters hold code addresses (for "probably caused by").
//!
//! Source: Microsoft's "Bug Check Code Reference"
//! (<https://learn.microsoft.com/windows-hardware/drivers/debugger/bug-check-code-reference2>)
//! and the per-code pages linked from it; the cause notes are the usual field experience
//! summarised (they are hints for a human, not proof).

use std::fmt::Write as _;

use serde::Serialize;

/// Rough area a stop code points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Memory-manager / pool / list corruption: bad RAM or overclock just as often as a
    /// driver bug.
    Memory,
    /// Reported by the hardware itself (WHEA, machine check, NMI) or a CPU that stopped.
    Hardware,
    /// Usually a (third-party) driver bug.
    Driver,
    /// Display driver / GPU.
    Graphics,
    /// Disk / storage path.
    Storage,
    /// Power transitions (sleep, hibernate, device power).
    Power,
    /// Live dump (system kept running).
    Live,
    Other,
}

pub struct BugInfo {
    pub code: u32,
    pub name: &'static str,
    pub class: Class,
    pub meaning: &'static str,
    pub causes: &'static str,
}

const fn b(
    code: u32,
    name: &'static str,
    class: Class,
    meaning: &'static str,
    causes: &'static str,
) -> BugInfo {
    BugInfo {
        code,
        name,
        class,
        meaning,
        causes,
    }
}

use Class::*;

#[rustfmt::skip]
pub const TABLE: &[BugInfo] = &[
    b(0x01, "APC_INDEX_MISMATCH", Driver, "A kernel APC disable/enable count mismatch on return from a system call.", "Driver or file-system filter bug; sometimes anti-cheat/AV drivers."),
    b(0x0A, "IRQL_NOT_LESS_OR_EQUAL", Memory, "Kernel code touched pageable or invalid memory at a raised IRQL.", "Driver bug, or a corrupted pointer from bad RAM / unstable overclock (EXPO/XMP, PBO)."),
    b(0x12, "TRAP_CAUSE_UNKNOWN", Hardware, "A trap of unknown cause.", "Hardware (CPU/RAM) instability."),
    b(0x13, "EMPTY_THREAD_REAPER_LIST", Memory, "The thread reaper list is corrupt.", "Memory corruption (driver or RAM)."),
    b(0x18, "REFERENCE_BY_POINTER", Driver, "An object's reference count went illegal.", "Driver reference counting bug; rarely RAM."),
    b(0x19, "BAD_POOL_HEADER", Memory, "A pool allocation header is corrupt.", "A driver overwrote pool memory (try Driver Verifier), or bad RAM."),
    b(0x1A, "MEMORY_MANAGEMENT", Memory, "The memory manager found corrupted internal state (parameter 1 = subtype).", "Very often defective/unstable RAM (EXPO/XMP), sometimes a driver or the storage path."),
    b(0x1E, "KMODE_EXCEPTION_NOT_HANDLED", Driver, "A kernel-mode exception was not caught.", "Driver bug at the exception address; illegal/privileged instruction codes point at CPU/RAM."),
    b(0x24, "NTFS_FILE_SYSTEM", Storage, "A problem in ntfs.sys.", "Disk/file-system corruption (run chkdsk), failing disk, or filter drivers (AV)."),
    b(0x3B, "SYSTEM_SERVICE_EXCEPTION", Driver, "An exception while executing a system call (switching user to kernel).", "Driver bug (graphics, AV, anti-cheat are common), or memory corruption."),
    b(0x3D, "INTERRUPT_EXCEPTION_NOT_HANDLED", Hardware, "An exception in an interrupt handler was not handled.", "Driver or hardware."),
    b(0x44, "MULTIPLE_IRP_COMPLETE_REQUESTS", Driver, "A driver completed an IRP that was already complete.", "Driver bug."),
    b(0x4E, "PFN_LIST_CORRUPT", Memory, "The page frame number (PFN) list is corrupt.", "Bad RAM / unstable memory overclock, or a driver passing a bad MDL."),
    b(0x50, "PAGE_FAULT_IN_NONPAGED_AREA", Memory, "Invalid system memory was referenced.", "Driver bug, AV, or bad RAM / unstable overclock (random addresses each time point at RAM)."),
    b(0x77, "KERNEL_STACK_INPAGE_ERROR", Storage, "A page of kernel stack could not be read back from the pagefile.", "Disk / cable / controller problems, or bad RAM."),
    b(0x7A, "KERNEL_DATA_INPAGE_ERROR", Storage, "A page of kernel data could not be read from the pagefile/disk.", "Failing disk, cable, storage driver, or bad RAM."),
    b(0x7B, "INACCESSIBLE_BOOT_DEVICE", Storage, "Windows lost access to the system partition during boot.", "Storage controller mode change (AHCI/RAID/VMD), storage driver, disk failure."),
    b(0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", Driver, "A system thread raised an exception that was not caught.", "Driver bug at the exception address; memory corruption if the address is random."),
    b(0x7F, "UNEXPECTED_KERNEL_MODE_TRAP", Hardware, "The CPU raised a trap the kernel did not catch (parameter 1 = trap number).", "Double fault (stack overflow) from drivers, or hardware: CPU/RAM instability, overclock."),
    b(0x80, "NMI_HARDWARE_FAILURE", Hardware, "A non-maskable interrupt signalled a hardware failure.", "Hardware (RAM parity, PCIe device, chipset)."),
    b(0x8E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED", Driver, "A kernel-mode exception was not caught (older form of 0x1E).", "Driver bug or memory corruption."),
    b(0x9C, "MACHINE_CHECK_EXCEPTION", Hardware, "Fatal machine check (pre-WHEA form of 0x124).", "CPU/RAM/motherboard hardware error or instability."),
    b(0x9F, "DRIVER_POWER_STATE_FAILURE", Power, "A driver did not complete a power IRP in time (sleep/resume/shutdown).", "The driver holding the IRP (see `!irp`): often GPU, network, USB, storage drivers."),
    b(0xA0, "INTERNAL_POWER_ERROR", Power, "The power policy manager hit a fatal error.", "Hibernation file / sleep problems, BIOS/ACPI, drivers."),
    b(0xBE, "ATTEMPTED_WRITE_TO_READONLY_MEMORY", Driver, "A driver wrote to read-only memory.", "Driver bug, sometimes memory corruption."),
    b(0xC1, "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION", Driver, "Driver Verifier special pool caught a write past an allocation.", "The driver being verified."),
    b(0xC2, "BAD_POOL_CALLER", Driver, "A thread made a bad pool request (double free, wrong IRQL, ...).", "Driver bug (Driver Verifier helps), rarely RAM."),
    b(0xC4, "DRIVER_VERIFIER_DETECTED_VIOLATION", Driver, "Driver Verifier caught a driver breaking the rules.", "The driver named by `!analyze -v`."),
    b(0xC5, "DRIVER_CORRUPTED_EXPOOL", Driver, "A driver touched pool memory at a bad IRQL or after freeing it.", "Driver bug at parameter 4, or memory corruption."),
    b(0xC7, "TIMER_OR_DPC_INVALID", Driver, "A timer or DPC was found in memory being freed.", "Driver unloaded/freed memory without cancelling its timer/DPC."),
    b(0xCA, "PNP_DETECTED_FATAL_ERROR", Driver, "Plug and Play found a severe driver/device error.", "Driver bug."),
    b(0xCE, "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS", Driver, "A driver unloaded but left timers/DPCs/worker threads behind.", "The unloaded driver (see unloaded-driver list)."),
    b(0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", Driver, "A driver touched pageable/invalid memory at a raised IRQL.", "The driver at parameter 4 (network/Wi-Fi/USB/GPU drivers are frequent); RAM if random."),
    b(0xD5, "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", Driver, "A driver used memory after freeing it (special pool).", "Driver bug."),
    b(0xD6, "DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION", Driver, "A driver read/wrote past its allocation (special pool).", "Driver bug."),
    b(0xE2, "MANUALLY_INITIATED_CRASH", Other, "The user crashed the system on purpose (keyboard CrashOnCtrlScroll).", "Deliberate."),
    b(0xEA, "THREAD_STUCK_IN_DEVICE_DRIVER", Graphics, "A thread was stuck in a display driver in an endless loop.", "Display driver or GPU (overheating, overclock, power)."),
    b(0xEF, "CRITICAL_PROCESS_DIED", Other, "A critical system process (csrss, wininit, smss, services...) died.", "Storage/RAM corruption, failing disk, broken system files (sfc/DISM), security software."),
    b(0xF4, "CRITICAL_OBJECT_TERMINATION", Storage, "A critical process or thread terminated (older form of 0xEF).", "Often storage: failing disk/SSD, cable, controller driver; also RAM."),
    b(0xF7, "DRIVER_OVERRAN_STACK_BUFFER", Driver, "A driver overran a stack buffer (/GS cookie).", "Driver bug, or memory corruption."),
    b(0xFC, "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", Driver, "Kernel tried to execute non-executable memory.", "Driver bug, or memory corruption."),
    b(0xFE, "BUGCODE_USB_DRIVER", Driver, "A USB driver error.", "USB host/hub driver, a USB device or its driver."),
    b(0x101, "CLOCK_WATCHDOG_TIMEOUT", Hardware, "A CPU core stopped answering clock interrupts.", "CPU instability: overclock/undervolt (PBO, Curve Optimizer), BIOS bugs, VRM/PSU; rarely drivers."),
    b(0x109, "CRITICAL_STRUCTURE_CORRUPTION", Memory, "PatchGuard found a modified kernel structure/code.", "A driver patching the kernel (cheats/anti-cheat/old AV) or memory corruption (RAM)."),
    b(0x10D, "WDF_VIOLATION", Driver, "A KMDF driver broke framework rules.", "The KMDF driver."),
    b(0x10E, "VIDEO_MEMORY_MANAGEMENT_INTERNAL", Graphics, "The video memory manager hit an inconsistency.", "GPU driver, GPU VRAM/overclock."),
    b(0x113, "VIDEO_DXGKRNL_FATAL_ERROR", Graphics, "The DirectX graphics kernel hit a fatal error.", "GPU driver, GPU hardware."),
    b(0x116, "VIDEO_TDR_FAILURE", Graphics, "The GPU hung and the display driver could not be reset (TDR failed).", "GPU driver, unstable GPU overclock, overheating, PSU/power delivery, riser/PCIe."),
    b(0x117, "VIDEO_TDR_TIMEOUT_DETECTED", Graphics, "The GPU hung, the driver was reset (live dump; the system survived).", "GPU driver, GPU overclock/heat/power."),
    b(0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", Graphics, "The GPU scheduler found a fatal violation.", "GPU driver; sometimes GPU hardware/RAM."),
    b(0x11A, "EM_INITIALIZATION_FAILURE", Other, "Errata manager initialization failed.", "Boot-time problem."),
    b(0x124, "WHEA_UNCORRECTABLE_ERROR", Hardware, "The hardware reported an uncorrectable error (parameter 1 = error source).", "CPU/cache/memory controller errors from overclock/undervolt/EXPO, RAM, PCIe devices, PSU; drivers are almost never the cause."),
    b(0x127, "PAGE_NOT_ZERO", Memory, "A page that should be zeroed was not.", "Bad RAM (or a driver writing to freed memory)."),
    b(0x12B, "FAULTY_HARDWARE_CORRUPTED_PAGE", Memory, "A single-bit error was found in a page: RAM corruption.", "Defective RAM or unstable memory overclock (EXPO/XMP)."),
    b(0x133, "DPC_WATCHDOG_VIOLATION", Driver, "A DPC/ISR ran too long (parameter 1: 0 = single DPC, 1 = cumulative).", "Storage (SSD firmware, storahci/iaStor), network or GPU drivers; also old SSD firmware."),
    b(0x139, "KERNEL_SECURITY_CHECK_FAILURE", Memory, "The kernel detected corruption of a critical data structure (parameter 1 = fast-fail type).", "Driver bug (corrupt LIST_ENTRY, stack buffer overrun) or bad RAM."),
    b(0x13A, "KERNEL_MODE_HEAP_CORRUPTION", Memory, "The kernel heap manager found corruption.", "Driver bug or bad RAM."),
    b(0x141, "VIDEO_ENGINE_TIMEOUT_DETECTED", Graphics, "A GPU engine timed out (live dump; the system survived).", "GPU driver, GPU overclock/heat/power."),
    b(0x144, "BUGCODE_USB3_DRIVER", Driver, "A USB 3 driver error.", "USB 3 controller/hub driver or a USB device."),
    b(0x14F, "PDC_WATCHDOG_TIMEOUT", Power, "A system component did not respond during a connected standby transition.", "Drivers/firmware around modern standby."),
    b(0x154, "UNEXPECTED_STORE_EXCEPTION", Storage, "The memory-compression store hit an unexpected exception.", "Disk/SSD or storage driver problems, bad RAM, pagefile issues."),
    b(0x157, "KERNEL_THREAD_PRIORITY_FLOOR_VIOLATION", Driver, "A kernel thread's priority floor was violated.", "Driver bug."),
    b(0x15F, "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", Live, "Connected standby took too long (live dump).", "Drivers around modern standby."),
    b(0x161, "LIVE_SYSTEM_DUMP", Live, "A live dump was requested.", "Diagnostic, not a crash."),
    b(0x164, "WIN32K_CRITICAL_FAILURE", Other, "win32k hit a critical failure.", "Graphics/input drivers, memory corruption."),
    b(0x187, "VIDEO_DWMINIT_TIMEOUT_FALLBACK_BDD", Graphics, "DWM failed to start in time, Windows fell back to the basic display driver.", "Display driver."),
    b(0x189, "BAD_OBJECT_HEADER", Memory, "An object header is corrupt.", "Driver bug or memory corruption."),
    b(0x193, "VIDEO_DXGKRNL_LIVEDUMP", Live, "The graphics kernel took a live dump.", "GPU driver."),
    b(0x1A1, "WIN32K_CALLOUT_WATCHDOG_LIVEDUMP", Live, "A win32k callout took too long (live dump).", "Graphics/input drivers or system load."),
    b(0x1A2, "WIN32K_CALLOUT_WATCHDOG_BUGCHECK", Other, "A win32k callout took too long.", "Graphics/input drivers or system hang."),
    b(0x1C4, "DRIVER_VERIFIER_DETECTED_VIOLATION_LIVEDUMP", Live, "Driver Verifier found a violation (live dump).", "The verified driver."),
    b(0x1C7, "STORE_DATA_STRUCTURE_CORRUPTION", Memory, "The memory-compression store found corruption.", "Bad RAM, storage, or driver."),
    b(0x1CA, "SYNTHETIC_WATCHDOG_TIMEOUT", Other, "A synthetic (hypervisor) watchdog timed out.", "System hang under virtualization (VBS/Hyper-V)."),
    b(0x1000007E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M", Driver, "Same as 0x7E.", "Driver bug at the exception address; memory corruption if the address is random."),
    b(0x1000008E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED_M", Driver, "Same as 0x8E.", "Driver bug or memory corruption."),
    b(0xDEADDEAD, "MANUALLY_INITIATED_CRASH1", Other, "Crash requested by the user/debugger.", "Deliberate."),
];

pub fn info(code: u32) -> Option<&'static BugInfo> {
    TABLE.iter().find(|i| i.code == code)
}

pub fn name(code: u32) -> &'static str {
    info(code).map(|i| i.name).unwrap_or("(unknown stop code)")
}

pub fn class(code: u32) -> Class {
    info(code).map(|i| i.class).unwrap_or(Other)
}

/// "0x0000001A" style, like the blue screen / WinDbg.
pub fn fmt_code(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Short "0x1A" style.
pub fn short_code(code: u32) -> String {
    format!("0x{code:X}")
}

/// Parameters that hold a code address (instruction pointer or an address inside the
/// responsible driver), per the per-code documentation.
pub fn code_address_params(code: u32, p: &[u64; 4]) -> Vec<(&'static str, u64)> {
    let v = match code {
        0x0A | 0xD1 | 0xC5 => vec![("faulting IP (parameter 4)", p[3])],
        0x50 | 0xCE | 0xD5 | 0xD6 => vec![("faulting IP (parameter 3)", p[2])],
        0x1E | 0x7E | 0x8E | 0x3B | 0x1000007E | 0x1000008E => {
            vec![("exception address (parameter 2)", p[1])]
        }
        0x116 | 0x117 | 0x141 => vec![("responsible driver (parameter 2)", p[1])],
        _ => vec![],
    };
    v.into_iter().filter(|(_, a)| *a != 0).collect()
}

/// Parameters that point at a saved CONTEXT record (x64 CONTEXT.Rip at +0xF8).
pub fn context_record_param(code: u32, p: &[u64; 4]) -> Option<u64> {
    match code {
        0x3B => Some(p[2]),
        0x7E | 0x1000007E => Some(p[3]),
        _ => None,
    }
    .filter(|&a| a != 0)
}

/// Parameters that point at a KTRAP_FRAME (x64 KTRAP_FRAME.Rip at +0x168).
pub fn trap_frame_param(code: u32, p: &[u64; 4]) -> Option<u64> {
    match code {
        0x8E | 0x1000008E => Some(p[2]),
        0x139 => Some(p[1]),
        _ => None,
    }
    .filter(|&a| a != 0)
}

/// WHEA_ERROR_SOURCE_TYPE (parameter 1 of 0x124), per the 0x124 documentation.
pub fn whea_source(t: u64) -> &'static str {
    match t {
        0x0 => "machine check exception (MCE): CPU / cache / memory controller",
        0x1 => "corrected machine check (CMC)",
        0x2 => "corrected platform error (CPE)",
        0x3 => "non-maskable interrupt (NMI)",
        0x4 => "PCI Express error: a PCIe device/slot/riser (GPU, NVMe, ...)",
        0x5 => "generic hardware error",
        0x6 => "INIT error (IA64)",
        0x7 => "BOOT error record (error from before this boot)",
        0x8 => "SCI-based generic error",
        0x9 => "IA64 machine check abort",
        0xA => "IA64 corrected machine check",
        0xB => "IA64 corrected platform error",
        0xC => "generic hardware error (v2)",
        0xD => "SCI-based generic error (v2)",
        0xE => "BMC error",
        0xF => "persistent memory error",
        0x10 => "device driver reported error",
        _ => "unknown error source",
    }
}

/// FAST_FAIL_* codes (winnt.h): parameter 1 of 0x139 and the first exception parameter of a
/// user-mode 0xC0000409.
pub fn fast_fail(code: u64) -> &'static str {
    match code {
        0 => "LEGACY_GS_VIOLATION",
        1 => "VTGUARD_CHECK_FAILURE",
        2 => "STACK_COOKIE_CHECK_FAILURE (stack buffer overrun)",
        3 => "CORRUPT_LIST_ENTRY (linked list corruption: driver bug or RAM)",
        4 => "INCORRECT_STACK",
        5 => "INVALID_ARG",
        6 => "GS_COOKIE_INIT",
        7 => "FATAL_APP_EXIT (abort()/terminate)",
        8 => "RANGE_CHECK_FAILURE",
        9 => "UNSAFE_REGISTRY_ACCESS",
        10 => "GUARD_ICALL_CHECK_FAILURE (CFG: bad indirect call)",
        11 => "GUARD_WRITE_CHECK_FAILURE",
        12 => "INVALID_FIBER_SWITCH",
        13 => "INVALID_SET_OF_CONTEXT",
        14 => "INVALID_REFERENCE_COUNT",
        18 => "INVALID_JUMP_BUFFER",
        19 => "MRDATA_MODIFIED",
        20 => "CERTIFICATION_FAILURE",
        21 => "INVALID_EXCEPTION_CHAIN",
        22 => "CRYPTO_LIBRARY",
        23 => "INVALID_CALL_IN_DLL_CALLOUT",
        24 => "INVALID_IMAGE_BASE",
        25 => "DLOAD_PROTECTION_FAILURE",
        26 => "UNSAFE_EXTENSION_CALL",
        27 => "DEPRECATED_SERVICE_INVOKED",
        28 => "INVALID_BUFFER_ACCESS",
        29 => "INVALID_BALANCED_TREE (red-black tree corruption)",
        30 => "INVALID_NEXT_THREAD",
        31 => "GUARD_ICALL_CHECK_SUPPRESSED",
        32 => "APCS_DISABLED",
        33 => "INVALID_IDLE_STATE",
        34 => "MRDATA_PROTECTION_FAILURE",
        35 => "UNEXPECTED_HEAP_EXCEPTION",
        36 => "INVALID_LOCK_STATE",
        37 => "GUARD_JUMPTABLE",
        38 => "INVALID_LONGJUMP_TARGET",
        39 => "INVALID_DISPATCH_CONTEXT",
        40 => "INVALID_THREAD",
        41 => "INVALID_SYSCALL_NUMBER",
        42 => "INVALID_FILE_OPERATION",
        43 => "LPAC_ACCESS_DENIED",
        44 => "GUARD_SS_FAILURE (CET shadow stack mismatch)",
        45 => "LOADER_CONTINUITY_FAILURE",
        46 => "GUARD_EXPORT_SUPPRESSION_FAILURE",
        47 => "INVALID_CONTROL_STACK",
        48 => "SET_CONTEXT_DENIED",
        49 => "INVALID_IAT",
        50 => "HEAP_METADATA_CORRUPTION",
        51 => "PAYLOAD_RESTRICTION_VIOLATION",
        52 => "LOW_LABEL_ACCESS_DENIED",
        53 => "ENCLAVE_CALL_FAILURE",
        54 => "UNHANDLED_LSS_EXCEPTON",
        55 => "ADMINLESS_ACCESS_DENIED",
        56 => "UNEXPECTED_CALL",
        57 => "CONTROL_INVALID_RETURN_ADDRESS",
        58 => "UNEXPECTED_HOST_BEHAVIOR",
        59 => "FLAGS_CORRUPTION",
        60 => "VEH_CORRUPTION",
        61 => "ETW_CORRUPTION",
        62 => "RIO_ABORT",
        63 => "INVALID_PFN",
        64 => "GUARD_ICALL_CHECK_FAILURE_XFG",
        65 => "CAST_GUARD",
        66 => "HOST_VISIBILITY_CHANGE",
        67 => "KERNEL_CET_SHADOW_STACK_ASSIST",
        68 => "PATCH_CALLBACK_FAILED",
        69 => "NTDLL_PATCH_FAILED",
        70 => "INVALID_FLS_DATA",
        _ => "unknown fast-fail code",
    }
}

/// MEMORY_MANAGEMENT (0x1A) parameter 1 subtypes (documented subset).
fn mm_subtype(p1: u64) -> Option<&'static str> {
    Some(match p1 {
        0x31 => "image relocation fix-up / image file corrupt (disk or RAM)",
        0x3F => "in-page of an image page failed a checksum (disk or RAM)",
        0x403 => "page table and PFN out of sync (typically RAM)",
        0x411 => "a PTE or PFN is corrupt (typically RAM)",
        0x1233 => "a driver tried to map a physical page that was not locked",
        0x5003 => "working set free list is corrupt (typically RAM)",
        0x5100 | 0x5200 => "free pool memory was corrupted",
        0x8884 => "two pages on the standby list do not match (corruption)",
        0x41201 => "a PTE is corrupt",
        0x41284 => "working set index corrupt (typically RAM)",
        0x41287 => "an illegal page fault occurred while holding working set synchronization",
        0x41790 => "a page table page is corrupt (typically RAM)",
        0x41792 => "a corrupted PTE was found (typically RAM)",
        0x41793 => "a page table page is corrupt (typically RAM)",
        0x61941 => "the paging hierarchy is corrupt (driver or RAM)",
        0x61946 => "an MDL being created is flawed (driver)",
        _ => return None,
    })
}

/// Human decoding of the parameters (lines), as far as documented.
pub fn decode_params(code: u32, p: &[u64; 4]) -> Vec<String> {
    let mut v = Vec::new();
    match code {
        0x0A | 0xD1 => {
            v.push(format!("memory referenced: 0x{:X}", p[0]));
            v.push(format!("IRQL: {}", p[1]));
            let op = if p[2] & 0x8 != 0 {
                "execute"
            } else if p[2] & 0x1 != 0 {
                "write"
            } else {
                "read"
            };
            v.push(format!("operation: {op}"));
            v.push(format!("faulting instruction: 0x{:X}", p[3]));
        }
        0x50 => {
            v.push(format!("memory referenced: 0x{:X}", p[0]));
            let op = match p[1] {
                0 => "read",
                1 | 2 => "write",
                0x10 => "execute",
                _ => "unknown",
            };
            v.push(format!("operation: {op}"));
            if p[2] != 0 {
                v.push(format!("faulting instruction: 0x{:X}", p[2]));
            }
        }
        0x1E | 0x7E | 0x8E | 0x3B | 0x1000007E | 0x1000008E => {
            v.push(format!(
                "exception: 0x{:08X} {}",
                p[0] as u32,
                exception_name(p[0] as u32)
            ));
            v.push(format!("exception address: 0x{:X}", p[1]));
            if matches!(p[0] as u32, 0xC000001D | 0xC0000096) {
                v.push(
                    "illegal/privileged instruction in kernel code: points at CPU/RAM instability"
                        .into(),
                );
            }
        }
        0x1A => {
            let s = mm_subtype(p[0]).unwrap_or("subtype not in the built-in table");
            v.push(format!("subtype 0x{:X}: {s}", p[0]));
        }
        0x7F => {
            let t = match p[0] {
                0x0 => "divide error",
                0x4 => "overflow",
                0x5 => "bound check",
                0x6 => "invalid opcode (CPU/RAM instability or corrupted code)",
                0x8 => "double fault (kernel stack overflow, or hardware)",
                _ => "other trap",
            };
            v.push(format!("trap 0x{:X}: {t}", p[0]));
        }
        0x9F => {
            let t = match p[0] {
                0x1 => "a device object being freed still has an outstanding power request",
                0x2 => "a device object completed a system power IRP without PoStartNextPowerIrp",
                0x3 => "a device object has been blocking a power IRP for too long",
                0x4 => "a power transition timed out waiting to synchronize with PnP",
                _ => "other subtype",
            };
            v.push(format!("subtype 0x{:X}: {t}", p[0]));
            if p[0] == 3 {
                v.push(format!(
                    "blocked IRP: 0x{:X} (WinDbg: `!irp 0x{:X}`; the driver on top of the IRP stack is the culprit)",
                    p[3], p[3]
                ));
            }
        }
        0x101 => {
            v.push(format!("clock interrupt timeout: 0x{:X} ticks", p[0]));
            v.push(format!("unresponsive processor index: {}", p[3]));
        }
        0x124 => {
            v.push(format!("error source 0x{:X}: {}", p[0], whea_source(p[0])));
            v.push(format!(
                "WHEA_ERROR_RECORD: 0x{:X} (WinDbg: `!errrec 0x{:X}`)",
                p[1], p[1]
            ));
            if p[0] == 0 {
                v.push(format!(
                    "MCi_STATUS: 0x{:08X}{:08X}",
                    p[2] as u32, p[3] as u32
                ));
            }
        }
        0x133 => {
            let t = match p[0] {
                0 => "a single DPC or ISR exceeded its time allotment (the driver is on the stack)",
                1 => {
                    "the system spent too long at DISPATCH_LEVEL in total (cumulative; storage/network/GPU drivers or SSD firmware)"
                }
                _ => "other subtype",
            };
            v.push(format!("subtype {}: {t}", p[0]));
        }
        0x139 => {
            v.push(format!("fast-fail {}: {}", p[0], fast_fail(p[0])));
            v.push(format!(
                "trap frame: 0x{:X}, exception record: 0x{:X}",
                p[1], p[2]
            ));
        }
        0x116 | 0x117 | 0x141 => {
            v.push(format!("address in the responsible driver: 0x{:X}", p[1]));
        }
        0xEF | 0xF4 => {
            v.push(format!(
                "process object: 0x{:X}",
                if code == 0xEF { p[0] } else { p[1] }
            ));
        }
        0x109 => {
            v.push(format!("corrupted region type: 0x{:X}", p[3]));
        }
        _ => {}
    }
    v
}

/// Common NTSTATUS / exception codes.
pub fn exception_name(code: u32) -> &'static str {
    match code {
        0x80000002 => "DATATYPE_MISALIGNMENT",
        0x80000003 => "BREAKPOINT (an int3 / __debugbreak; often a deliberate crash)",
        0x80000004 => "SINGLE_STEP",
        0xC0000005 => "ACCESS_VIOLATION",
        0xC0000006 => "IN_PAGE_ERROR (could not read the page from disk: storage problem)",
        0xC0000008 => "INVALID_HANDLE",
        0xC000001D => "ILLEGAL_INSTRUCTION (CPU instability if in a normal module)",
        0xC0000025 => "NONCONTINUABLE_EXCEPTION",
        0xC000008C => "ARRAY_BOUNDS_EXCEEDED",
        0xC000008E => "FLOAT_DIVIDE_BY_ZERO",
        0xC0000094 => "INTEGER_DIVIDE_BY_ZERO",
        0xC0000095 => "INTEGER_OVERFLOW",
        0xC0000096 => "PRIVILEGED_INSTRUCTION",
        0xC00000FD => "STACK_OVERFLOW",
        0xC0000135 => "DLL_NOT_FOUND",
        0xC0000142 => "DLL_INIT_FAILED",
        0xC0000194 => "POSSIBLE_DEADLOCK",
        0xC000027B => "STOWED_EXCEPTION (unhandled WinRT/Store app error)",
        0xC0000374 => "HEAP_CORRUPTION",
        0xC0000409 => "STACK_BUFFER_OVERRUN / fast fail (__fastfail; see subcode)",
        0xC0000417 => "INVALID_CRUNTIME_PARAMETER",
        0xC0000420 => "ASSERTION_FAILURE",
        0xC000041D => "FATAL_USER_CALLBACK_EXCEPTION",
        0xC0000602 => "FAIL_FAST_EXCEPTION",
        0xC06D007E => "DelayLoad: module not found",
        0xC06D007F => "DelayLoad: procedure not found",
        0xE0434352 => ".NET CLR exception",
        0xE06D7363 => "C++ exception (throw not caught)",
        0xCFFFFFFF => "application hang (Store app)",
        _ => "",
    }
}

/// One paragraph about a stop code for the "codes explained" list.
pub fn explain(code: u32) -> String {
    let mut s = String::new();
    match info(code) {
        Some(i) => {
            let _ = write!(
                s,
                "**{} {}**: {} Typical causes: {}",
                fmt_code(code),
                i.name,
                i.meaning,
                i.causes
            );
        }
        None => {
            let _ = write!(
                s,
                "**{}**: not in the built-in table; look it up in Microsoft's Bug Check Code Reference.",
                fmt_code(code)
            );
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_unique_and_sorted_enough() {
        let mut codes: Vec<u32> = TABLE.iter().map(|i| i.code).collect();
        let n = codes.len();
        codes.sort();
        codes.dedup();
        assert_eq!(n, codes.len(), "duplicate code in TABLE");
        assert!(n >= 40);
        for c in [
            0x0A, 0x1A, 0x1E, 0x3B, 0x4E, 0x50, 0x7E, 0x7F, 0x9F, 0xA0, 0xC2, 0xC5, 0xD1, 0xEF,
            0xF4, 0x101, 0x109, 0x10E, 0x113, 0x116, 0x117, 0x119, 0x124, 0x133, 0x139, 0x13A,
            0x154, 0x15F, 0x1C4,
        ] {
            assert!(info(c).is_some(), "0x{c:X} missing");
        }
    }

    #[test]
    fn address_params() {
        let p = [1, 2, 3, 4];
        assert_eq!(code_address_params(0xD1, &p)[0].1, 4);
        assert_eq!(code_address_params(0x50, &p)[0].1, 3);
        assert_eq!(code_address_params(0x3B, &p)[0].1, 2);
        assert!(code_address_params(0x124, &p).is_empty());
        assert!(code_address_params(0x50, &[1, 0, 0, 0]).is_empty());
        assert_eq!(context_record_param(0x3B, &p), Some(3));
        assert_eq!(trap_frame_param(0x139, &p), Some(2));
    }

    #[test]
    fn decoding() {
        let d = decode_params(0x124, &[0, 0xFFFF_1234, 0xBE00_0000, 0x0001_0005]);
        assert!(d[0].contains("machine check"));
        assert!(d[2].contains("BE00000000010005"));
        let d = decode_params(0x139, &[3, 0, 0, 0]);
        assert!(d[0].contains("CORRUPT_LIST_ENTRY"));
        let d = decode_params(0x1A, &[0x41790, 0, 0, 0]);
        assert!(d[0].contains("RAM"));
        assert!(explain(0x12345).contains("not in the built-in table"));
    }
}
