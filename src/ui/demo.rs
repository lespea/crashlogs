//! `--gui-demo` (hidden): plays a scripted fake run (~15 s) into the window without
//! collecting anything, to check the layout. With `--gui-screenshot <PATH>` the window is
//! captured to `<PATH>-1.png` (collecting), `-2.png` (stability test), `-3.png` (finished).

use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

use super::{UiEvent, emit};
use crate::model::Status;

const COLLECTORS: &[(&str, f64)] = &[
    ("Boot and Startup Repair", 2.0),
    ("Boot config (bcdedit, reagentc)", 1.0),
    ("Disk check (read-only chkdsk, fsutil)", 20.0),
    ("Event logs (raw)", 30.0),
    ("Key events", 15.0),
    ("Crash dumps", 5.0),
    ("Windows Error Reporting", 3.0),
    ("Setup and update logs", 4.0),
    ("SMART disk health", 2.0),
    ("System commands", 6.0),
    ("Power diagnostics", 25.0),
    ("msinfo32", 30.0),
    ("dxdiag", 20.0),
    ("CIM/WMI", 12.0),
    ("Registry exports", 4.0),
    ("Registry and services", 3.0),
    ("DISM offline image", 1.0),
    ("SMBIOS memory", 1.0),
    ("HWiNFO logs", 1.0),
    ("Previous stress tests", 1.0),
];

fn shot(hwnd: Option<isize>, base: Option<&Path>, n: u32) {
    let (Some(h), Some(b)) = (hwnd, base) else {
        return;
    };
    let p = PathBuf::from(format!("{}-{n}.png", b.display()));
    match super::gui::screenshot(h, &p) {
        Ok(()) => crate::outln!("screenshot: {}", p.display()),
        Err(e) => crate::errln!("screenshot {}: {e}", p.display()),
    }
}

fn done(name: &str, status: Status, secs: f64, note: Option<&str>) {
    let line = match status {
        Status::Ok => format!("[ok] {name} ({secs:.1}s)"),
        Status::Warn => format!("[warn] {name} ({secs:.1}s): {}", note.unwrap_or("")),
        Status::Skip => format!("[skip] {name}: {}", note.unwrap_or("")),
        Status::Timeout => format!("[warn] {name}: {}", note.unwrap_or("")),
        _ => format!("[fail] {name} ({secs:.1}s): {}", note.unwrap_or("")),
    };
    emit(UiEvent::CollectorDone {
        name: name.into(),
        status,
        secs,
        note: note.map(String::from),
        line,
    });
}

/// Play the fake run. `hwnd`: the window (for captures).
pub fn run(hwnd: Option<isize>, shots: Option<&Path>) {
    let host = "DEMO-PC";
    crate::outln!("{}", "=".repeat(72));
    crate::outln!(
        " crashlogs {} - Windows crash evidence collector (DEMO, nothing is collected)",
        env!("CARGO_PKG_VERSION")
    );
    emit(UiEvent::RunStarted {
        mode: format!("This PC ({host})"),
        admin: true,
        days: 30,
    });
    emit(UiEvent::Planned(
        COLLECTORS
            .iter()
            .map(|(n, e)| (n.to_string(), *e))
            .collect(),
    ));
    let tick = Duration::from_millis(250);
    // Skipped ones first, like the runner.
    done("DISM offline image", Status::Skip, 0.0, Some("live mode"));
    // Start the four longest, then finish/start in waves.
    let order: Vec<&str> = {
        let mut v: Vec<(&str, f64)> = COLLECTORS
            .iter()
            .copied()
            .filter(|(n, _)| *n != "DISM offline image")
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1));
        v.into_iter().map(|(n, _)| n).collect()
    };
    let mut running: Vec<&str> = Vec::new();
    let mut next = 0;
    let mut k = 0u32;
    emit(UiEvent::CollectorStarted("sensors".into()));
    while next < order.len() || !running.is_empty() {
        while running.len() < 4 && next < order.len() {
            emit(UiEvent::CollectorStarted(order[next].into()));
            running.push(order[next]);
            next += 1;
        }
        sleep(tick);
        k += 1;
        if k == 8 {
            shot(hwnd, shots, 1);
        }
        let name = running.remove(0);
        let secs = 0.4 + f64::from(k) * 0.37;
        match name {
            "Power diagnostics" => done(
                name,
                Status::Warn,
                secs,
                Some("powercfg /sleepstudy: exit code 1"),
            ),
            "dxdiag" => done(name, Status::Timeout, 60.0, Some("timed out after 60s")),
            "Windows Error Reporting" => done(
                name,
                Status::Fail,
                secs,
                Some("access denied (not running as administrator?)"),
            ),
            _ => done(name, Status::Ok, secs, None),
        }
    }
    done("sensors", Status::Ok, 6.0, None);
    emit(UiEvent::CollectorStarted("analysis".into()));
    emit(UiEvent::Activity("Analysing what was collected...".into()));
    sleep(Duration::from_millis(600));
    done("analysis", Status::Ok, 0.6, None);
    emit(UiEvent::Activity(
        "Finishing the archive (zstd level 10)...".into(),
    ));
    sleep(Duration::from_millis(600));
    let dir = std::env::temp_dir();
    let archive = dir.join(format!("crashlogs-{host}-20261213-153440.tar.zst"));
    emit(UiEvent::ArchiveDone {
        files: vec![archive.clone()],
        bytes: 187 * 1_048_576 + 400_000,
        secs: 142.0,
        warning: None,
    });

    // Stability test: three short phases.
    let stress = dir.join(format!("crashlogs-{host}-20261213-153440-stress.txt"));
    crate::outln!("\nThe archive is saved: {}", archive.display());
    let phases: Vec<(String, u64)> = vec![
        ("Memory test".into(), 3),
        ("CPU+memory load".into(), 2),
        ("Per-core test".into(), 2),
    ];
    emit(UiEvent::StressPlanned {
        minutes: 5,
        log: Some(stress.clone()),
        log_error: None,
        phases: phases.clone(),
    });
    let total: u64 = phases.iter().map(|p| p.1).sum();
    let mut elapsed = 0u64;
    for (i, (title, secs)) in phases.iter().enumerate() {
        let steps = 4 * secs;
        for s in 0..steps {
            let left_q = steps - s;
            let phase_left = left_q.div_ceil(4);
            emit(UiEvent::StressProgress {
                step: i + 1,
                steps: phases.len(),
                phase: title.clone(),
                phase_left,
                phase_total: *secs,
                total_left: total - elapsed - (secs - phase_left),
                detail: match i {
                    0 => format!("{:.1} GiB verified (3.8 GiB/s)", (s + 1) as f64 * 0.95),
                    1 => format!("{} checks", (s + 1) * 1234),
                    _ => format!("CPU {}/16", s + 1),
                },
                errors: 0,
            });
            if i == 1 && s == 2 {
                shot(hwnd, shots, 2);
            }
            sleep(tick);
        }
        elapsed += secs;
        emit(UiEvent::StressPhaseDone {
            step: i + 1,
            steps: phases.len(),
            phase: title.clone(),
            summary: format!("PASS {secs}.0s, 0 error(s)"),
        });
    }
    emit(UiEvent::StressChecking(true));
    sleep(Duration::from_millis(800));
    emit(UiEvent::StressChecking(false));
    emit(UiEvent::StressDone {
        result: "PASS".into(),
        verdict: "No errors in 5 min. This does NOT prove the PC is stable (memory errors can take hours to show)".into(),
        files: vec![archive, stress],
    });
    emit(UiEvent::RunFinished { ok: true });
    sleep(Duration::from_millis(500));
    shot(hwnd, shots, 3);
}
