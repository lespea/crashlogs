//! What the person running the tool sees: a small UI-events layer with two sinks.
//!
//! main.rs, runner.rs and stress.rs report progress as [`UiEvent`]s through [`emit`] (and
//! every `outln!`/`out!`/`errln!` goes through [`out_line`]/[`out_partial`]/[`err_line`]).
//!
//! - **Console sink** (default; also whenever no window is up): prints exactly what the tool
//!   printed before this layer existed. Events that only matter to the window (header,
//!   collector started, current activity, ...) print nothing.
//! - **Window sink** ([`gui`]): a plain Win32 + GDI window on its own thread. Events go
//!   through an mpsc channel plus a `PostMessage` wake-up; [`state::GuiState`] is the pure
//!   reducer the window paints from.
//!
//! Which one is used: [`choose_mode`] (see its docs and PLAN.md "User interface").

pub mod demo;
pub mod gui;
mod png;
pub mod state;

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;

use crate::model::Status;

/// One thing that happened, for whichever sink is active.
#[derive(Debug, Clone, PartialEq)]
pub enum UiEvent {
    /// Header line: what is collected (`mode`, e.g. "This PC (MYPC)" / "Offline Windows on
    /// E:"), whether we are admin, the event-log window. Window only.
    RunStarted {
        mode: String,
        admin: bool,
        days: u32,
    },
    /// Every collector of the run in queue order with its expected run time in seconds (the
    /// progress bar's weights). Window only.
    Planned(Vec<(String, f64)>),
    /// A collector (or the analysis step, the sensor sampler) started. Window only.
    CollectorStarted(String),
    /// A collector finished. `line` is the console progress line (`[ok] Event logs (1.2s)`).
    CollectorDone {
        name: String,
        status: Status,
        secs: f64,
        /// First warning / the error / the skip reason.
        note: Option<String>,
        line: String,
    },
    /// What the run is doing right now ("Analysing...", "Finishing the archive..."). Window
    /// only: the console prints its own lines for these.
    Activity(String),
    /// A stdout line (`outln!`).
    Log(String),
    /// A stderr line (`errln!`).
    Error(String),
    /// The archive is written. Console: the DONE box.
    ArchiveDone {
        files: Vec<PathBuf>,
        bytes: u64,
        secs: f64,
        /// Set when only the small fallback archive could be written.
        warning: Option<String>,
    },
    /// No archive at all (the details went out as `Error` lines). Window only.
    ArchiveFailed(String),
    /// The stability test will not run (the reason went out as a `Log` line). Window only.
    StressSkipped(String),
    /// The stability test starts. Console: the intro text.
    StressPlanned {
        minutes: u32,
        log: Option<PathBuf>,
        log_error: Option<String>,
        /// (phase title, seconds) in order.
        phases: Vec<(String, u64)>,
    },
    /// About twice a second during a phase. Console: the `\r` status line.
    StressProgress {
        step: usize,
        steps: usize,
        phase: String,
        phase_left: u64,
        phase_total: u64,
        total_left: u64,
        detail: String,
        errors: u64,
    },
    /// A phase ended; `summary` is its END line without the `PHASE <name> END ` prefix.
    StressPhaseDone {
        step: usize,
        steps: usize,
        phase: String,
        summary: String,
    },
    /// Waiting for / done reading the WHEA events after the load.
    StressChecking(bool),
    /// The stability test is over. Console: the result box.
    StressDone {
        result: String,
        verdict: String,
        files: Vec<PathBuf>,
    },
    /// Everything is done (`ok` = exit code 0). Window only: shows the Close button.
    RunFinished { ok: bool },
}

// =============================================================================================
// Sinks
// =============================================================================================

/// The running window: where events go while it is up.
struct GuiLink {
    tx: mpsc::Sender<UiEvent>,
    /// HWND as isize (HWND is not Send).
    hwnd: isize,
}

static GUI: Mutex<Option<GuiLink>> = Mutex::new(None);
static GUI_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

fn gui_link() -> std::sync::MutexGuard<'static, Option<GuiLink>> {
    GUI.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Is the window sink active?
pub fn gui_active() -> bool {
    gui_link().is_some()
}

/// The window's handle (as isize), if it is up.
pub fn gui_hwnd() -> Option<isize> {
    gui_link().as_ref().map(|l| l.hwnd)
}

/// Report an event to the active sink.
pub fn emit(ev: UiEvent) {
    {
        let g = gui_link();
        if let Some(link) = g.as_ref() {
            if link.tx.send(ev).is_ok() {
                gui::wake(link.hwnd);
            }
            return;
        }
    }
    console_render(&ev);
}

/// `outln!`: a stdout line, or a log line in the window.
pub fn out_line(s: String) {
    if gui_active() {
        emit(UiEvent::Log(s));
    } else {
        let _ = writeln!(std::io::stdout().lock(), "{s}");
    }
}

/// `out!`: text without a newline (console status lines). The window ignores it: everything
/// it needs comes as events.
pub fn out_partial(s: String) {
    if !gui_active() {
        let mut o = std::io::stdout().lock();
        let _ = write!(o, "{s}");
        let _ = o.flush();
    }
}

/// `errln!`: a stderr line, or a log line in the window.
pub fn err_line(s: String) {
    if gui_active() {
        emit(UiEvent::Error(s));
    } else {
        let _ = writeln!(std::io::stderr().lock(), "{s}");
    }
}

fn con_line(s: &str) {
    let _ = writeln!(std::io::stdout().lock(), "{s}");
}

fn con_partial(s: &str) {
    let mut o = std::io::stdout().lock();
    let _ = write!(o, "{s}");
    let _ = o.flush();
}

/// The console sink: exactly the text the tool printed before the UI layer.
pub fn console_render(ev: &UiEvent) {
    match ev {
        UiEvent::RunStarted { .. }
        | UiEvent::Planned(_)
        | UiEvent::CollectorStarted(_)
        | UiEvent::Activity(_)
        | UiEvent::ArchiveFailed(_)
        | UiEvent::StressSkipped(_)
        | UiEvent::RunFinished { .. } => {}
        UiEvent::CollectorDone { line, .. } | UiEvent::Log(line) => con_line(line),
        UiEvent::Error(line) => {
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
        UiEvent::ArchiveDone {
            files,
            bytes,
            secs,
            warning,
        } => {
            for l in done_box(files, *bytes, *secs, warning.as_deref()) {
                con_line(&l);
            }
        }
        UiEvent::StressPlanned {
            minutes,
            log,
            log_error,
            ..
        } => {
            con_line("");
            con_line(&format!(
                "Now running a {minutes}-minute stability test (CPU and memory)."
            ));
            con_line(
                "The PC may get loud/hot. If the PC crashes or freezes during this test, that is",
            );
            con_line("useful evidence: restart it and run crashlogs.exe again.");
            con_line("You can close this window to skip it.");
            if let Some(p) = log {
                con_line(&format!("Test log: {}", p.display()));
            }
            if let Some(e) = log_error {
                con_line(&format!(
                    "WARNING: cannot write the test log ({e}); the test runs anyway."
                ));
            }
            con_line("");
        }
        UiEvent::StressProgress {
            step,
            steps,
            phase,
            phase_left,
            detail,
            errors,
            ..
        } => {
            let line = format!(
                "  [{step}/{steps}] {phase:<16} {:>2}:{:02} left  {detail}  errors: {errors}",
                phase_left / 60,
                phase_left % 60,
            );
            con_partial(&format!("\r{line:<100}"));
        }
        UiEvent::StressPhaseDone {
            step,
            steps,
            phase,
            summary,
        } => {
            con_partial(&format!("\r{:<100}\r", ""));
            con_line(&format!("  [{step}/{steps}] {phase}: {summary}"));
        }
        UiEvent::StressChecking(true) => {
            con_partial("  Checking the Windows hardware error log...");
        }
        UiEvent::StressChecking(false) => con_partial(&format!("\r{:<60}\r", "")),
        UiEvent::StressDone {
            result,
            verdict,
            files,
        } => {
            let line = "#".repeat(72);
            con_line(&format!("\n{line}\n#"));
            con_line(&format!("#   STABILITY TEST: {result}"));
            con_line(&format!("#   {verdict}"));
            con_line("#");
            if !files.is_empty() {
                con_line(&format!(
                    "#   Please send {}:",
                    if files.len() > 1 {
                        "ALL of these files"
                    } else {
                        "this file"
                    }
                ));
                for p in files {
                    con_line(&format!("#   {}", p.display()));
                }
                con_line("#");
            }
            con_line(&line);
        }
    }
}

/// The console DONE box, line by line.
pub fn done_box(files: &[PathBuf], bytes: u64, secs: f64, warning: Option<&str>) -> Vec<String> {
    let line = "#".repeat(72);
    let mut v = vec![format!("\n{line}\n#")];
    if files.len() > 1 {
        v.push(format!(
            "#   DONE. Please send ALL {} of these files:",
            files.len()
        ));
        v.push(
            "#   (the archive was split into parts because the drive can't hold big files)".into(),
        );
    } else {
        v.push("#   DONE. Please send this file:".into());
    }
    if let Some(w) = warning {
        v.push(format!("#   {w}"));
    }
    v.push("#".into());
    for p in files {
        v.push(format!("#   {}", p.display()));
    }
    v.push("#".into());
    v.push(format!(
        "#   ({:.1} MB, took {:.0}s)",
        bytes as f64 / 1_048_576.0,
        secs
    ));
    v.push(format!("#\n{line}"));
    v
}

// =============================================================================================
// Mode selection
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Console,
    Gui,
}

/// Console or window.
///
/// - Subcommands (`unpack`, `stress`) always use the console: they are run from a terminal.
/// - `--console` / `--gui` force a mode (`--gui-demo` implies the window).
/// - Otherwise: the window when this process is the only one attached to its console
///   (`console_processes == 1`): Windows created that console just for us, i.e. a
///   double-click in Explorer (or a shortcut, or `Start-Process`). Started from cmd,
///   PowerShell, Windows Terminal or the WinRE command prompt, the shell shares the console
///   (2 or more) and the console UI is used, exactly as before. No console at all (0, e.g.
///   started detached by a script) also means console mode: output then goes nowhere, and no
///   window pops up unexpectedly.
pub fn choose_mode(
    force_console: bool,
    force_gui: bool,
    subcommand: bool,
    console_processes: u32,
) -> Mode {
    if subcommand || force_console {
        Mode::Console
    } else if force_gui || console_processes == 1 {
        Mode::Gui
    } else {
        Mode::Console
    }
}

/// How many processes share our console (0 = we have none).
pub fn console_processes() -> u32 {
    let mut list = [0u32; 8];
    // SAFETY: `list` is a valid buffer of the given length.
    unsafe { windows::Win32::System::Console::GetConsoleProcessList(&mut list) }
}

/// Does this process have a console? Child processes started without one would each get a
/// new console window, so [`crate::ctx::Ctx::run_command`] starts them with
/// `CREATE_NO_WINDOW` then.
pub fn has_console() -> bool {
    // SAFETY: plain query.
    !unsafe { windows::Win32::System::Console::GetConsoleWindow() }.is_invalid()
}

/// Options for the window.
#[derive(Debug, Clone, Default)]
pub struct GuiOptions {
    /// Title-bar suffix (e.g. the version).
    pub version: String,
}

/// Start the window on its own thread and route events to it. On error the console sink
/// stays active. `detach_console`: drop our own console (it was created just for us) once
/// the window is up, so no empty console window lingers.
pub fn start_gui(opts: GuiOptions, detach_console: bool) -> Result<(), String> {
    let (tx, rx) = mpsc::channel::<UiEvent>();
    let (handle, hwnd) = gui::spawn(opts, rx)?;
    *gui_link() = Some(GuiLink { tx, hwnd });
    *GUI_THREAD.lock().unwrap_or_else(PoisonError::into_inner) = Some(handle);
    if detach_console {
        // SAFETY: plain call; output written afterwards just fails silently.
        unsafe {
            let _ = windows::Win32::System::Console::FreeConsole();
        }
    }
    Ok(())
}

/// End of the run: with the window up, close it at once (`auto_close`, i.e. `--no-pause`)
/// or wait until the person closes it. Returns at once in console mode.
pub fn finish(auto_close: bool) {
    let hwnd = gui_link().as_ref().map(|l| l.hwnd);
    let Some(hwnd) = hwnd else { return };
    if auto_close {
        gui::request_close(hwnd);
    }
    let handle = GUI_THREAD
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(h) = handle {
        let _ = h.join();
    }
    *gui_link() = None;
}

/// Open Explorer with `path` selected. Best effort; false if Explorer could not be started
/// (WinRE has none).
pub fn open_explorer(path: &std::path::Path) -> bool {
    use std::os::windows::process::CommandExt;
    let explorer = crate::target::host_windows_dir().join("explorer.exe");
    std::process::Command::new(explorer)
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn()
        .is_ok()
}

// =============================================================================================
// Requests from the window to the run
// =============================================================================================

type Hook = Box<dyn Fn() + Send>;

static CANCEL_HOOK: Mutex<Option<Hook>> = Mutex::new(None);
static COLLECT_CANCELLED: AtomicBool = AtomicBool::new(false);
static CLOSE_REQUESTED: AtomicBool = AtomicBool::new(false);

/// What "Stop collecting" does (main: `ctx.cancel()`).
pub fn set_cancel_hook(f: impl Fn() + Send + 'static) {
    *CANCEL_HOOK.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(f));
}

/// The person chose to stop collecting: the run finishes early with what it has.
pub fn request_collect_cancel() {
    COLLECT_CANCELLED.store(true, Ordering::SeqCst);
    CLOSE_REQUESTED.store(true, Ordering::SeqCst);
    if let Some(h) = CANCEL_HOOK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
    {
        h();
    }
}

/// Did the person stop the collection?
pub fn collect_cancelled() -> bool {
    COLLECT_CANCELLED.load(Ordering::SeqCst)
}

/// The window was closed (or collection stopped): don't start the stability test.
pub fn request_close() {
    CLOSE_REQUESTED.store(true, Ordering::SeqCst);
}

pub fn close_requested() -> bool {
    CLOSE_REQUESTED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_selection() {
        // Double-click: a console made just for us.
        assert_eq!(choose_mode(false, false, false, 1), Mode::Gui);
        // From cmd/PowerShell/Windows Terminal/WinRE: shared console.
        assert_eq!(choose_mode(false, false, false, 2), Mode::Console);
        assert_eq!(choose_mode(false, false, false, 5), Mode::Console);
        // No console at all: never pop up a window unasked.
        assert_eq!(choose_mode(false, false, false, 0), Mode::Console);
        // Flags win.
        assert_eq!(choose_mode(true, false, false, 1), Mode::Console);
        assert_eq!(choose_mode(false, true, false, 3), Mode::Gui);
        assert_eq!(choose_mode(false, true, false, 0), Mode::Gui);
        // Subcommands always print to the terminal.
        assert_eq!(choose_mode(false, false, true, 1), Mode::Console);
        assert_eq!(choose_mode(false, true, true, 1), Mode::Console);
    }

    #[test]
    fn done_box_text() {
        let one = done_box(&[PathBuf::from(r"D:\a.tar.zst")], 1_048_576 * 3, 61.2, None);
        assert_eq!(one[1], "#   DONE. Please send this file:");
        assert!(one.contains(&r"#   D:\a.tar.zst".to_string()));
        assert!(one.contains(&"#   (3.0 MB, took 61s)".to_string()));
        let two = done_box(
            &[PathBuf::from("a"), PathBuf::from("b")],
            0,
            1.0,
            Some("fallback"),
        );
        assert_eq!(two[1], "#   DONE. Please send ALL 2 of these files:");
        assert!(two.contains(&"#   fallback".to_string()));
    }
}
