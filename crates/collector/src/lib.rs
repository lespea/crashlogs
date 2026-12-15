//! crashlogs: collects Windows crash evidence into one `.tar.zst`. See PLAN.md.
//!
//! The binary (`main.rs`) is a thin CLI over this library; making the modules a library
//! keeps the shared API "used" (no dead-code noise while modules are stubs) and testable.
//!
//! Windows only: on other platforms this library is empty (the binary only prints a notice),
//! so the workspace still builds and tests there.
#![cfg(windows)]

// Output that never panics. `println!`/`eprintln!` panic when the console or pipe is gone
// (e.g. the window was closed, or output piped into something that exited); a panic in the
// panic hook then aborts the whole process (0xc0000409), losing the archive. Output is
// best-effort; the files are what matter. In the progress window (see `ui`) these lines go to
// its log tail instead of the console. Defined before the modules so they can all use them.

/// Like `println!`, but ignores write errors (a log line in the window).
#[macro_export]
macro_rules! outln {
    () => {
        $crate::ui::out_line(::std::string::String::new())
    };
    ($($arg:tt)*) => {
        $crate::ui::out_line(::std::format!($($arg)*))
    };
}

/// Like `print!` (plus a flush), but ignores write errors (nothing in the window).
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {
        $crate::ui::out_partial(::std::format!($($arg)*))
    };
}

/// Like `eprintln!`, but ignores write errors (a log line in the window).
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => {
        $crate::ui::err_line(::std::format!($($arg)*))
    };
}

// The cross-platform part, under the paths the collector code has always used.
pub use crashlogs_core::{archive, model, report};

pub mod analysis;
pub mod cli;
pub mod collectors;
pub mod ctx;
pub mod runner;
pub mod sensors;
pub mod stress;
pub mod target;
pub mod ui;
