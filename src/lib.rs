//! crashlogs: collects Windows crash evidence into one `.tar.zst`. See PLAN.md.
//!
//! The binary (`main.rs`) is a thin CLI over this library; making the modules a library
//! keeps the shared API "used" (no dead-code noise while modules are stubs) and testable.

// Console output that never panics. `println!`/`eprintln!` panic when the console or pipe is
// gone (e.g. the window was closed, or output piped into something that exited); a panic in
// the panic hook then aborts the whole process (0xc0000409), losing the archive. Output is
// best-effort; the files are what matter. Defined before the modules so they can all use it.

/// Like `println!`, but ignores write errors.
#[macro_export]
macro_rules! outln {
    () => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stdout().lock());
    }};
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stdout().lock(), $($arg)*);
    }};
}

/// Like `print!` (plus a flush), but ignores write errors.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let mut o = ::std::io::stdout().lock();
        let _ = ::std::write!(o, $($arg)*);
        let _ = o.flush();
    }};
}

/// Like `eprintln!`, but ignores write errors.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr().lock(), $($arg)*);
    }};
}

pub mod analysis;
pub mod archive;
pub mod cli;
pub mod collectors;
pub mod ctx;
pub mod model;
pub mod report;
pub mod runner;
pub mod sensors;
pub mod stress;
pub mod target;
