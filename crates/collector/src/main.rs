//! crashlogs.exe. The collection itself is Windows only (see `app.rs`); elsewhere this binary
//! only says so, which keeps `cargo build/clippy/test --workspace` working on any platform.

#[cfg(windows)]
mod app;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    app::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "crashlogs collects from a Windows installation and only runs on Windows. \
         To analyse an archive, use crashlogs-report."
    );
    std::process::ExitCode::FAILURE
}
