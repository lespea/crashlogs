//! File formats the collector writes or copies and the analysis reads: their data models
//! and parsers. The collector side (reading the hardware, finding the files) lives in the
//! `crashlogs` crate.

pub mod hwinfo;
pub mod sensors;
pub mod smbios;
pub mod srt;
pub mod stress;

/// Stack of a thread that parses .evtx files. A corrupt .evtx could make the `evtx` crate
/// recurse deeply; a stack overflow cannot be caught and would kill the whole process. Only
/// reserved address space: pages are committed as they are used.
pub const PARSER_STACK_BYTES: usize = 256 * 1024 * 1024;
