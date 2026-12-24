#![forbid(unsafe_code)]
#![allow(clippy::result_large_err)]

pub mod approvals;
pub mod config;
pub mod daemon_log;
pub mod disk;
pub mod doctor;
pub mod events_v2;
pub mod evidence_archive;
pub mod evidence_ops;
pub mod paths;
pub mod rpc;
pub mod store;
pub mod unix;

#[cfg(feature = "test-hooks")]
pub mod test_io {
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IoCounts {
        pub opens: u64,
        pub stats: u64,
        pub read_dirs: u64,
        pub reads: u64,
    }

    thread_local! {
        static COUNTS: Cell<IoCounts> = const { Cell::new(IoCounts { opens: 0, stats: 0, read_dirs: 0, reads: 0 }) };
        static PEAK_BUFFERED: Cell<u64> = const { Cell::new(0) };
    }

    pub fn reset() {
        COUNTS.with(|counts| counts.set(IoCounts::default()));
        PEAK_BUFFERED.with(|peak| peak.set(0));
    }

    pub fn record_buffered(bytes: u64) {
        PEAK_BUFFERED.with(|peak| {
            if bytes > peak.get() {
                peak.set(bytes);
            }
        });
    }

    pub fn peak_buffered() -> u64 {
        PEAK_BUFFERED.with(Cell::get)
    }

    pub fn snapshot() -> IoCounts {
        COUNTS.with(Cell::get)
    }

    pub fn record_open() {
        COUNTS.with(|counts| {
            let mut value = counts.get();
            value.opens = value.opens.saturating_add(1);
            counts.set(value);
        });
    }

    pub fn record_stat() {
        COUNTS.with(|counts| {
            let mut value = counts.get();
            value.stats = value.stats.saturating_add(1);
            counts.set(value);
        });
    }

    pub fn record_read_dir() {
        COUNTS.with(|counts| {
            let mut value = counts.get();
            value.read_dirs = value.read_dirs.saturating_add(1);
            counts.set(value);
        });
    }

    pub fn record_read() {
        COUNTS.with(|counts| {
            let mut value = counts.get();
            value.reads = value.reads.saturating_add(1);
            counts.set(value);
        });
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) mod test_io {
    pub fn record_open() {}
    pub fn record_stat() {}
    pub fn record_read_dir() {}
    pub fn record_read() {}
    pub fn record_buffered(_bytes: u64) {}
}
