use serde::{Deserialize, Serialize};

/// Typed classification of a durable write. Derived views are rebuildable from the
/// authoritative journal; all other observed boundaries are authoritative writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableWriteClass {
    Authoritative,
    DerivedView,
}

/// Typed data attached to a durable write failure. The same data is produced for a
/// real I/O failure and for a fault-injected `std::io::Error`; callers branch only
/// on this data, never on test-only seam state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableWrite {
    pub boundary: String,
    pub class: DurableWriteClass,
}

impl DurableWrite {
    pub fn new(boundary: &str, class: DurableWriteClass) -> Self {
        Self {
            boundary: boundary.to_owned(),
            class,
        }
    }
}

/// Attach the explicit durable boundary/class to an error without overwriting a
/// more specific classification already carried by an inner primitive failure.
pub fn tag_error(
    mut error: crate::error::StageError,
    boundary: &str,
    class: DurableWriteClass,
) -> crate::error::StageError {
    if error.durable_write.is_none() {
        error.durable_write = Some(DurableWrite::new(boundary, class));
    }
    error
}

/// Attach the explicit durable boundary/class to a primitive result.
#[allow(clippy::result_large_err)]
pub fn tag<T>(
    boundary: &str,
    class: DurableWriteClass,
    result: Result<T, crate::error::StageError>,
) -> Result<T, crate::error::StageError> {
    result.map_err(|error| tag_error(error, boundary, class))
}

/// Observe a completed durable boundary. Under fault injection, an armed boundary
/// produces a real `std::io::Error` (ENOSPC/`StorageFull`) that primitives map
/// through the exact same error mapping as real I/O failures.
#[cfg(any(test, feature = "fault-injection"))]
#[allow(clippy::result_large_err)]
pub fn observe(boundary: &str, class: DurableWriteClass) -> std::io::Result<()> {
    seam::observe(boundary, class);
    if seam::take_failure(boundary) {
        return Err(injected_io_error());
    }
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn observe(_boundary: &str, _class: DurableWriteClass) -> std::io::Result<()> {
    Ok(())
}

#[cfg(any(test, feature = "fault-injection"))]
fn injected_io_error() -> std::io::Error {
    #[cfg(unix)]
    {
        // ENOSPC is errno 28 on Linux and macOS.
        std::io::Error::from_raw_os_error(28)
    }
    #[cfg(not(unix))]
    {
        std::io::Error::from(std::io::ErrorKind::StorageFull)
    }
}

/// Derived views (for example the idempotency ledger projection) are rebuildable
/// from the authoritative journal; a write failure defers to the next rebuild.
pub fn handle_derived_view_failure(boundary: &str, result: Result<(), crate::error::StageError>) {
    if let Err(error) = result {
        eprintln!("stage: derived view write deferred ({boundary}): {error:?}");
    }
}

#[cfg(any(test, feature = "fault-injection"))]
pub type DurableObserver = std::sync::Arc<dyn Fn(&str, DurableWriteClass) + Send + Sync>;

#[cfg(any(test, feature = "fault-injection"))]
mod seam {
    use super::{DurableObserver, DurableWriteClass};
    use std::cell::RefCell;

    #[derive(Clone)]
    struct FailureTarget {
        boundary: String,
        skip: usize,
    }

    thread_local! {
        static OBSERVER: RefCell<Option<DurableObserver>> = const { RefCell::new(None) };
        static FAIL_NEXT: RefCell<Option<FailureTarget>> = const { RefCell::new(None) };
    }

    #[derive(Debug)]
    pub struct InjectedCrash;

    impl std::fmt::Display for InjectedCrash {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("injected durable boundary crash")
        }
    }

    impl std::error::Error for InjectedCrash {}

    pub fn observe(boundary: &str, class: DurableWriteClass) {
        OBSERVER.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(boundary, class);
            }
        });
    }

    pub fn inject_crash() -> ! {
        std::panic::resume_unwind(Box::new(InjectedCrash));
    }

    pub fn fail_next(boundary: &str) {
        fail_next_nth(boundary, 0);
    }

    pub fn fail_next_nth(boundary: &str, skip: usize) {
        FAIL_NEXT.with(|slot| {
            *slot.borrow_mut() = Some(FailureTarget {
                boundary: boundary.to_owned(),
                skip,
            });
        });
    }

    pub fn failure_armed() -> bool {
        FAIL_NEXT.with(|slot| slot.borrow().is_some())
    }

    pub fn take_failure(boundary: &str) -> bool {
        FAIL_NEXT.with(|slot| {
            let mut guard = slot.borrow_mut();
            let Some(target) = guard.as_mut() else {
                return false;
            };
            if target.boundary != boundary {
                return false;
            }
            if target.skip > 0 {
                target.skip -= 1;
                return false;
            }
            *guard = None;
            true
        })
    }

    struct ObserverGuard {
        previous: Option<DurableObserver>,
    }

    impl Drop for ObserverGuard {
        fn drop(&mut self) {
            OBSERVER.with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    pub fn with_observer<T>(observer: Option<DurableObserver>, body: impl FnOnce() -> T) -> T {
        let previous = OBSERVER.with(|slot| slot.replace(observer));
        let _guard = ObserverGuard { previous };
        body()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
pub use seam::{
    fail_next, fail_next_nth, failure_armed, inject_crash, with_observer, InjectedCrash,
};
