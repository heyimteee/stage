/// Typed classification of an observed durable boundary. Derived views are rebuildable
/// from the authoritative journal; all other observed boundaries are authoritative writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableWriteClass {
    Authoritative,
    DerivedView,
}

thread_local! {
    static DERIVED_VIEW_SCOPE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn boundary_class(boundary: &str) -> DurableWriteClass {
    if DERIVED_VIEW_SCOPE.with(std::cell::Cell::get) {
        return DurableWriteClass::DerivedView;
    }
    match boundary {
        "idempotency.view.materialize" | "idempotency.view.write" | "runtime.view.save" => {
            DurableWriteClass::DerivedView
        }
        _ => DurableWriteClass::Authoritative,
    }
}

struct DerivedViewScopeGuard {
    previous: bool,
}

impl Drop for DerivedViewScopeGuard {
    fn drop(&mut self) {
        DERIVED_VIEW_SCOPE.with(|slot| slot.set(self.previous));
    }
}

pub fn with_derived_view<T>(body: impl FnOnce() -> T) -> T {
    let previous = DERIVED_VIEW_SCOPE.with(|slot| slot.replace(true));
    let _guard = DerivedViewScopeGuard { previous };
    body()
}

/// Derived views (for example the idempotency ledger projection) are rebuildable
/// from the authoritative journal; a write failure defers to the next rebuild.
pub fn handle_derived_view_failure(boundary: &str, result: Result<(), crate::error::StageError>) {
    debug_assert_eq!(boundary_class(boundary), DurableWriteClass::DerivedView);
    if let Err(error) = result {
        eprintln!("stage: derived view write deferred ({boundary}): {error:?}");
    }
}

thread_local! {
    static WRITE_FAILURE_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn begin_operation() {
    WRITE_FAILURE_SEEN.with(|slot| slot.set(false));
}

fn mark_write_failure() {
    WRITE_FAILURE_SEEN.with(|slot| slot.set(true));
}

pub fn write_failure_seen() -> bool {
    WRITE_FAILURE_SEEN.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "fault-injection"))]
pub type DurableObserver = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

#[cfg(any(test, feature = "fault-injection"))]
mod seam {
    use super::DurableObserver;
    use std::cell::{Cell, RefCell};

    #[derive(Clone)]
    struct FailureTarget {
        boundary: String,
        skip: usize,
    }

    thread_local! {
        static OBSERVER: RefCell<Option<DurableObserver>> = const { RefCell::new(None) };
        static CRASHING: Cell<bool> = const { Cell::new(false) };
        static ALLOW_UNCONSUMED_FINALIZER: Cell<bool> = const { Cell::new(false) };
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

    pub fn observe(boundary: &str) {
        OBSERVER.with(|slot| {
            if let Some(hook) = slot.borrow().as_ref() {
                hook(boundary);
            }
        });
    }

    pub fn inject_crash() -> ! {
        CRASHING.with(|slot| slot.set(true));
        std::panic::resume_unwind(Box::new(InjectedCrash));
    }

    pub fn crashing() -> bool {
        CRASHING.with(Cell::get)
    }

    pub fn allow_unconsumed_finalizer_once() {
        ALLOW_UNCONSUMED_FINALIZER.with(|slot| slot.set(true));
    }

    pub fn take_unconsumed_finalizer_allowed() -> bool {
        ALLOW_UNCONSUMED_FINALIZER.with(|slot| slot.replace(false))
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
        previous_crashing: bool,
        previous_allow_finalizer: bool,
    }

    impl Drop for ObserverGuard {
        fn drop(&mut self) {
            OBSERVER.with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
            CRASHING.with(|slot| slot.set(self.previous_crashing));
            ALLOW_UNCONSUMED_FINALIZER.with(|slot| slot.set(self.previous_allow_finalizer));
        }
    }

    pub fn with_observer<T>(observer: Option<DurableObserver>, body: impl FnOnce() -> T) -> T {
        let previous = OBSERVER.with(|slot| slot.replace(observer));
        let previous_crashing = CRASHING.with(|slot| slot.replace(false));
        let previous_allow_finalizer = ALLOW_UNCONSUMED_FINALIZER.with(|slot| slot.replace(false));
        let _guard = ObserverGuard {
            previous,
            previous_crashing,
            previous_allow_finalizer,
        };
        body()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
pub use seam::{
    allow_unconsumed_finalizer_once, crashing, fail_next, fail_next_nth, failure_armed,
    inject_crash, take_unconsumed_finalizer_allowed, with_observer, InjectedCrash,
};

/// Record a durable boundary observation and, under fault injection, return a
/// non-crash write failure when the next armed boundary matches.
#[cfg(any(test, feature = "fault-injection"))]
#[allow(clippy::result_large_err)]
pub fn observe(boundary: &str) -> Result<(), crate::error::StageError> {
    seam::observe(boundary);
    if seam::take_failure(boundary) {
        mark_write_failure();
        return Err(crate::error::StageError::new(
            crate::error::ErrorCode::HostIoError,
            crate::error::Phase::Report,
            format!("injected durable write failure at boundary '{boundary}'"),
        ));
    }
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
#[allow(clippy::result_large_err)]
pub fn observe(_boundary: &str) -> Result<(), crate::error::StageError> {
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn fail_next(_boundary: &str) {}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn fail_next_nth(_boundary: &str, _skip: usize) {}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn failure_armed() -> bool {
    false
}
