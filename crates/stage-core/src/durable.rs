#[cfg(any(test, feature = "fault-injection"))]
pub type DurableObserver = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

#[cfg(any(test, feature = "fault-injection"))]
mod seam {
    use super::DurableObserver;
    use std::cell::{Cell, RefCell};

    thread_local! {
        static OBSERVER: RefCell<Option<DurableObserver>> = const { RefCell::new(None) };
        static CRASHING: Cell<bool> = const { Cell::new(false) };
        static ALLOW_UNCONSUMED_FINALIZER: Cell<bool> = const { Cell::new(false) };
        static FAIL_NEXT: RefCell<Option<String>> = const { RefCell::new(None) };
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
        FAIL_NEXT.with(|slot| *slot.borrow_mut() = Some(boundary.to_owned()));
    }

    pub fn take_failure(boundary: &str) -> bool {
        FAIL_NEXT.with(|slot| {
            let matches = slot.borrow().as_deref() == Some(boundary);
            if matches {
                slot.borrow_mut().take();
            }
            matches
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
    allow_unconsumed_finalizer_once, crashing, fail_next, inject_crash, observe,
    take_unconsumed_finalizer_allowed, with_observer, InjectedCrash,
};

#[cfg(any(test, feature = "fault-injection"))]
#[allow(clippy::result_large_err)]
pub fn fail_if_requested(boundary: &str) -> Result<(), crate::error::StageError> {
    if seam::take_failure(boundary) {
        return Err(crate::error::StageError::new(
            crate::error::ErrorCode::HostIoError,
            crate::error::Phase::Report,
            format!("injected durable write failure at boundary '{boundary}'"),
        ));
    }
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn observe(_boundary: &str) {}

#[cfg(not(any(test, feature = "fault-injection")))]
#[allow(clippy::result_large_err)]
pub fn fail_if_requested(_boundary: &str) -> Result<(), crate::error::StageError> {
    Ok(())
}

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn fail_next(_boundary: &str) {}
