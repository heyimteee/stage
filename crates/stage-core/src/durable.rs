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
    allow_unconsumed_finalizer_once, crashing, inject_crash, observe,
    take_unconsumed_finalizer_allowed, with_observer, InjectedCrash,
};

#[cfg(not(any(test, feature = "fault-injection")))]
pub fn observe(_boundary: &str) {}
