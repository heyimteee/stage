use std::cell::{Cell, RefCell};
use std::sync::Arc;

pub type DurableObserver = Arc<dyn Fn(&str) + Send + Sync>;

thread_local! {
    static OBSERVER: RefCell<Option<DurableObserver>> = const { RefCell::new(None) };
    static TEST_CRASH_MODE: Cell<bool> = const { Cell::new(false) };
}

pub fn test_crash_mode() -> bool {
    TEST_CRASH_MODE.with(Cell::get)
}

pub fn with_test_crash_mode<T>(enabled: bool, body: impl FnOnce() -> T) -> T {
    let previous = TEST_CRASH_MODE.with(|slot| slot.replace(enabled));
    let result = body();
    TEST_CRASH_MODE.with(|slot| slot.set(previous));
    result
}

pub fn observe(boundary: &str) {
    OBSERVER.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(boundary);
        }
    });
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
