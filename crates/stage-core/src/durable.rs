use std::cell::RefCell;
use std::sync::Arc;

pub type DurableObserver = Arc<dyn Fn(&str) + Send + Sync>;

thread_local! {
    static OBSERVER: RefCell<Option<DurableObserver>> = const { RefCell::new(None) };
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
