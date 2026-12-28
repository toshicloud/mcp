//! A way to stop one request from outside the thread that is running it.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

type Wake = Box<dyn Fn() + Send + Sync>;

/// Stops one request from any thread. Cheap to clone; the clones share one state.
///
/// A cancelled token stays cancelled: use a new one per request. A backend that parks while it waits registers a
/// wake with [`on_cancel`](Self::on_cancel), and one that polls reads [`is_cancelled`](Self::is_cancelled).
#[derive(Clone, Default)]
pub struct CancelToken {
    inner: Arc<State>,
}

#[derive(Default)]
struct State {
    cancelled: AtomicBool,
    wake: Mutex<Option<Wake>>,
}

impl CancelToken {
    /// A token that is not cancelled.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Cancel the request this token was given to: from any thread, at any time, and again without effect.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        // Taken, so a later cancel finds nothing to wake: a registration is woken once.
        if let Some(wake) = self.wake().take() {
            wake();
        }
    }

    /// Whether [`cancel`](Self::cancel) has been called.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// For a backend: call `wake` when the token is cancelled, to unpark the read it is waiting in; at once when it
    /// already is. It replaces an earlier registration, and [`clear`](Self::clear) removes it. `wake` runs on the
    /// cancelling thread under the token's lock, so it must not block or call the token.
    pub fn on_cancel(&self, wake: impl Fn() + Send + Sync + 'static) {
        // One lock for the check and the registration: a cancel that comes first is seen here, and one that comes
        // after finds the registration, so a race between the two wakes it once.
        let mut registered = self.wake();
        if self.is_cancelled() {
            *registered = None;
            wake();
        } else {
            *registered = Some(Box::new(wake));
        }
    }

    /// For a backend: forget the registration of [`on_cancel`](Self::on_cancel), when the request is over.
    pub fn clear(&self) {
        *self.wake() = None;
    }

    fn wake(&self) -> MutexGuard<'_, Option<Wake>> {
        self.inner
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn a_registration_is_woken_once_whether_the_cancel_comes_before_or_after_it() {
        for cancel_first in [true, false] {
            let (token, woken) = (CancelToken::new(), Arc::new(AtomicUsize::new(0)));
            if cancel_first {
                token.cancel();
            }
            let count = Arc::clone(&woken);
            token.on_cancel(move || {
                count.fetch_add(1, Ordering::SeqCst);
            });
            token.clone().cancel();
            token.cancel();
            assert!(token.is_cancelled());
            assert_eq!(woken.load(Ordering::SeqCst), 1, "{cancel_first}");
        }
    }

    #[test]
    fn a_cleared_registration_is_never_woken() {
        let token = CancelToken::new();
        token.on_cancel(|| panic!("cleared"));
        token.clear();
        token.cancel();
    }
}
