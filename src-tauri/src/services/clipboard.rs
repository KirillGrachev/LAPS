//! Serialized clipboard lease state; no platform access and no secret logging.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// Prevent new writers as soon as the UI requests close. The UI never waits
/// for the clipboard mutex, because Win32 may send messages to its owner HWND.
#[derive(Default)]
pub(crate) struct ClipboardShutdown(AtomicU8);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CloseAction {
    StartCleanup,
    WaitForCleanup,
    Proceed,
}

impl ClipboardShutdown {
    pub(crate) fn begin(&self) -> CloseAction {
        match self
            .0
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => CloseAction::StartCleanup,
            Err(1) => CloseAction::WaitForCleanup,
            Err(_) => CloseAction::Proceed,
        }
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.0.load(Ordering::SeqCst) != 0
    }

    pub(crate) fn finish(&self) {
        self.0.store(2, Ordering::SeqCst);
    }
}

/// Closes a successfully opened platform resource on normal exit and unwind.
#[cfg(any(windows, test))]
pub(crate) struct CloseGuard<F: FnMut() -> bool> {
    close: F,
    closed: bool,
}

#[cfg(any(windows, test))]
impl<F: FnMut() -> bool> CloseGuard<F> {
    pub(crate) fn new(close: F) -> Self {
        Self {
            close,
            closed: false,
        }
    }

    fn try_close(&mut self) -> bool {
        if !self.closed {
            self.closed = (self.close)();
        }
        self.closed
    }

    /// Retry a transient close failure once; Drop makes one final attempt.
    pub(crate) fn finish(mut self) -> bool {
        self.try_close() || self.try_close()
    }
}

#[cfg(any(windows, test))]
impl<F: FnMut() -> bool> Drop for CloseGuard<F> {
    fn drop(&mut self) {
        self.try_close();
    }
}

pub(crate) struct ClipboardTracker<T> {
    next: u64,
    current: Option<Lease<T>>,
    closed: bool,
}

struct Lease<T> {
    ticket: u64,
    value: T,
    deadline: Option<Instant>,
    failure_reported: bool,
}

impl<T> Default for ClipboardTracker<T> {
    fn default() -> Self {
        Self {
            next: 0,
            current: None,
            closed: false,
        }
    }
}

impl<T> ClipboardTracker<T> {
    // A failed operation leaves the preceding successful lease intact.
    pub(crate) fn write<E>(
        &mut self,
        seconds: u32,
        now: impl FnOnce() -> Instant,
        write: impl FnOnce(u64) -> Result<T, E>,
    ) -> Result<Option<u64>, E> {
        if self.closed {
            return Ok(None);
        }
        let Some(ticket) = self.next.checked_add(1) else {
            return Ok(None);
        };
        let value = write(ticket)?;
        self.next = ticket;
        self.current = Some(Lease {
            ticket,
            value,
            failure_reported: false,
            deadline: if seconds == 0 {
                None
            } else {
                Some(now() + Duration::from_secs(u64::from(seconds)))
            },
        });
        Ok(Some(ticket))
    }

    pub(crate) fn due(&self, now: Instant) -> bool {
        self.current
            .as_ref()
            .and_then(|lease| lease.deadline)
            .is_some_and(|deadline| deadline <= now)
    }

    // An explicit cleanup request makes a failed clear eligible for background
    // retry even when the automatic timeout was disabled.
    pub(crate) fn clear<E>(
        &mut self,
        ticket: Option<u64>,
        now: Instant,
        clear: impl FnOnce(&T) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let Some(lease) = self.current.as_mut() else {
            return Ok(false);
        };
        if ticket.is_some_and(|ticket| ticket != lease.ticket) {
            return Ok(false);
        }
        lease.deadline = Some(now);
        let cleared = clear(&lease.value)?;
        // False means the clipboard has been replaced, not that I/O failed.
        self.current = None;
        Ok(cleared)
    }

    /// The OS accepted the data, but post-write completion failed. Preserve
    /// ownership evidence and retry cleanup immediately, even when expiry is off.
    pub(crate) fn request_cleanup(&mut self, ticket: u64, now: Instant) {
        if let Some(lease) = self.current.as_mut().filter(|lease| lease.ticket == ticket) {
            lease.deadline = Some(now);
        }
    }

    pub(crate) fn take_failure_notice(&mut self) -> bool {
        let Some(lease) = self.current.as_mut() else {
            return false;
        };
        !std::mem::replace(&mut lease.failure_reported, true)
    }

    pub(crate) fn close(&mut self) {
        self.closed = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_copy_gets_its_own_deadline_and_old_ticket_cannot_clear_it() {
        let base = Instant::now();
        let mut tracker = ClipboardTracker::default();
        let old = tracker
            .write(10, || base, |_| Ok::<_, ()>("same"))
            .unwrap()
            .unwrap();
        let new = tracker
            .write(
                10,
                || base + Duration::from_secs(8),
                |_| Ok::<_, ()>("same"),
            )
            .unwrap()
            .unwrap();
        assert_ne!(old, new);
        assert!(!tracker.due(base + Duration::from_secs(10)));
        assert!(!tracker
            .clear(Some(old), base, |_| -> Result<bool, ()> {
                panic!("stale clipboard clear")
            })
            .unwrap());
        assert!(tracker.due(base + Duration::from_secs(18)));
        assert!(tracker
            .clear(Some(new), base, |value| Ok::<_, ()>(*value == "same"))
            .unwrap());
        assert!(!tracker.due(base));
    }

    #[test]
    fn failed_write_preserves_old_lease_failed_clear_retries_and_external_content_is_untouched() {
        let base = Instant::now();
        let mut tracker = ClipboardTracker::default();
        let ticket = tracker
            .write(0, || base, |_| Ok::<_, ()>("owned"))
            .unwrap()
            .unwrap();
        assert!(tracker.write(10, || base, |_| Err(())).is_err());
        assert!(!tracker.due(base));
        assert!(tracker.clear(Some(ticket), base, |_| Err(())).is_err());
        assert!(tracker.due(base));
        assert!(tracker.take_failure_notice());
        assert!(!tracker.take_failure_notice());
        assert!(!tracker
            .clear(Some(ticket), base, |expected| Ok::<_, ()>(
                *expected == "external"
            ))
            .unwrap());
        assert!(!tracker.due(base));
    }

    #[test]
    fn unrelated_same_text_and_old_copy_failure_do_not_erase_external_clipboard() {
        let start = Instant::now();
        let mut tracker = ClipboardTracker::default();
        let mut os_clip = ("synthetic", 7u32, 1u64);
        let receipt = tracker
            .write(
                10,
                || start,
                |ticket| {
                    os_clip.2 = ticket;
                    Ok::<_, ()>(os_clip)
                },
            )
            .unwrap()
            .unwrap();
        // Another process writes the same text but not our lease marker; a
        // new app write then fails to acquire the clipboard.
        os_clip = ("synthetic", 8, 0);
        assert!(tracker.write(10, || start, |_| Err(())).is_err());
        assert!(tracker.due(start + Duration::from_secs(10)));
        assert!(!tracker
            .clear(Some(receipt), start, |expected| {
                if *expected == os_clip {
                    os_clip = ("", 9, 0);
                    Ok::<_, ()>(true)
                } else {
                    Ok::<_, ()>(false)
                }
            })
            .unwrap());
        assert_eq!(os_clip, ("synthetic", 8, 0));
    }

    #[test]
    fn only_first_close_starts_cleanup_and_new_writes_are_immediately_blocked() {
        let closing = ClipboardShutdown::default();
        assert!(!closing.is_closing());
        assert_eq!(closing.begin(), CloseAction::StartCleanup);
        assert!(closing.is_closing());
        assert_eq!(closing.begin(), CloseAction::WaitForCleanup);
        closing.finish();
        assert!(closing.is_closing());
        assert_eq!(closing.begin(), CloseAction::Proceed);
    }

    #[test]
    fn close_guard_retries_and_closes_on_unwind() {
        use std::cell::Cell;
        use std::panic::{catch_unwind, AssertUnwindSafe};
        let attempts = Cell::new(0);
        let guard = CloseGuard::new(|| {
            attempts.set(attempts.get() + 1);
            attempts.get() == 2
        });
        assert!(guard.finish());
        assert_eq!(attempts.get(), 2);

        attempts.set(0);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = CloseGuard::new(|| {
                attempts.set(attempts.get() + 1);
                true
            });
            panic!("synthetic unwind");
        }));
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn successful_data_transfer_with_failed_close_retains_new_lease_for_retry() {
        let start = Instant::now();
        let mut tracker = ClipboardTracker::default();
        let old = tracker
            .write(0, || start, |_| Ok::<_, ()>("old"))
            .unwrap()
            .unwrap();
        let current = tracker
            .write(0, || start, |_| Ok::<_, ()>("new"))
            .unwrap()
            .unwrap();
        tracker.request_cleanup(old, start);
        assert!(!tracker.due(start));
        tracker.request_cleanup(current, start);
        assert!(tracker.due(start));
        assert!(tracker.clear(Some(current), start, |_| Err(())).is_err());
        assert!(tracker.due(start));
        assert!(tracker
            .clear(Some(current), start, |value| Ok::<_, ()>(*value == "new"))
            .unwrap());
        assert!(!tracker.due(start));
    }

    #[test]
    fn close_prevents_late_write_and_ticket_counter_never_wraps() {
        let base = Instant::now();
        let mut tracker = ClipboardTracker::<()>::default();
        tracker.close();
        assert_eq!(
            tracker.write(30, || base, |_| -> Result<(), ()> { panic!("late write") }),
            Ok(None)
        );
        let mut tracker = ClipboardTracker::<()> {
            next: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            tracker.write(30, || base, |_| -> Result<(), ()> { panic!("wrap") }),
            Ok(None)
        );
    }
}
