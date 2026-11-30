//! A watch subscriber's bounded queue. Each sample supersedes the last one, but alert events are
//! edge-triggered and never re-sent. So when the queue is full, the oldest queued sample makes
//! room for the new message (a sample, or an event). A queued event is never evicted: with no
//! sample left to evict, the incoming message is dropped. The queue never grows past its
//! capacity.
//!
//! This departs from Go on purpose (#948). Go's `fanoutLocked` (internal/hostwatch/service.go)
//! always drops the incoming message on a full queue, so a stalled subscriber can lose the newest
//! sample. Here the newest sample wins over older ones. An event is dropped only when the queue is
//! full of events, which is the only case where Go would also drop it.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};

use tokio::sync::Notify;

use super::service::{Notification, lock};

/// How many messages a subscriber's queue holds (Go's `make(chan notification, 16)`).
pub(super) const CAPACITY: usize = 16;

#[derive(Default)]
struct State {
    items: VecDeque<Notification>,
    capacity: usize,
    sender_gone: bool,
    receiver_gone: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Wakes an async receiver.
    ready: Notify,
    /// Wakes a blocking receiver.
    cv: Condvar,
}

/// The fan-out's end of a subscriber's queue. Dropping it ends the receiver once it has drained.
pub(super) struct Sender(Arc<Shared>);

/// The subscriber's end.
pub(super) struct Receiver(Arc<Shared>);

/// A queue of [`CAPACITY`] messages.
pub(super) fn channel() -> (Sender, Receiver) {
    with_capacity(CAPACITY)
}

pub(super) fn with_capacity(capacity: usize) -> (Sender, Receiver) {
    let capacity = capacity.max(1);
    let state = State { items: VecDeque::with_capacity(capacity), capacity, ..State::default() };
    let shared = Arc::new(Shared { state: Mutex::new(state), ..Shared::default() });
    (Sender(Arc::clone(&shared)), Receiver(shared))
}

impl Sender {
    /// Queues `n` and returns what a full queue lost: the oldest queued sample it evicted for
    /// `n`, or `n` itself when every queued message is an event.
    pub(super) fn push(&self, n: Notification) -> Option<Notification> {
        let lost = {
            let mut st = lock(&self.0.state);
            if st.receiver_gone {
                return None;
            }
            let mut lost = None;
            if st.items.len() >= st.capacity {
                match st.items.iter().position(|m| matches!(m, Notification::Sample(_))) {
                    Some(i) => lost = st.items.remove(i),
                    None => return Some(n),
                }
            }
            st.items.push_back(n);
            lost
        };
        self.0.ready.notify_one();
        self.0.cv.notify_all();
        lost
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        lock(&self.0.state).sender_gone = true;
        self.0.ready.notify_one();
        self.0.cv.notify_all();
    }
}

impl Receiver {
    /// The next message, or `None` once the queue is drained and its sender is gone.
    pub(super) async fn recv(&mut self) -> Option<Notification> {
        loop {
            {
                let mut st = lock(&self.0.state);
                if let Some(n) = st.items.pop_front() {
                    return Some(n);
                }
                if st.sender_gone {
                    return None;
                }
            }
            // `notify_one` leaves a permit when no one waits, so a push between the check and
            // this await still wakes it.
            self.0.ready.notified().await;
        }
    }

    /// [`Receiver::recv`] for a plain thread.
    #[cfg(test)]
    pub(super) fn blocking_recv(&mut self) -> Option<Notification> {
        let mut st = lock(&self.0.state);
        loop {
            if let Some(n) = st.items.pop_front() {
                return Some(n);
            }
            if st.sender_gone {
                return None;
            }
            st = self.0.cv.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    /// The next message if one is queued.
    #[cfg(test)]
    pub(super) fn try_recv(&mut self) -> Option<Notification> {
        lock(&self.0.state).items.pop_front()
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let mut st = lock(&self.0.state);
        st.receiver_gone = true;
        st.items.clear();
    }
}
