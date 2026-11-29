//! Background blob writes (Go's `AsyncWriter`).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use super::ShardedStore;

type Job = (Vec<u8>, Vec<u8>);

/// Writes blobs on worker threads (Go's `AsyncWriter`). A full queue or a closed writer falls
/// back to a synchronous put, so nothing is dropped. The counters can be read at any time.
pub struct AsyncWriter {
    store: Arc<ShardedStore>,
    queue_size: usize,
    sender: Mutex<Option<SyncSender<Job>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    counters: Arc<Counters>,
}

/// Go's `Queued`, `Completed`, `Failed` and `Bytes`.
#[derive(Debug, Default)]
pub struct Counters {
    pub queued: AtomicI64,
    pub completed: AtomicI64,
    pub failed: AtomicI64,
    pub bytes: AtomicI64,
}

impl Counters {
    fn record(&self, store: &ShardedStore, key: &[u8], data: &[u8]) {
        if store.put(key, data).is_ok() {
            self.completed.fetch_add(1, Ordering::Relaxed);
            self.bytes.fetch_add(i64::try_from(data.len()).unwrap_or(i64::MAX), Ordering::Relaxed);
        } else {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl AsyncWriter {
    /// Go's `NewAsyncWriter`: `workers` threads draining a queue of `queue_size` pending writes.
    pub fn new(store: Arc<ShardedStore>, queue_size: usize, workers: usize) -> AsyncWriter {
        let counters = Arc::new(Counters::default());
        let (tx, rx) = sync_channel::<Job>(queue_size);
        let rx = Arc::new(Mutex::new(rx));
        let handles = (0..workers)
            .map(|_| {
                let (store, counters, rx) = (Arc::clone(&store), Arc::clone(&counters), Arc::clone(&rx));
                std::thread::spawn(move || drain(&store, &counters, &rx))
            })
            .collect();
        AsyncWriter { store, queue_size, sender: Mutex::new(Some(tx)), workers: Mutex::new(handles), counters }
    }

    /// The counters.
    pub fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Go's `Write`: queues a put; `true` when it was written synchronously instead (queue full
    /// or writer closed).
    pub fn write(&self, key: &[u8], data: &[u8]) -> bool {
        let sender = self.sender.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(tx) = sender else {
            let _ = self.store.put(key, data);
            return true;
        };
        if self.queue_size == 0 {
            self.counters.record(&self.store, key, data);
            return true;
        }
        match tx.try_send((key.to_vec(), data.to_vec())) {
            Ok(()) => {
                self.counters.queued.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.counters.record(&self.store, key, data);
                true
            }
        }
    }

    /// Go's `Close`: drains the queue and waits for the workers. Safe to call more than once.
    pub fn close(&self) {
        drop(self.sender.lock().unwrap_or_else(PoisonError::into_inner).take());
        let handles = std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for AsyncWriter {
    fn drop(&mut self) {
        self.close();
    }
}

fn drain(store: &ShardedStore, counters: &Counters, rx: &Mutex<Receiver<Job>>) {
    loop {
        let job = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok((key, data)) = job else { return };
        counters.record(store, &key, &data);
    }
}
