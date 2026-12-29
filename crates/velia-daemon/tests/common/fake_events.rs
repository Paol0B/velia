//! System events in memory, in place of logind and NetworkManager: a test
//! sends them, and can make the first subscriptions fail.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use velia_net::events::{EventStream, SystemEvent, SystemEvents};
use velia_net::{BoxFuture, NetError};

use super::wait_for;

pub struct FakeEvents {
    sender: broadcast::Sender<SystemEvent>,
    /// The next this many subscriptions fail.
    failures: AtomicUsize,
    attempts: AtomicUsize,
}

impl FakeEvents {
    pub fn new() -> Arc<Self> {
        Self::failing(0)
    }

    /// The first `count` subscriptions fail with a D-Bus error.
    pub fn failing(count: usize) -> Arc<Self> {
        Arc::new(Self {
            sender: broadcast::channel(16).0,
            failures: AtomicUsize::new(count),
            attempts: AtomicUsize::new(0),
        })
    }

    /// Hands `event` to every subscriber. Panics when there is none: the
    /// daemon would miss it.
    pub fn send(&self, event: SystemEvent) {
        self.sender
            .send(event)
            .expect("the daemon follows the system events");
    }

    /// Every `subscribe` call, failed or not.
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    /// Returns once the daemon follows the events.
    pub async fn subscribed(&self) {
        wait_for("the daemon follows the system events", async || {
            self.sender.receiver_count() > 0
        })
        .await;
    }
}

impl SystemEvents for FakeEvents {
    fn subscribe(&self) -> BoxFuture<'_, Result<EventStream, NetError>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let failing = self
                .failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if failing {
                return Err(NetError::DBus(
                    "subscription failure set by the test".into(),
                ));
            }
            let receiver = self.sender.subscribe();
            let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
                loop {
                    match receiver.recv().await {
                        Ok(event) => return Some((event, receiver)),
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return None,
                    }
                }
            });
            Ok(Box::pin(stream) as EventStream)
        })
    }
}
