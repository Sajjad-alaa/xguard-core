//! Bounded queue of `CoreResponse` messages waiting to go out to one Edge.
//!
//! Each Edge's bidi stream reads from its own queue. If an Edge stops reading its stream (or
//! floods Core with requests faster than it takes the answers), the queue fills up. Core then
//! stops queueing more and tells the stream owner to drop the connection, instead of holding an
//! unbounded backlog in memory for that Edge.

use std::sync::Arc;

use tokio::sync::{
    mpsc::{self, error::TrySendError},
    watch,
};
use xguard_proto::proxy::CoreResponse;

/// How many responses may wait for one Edge before Core disconnects it.
pub const EDGE_RESPONSE_QUEUE_CAPACITY: usize = 1024;

/// Why a response could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EdgeSendError {
    /// The queue is full; the Edge is being disconnected.
    #[error("Edge response queue is full")]
    Full,
    /// The stream to this Edge is gone.
    #[error("Edge stream is closed")]
    Closed,
}

/// Sending half of an Edge's response queue. Cheap to clone.
#[derive(Clone, Debug)]
pub struct EdgeResponseTx {
    tx: mpsc::Sender<CoreResponse>,
    overflow: Arc<watch::Sender<bool>>,
}

impl EdgeResponseTx {
    /// A new queue holding at most `capacity` responses.
    #[must_use]
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<CoreResponse>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let (overflow, _) = watch::channel(false);
        (
            Self {
                tx,
                overflow: Arc::new(overflow),
            },
            rx,
        )
    }

    /// Queue `response` without waiting. A full queue marks the Edge as overflowed, which
    /// [`Self::overflowed`] reports to the stream owner so it can disconnect.
    pub fn send(&self, response: CoreResponse) -> Result<(), EdgeSendError> {
        match self.tx.try_send(response) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                if !self.overflow.send_replace(true) {
                    warn!(
                        "Edge response queue is full ({} messages); disconnecting the Edge",
                        self.tx.max_capacity()
                    );
                }
                Err(EdgeSendError::Full)
            }
            Err(TrySendError::Closed(_)) => Err(EdgeSendError::Closed),
        }
    }

    /// Whether the queue has overflowed.
    #[must_use]
    pub fn has_overflowed(&self) -> bool {
        *self.overflow.borrow()
    }

    /// Resolves once the queue has overflowed.
    pub async fn overflowed(&self) {
        let mut rx = self.overflow.subscribe();
        // The sender lives in `self`, so `wait_for` can only end by seeing `true`.
        let _ = rx.wait_for(|overflowed| *overflowed).await;
    }

    /// Whether the receiving side has been dropped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(id: u64) -> CoreResponse {
        CoreResponse { id, payload: None }
    }

    #[tokio::test]
    async fn full_queue_reports_overflow_and_refuses_more() {
        let (tx, mut rx) = EdgeResponseTx::channel(2);
        assert_eq!(tx.send(response(1)), Ok(()));
        assert_eq!(tx.send(response(2)), Ok(()));
        assert!(!tx.has_overflowed());
        assert_eq!(tx.send(response(3)), Err(EdgeSendError::Full));
        assert!(tx.has_overflowed());
        // A clone shares the overflow state, and the waiter resolves immediately.
        tokio::time::timeout(std::time::Duration::from_secs(1), tx.clone().overflowed())
            .await
            .expect("overflow must be reported");
        assert_eq!(rx.recv().await.map(|r| r.id), Some(1));
        assert_eq!(rx.recv().await.map(|r| r.id), Some(2));
        drop(rx);
        assert_eq!(tx.send(response(4)), Err(EdgeSendError::Closed));
    }
}
