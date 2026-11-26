//! Delivery of webhook notifications.
//!
//! One worker takes deliveries from a bounded queue and sends at most [`MAX_CONCURRENT`] at a
//! time, each with connect and request timeouts. When receivers are slow or down the queue
//! fills up and further deliveries are dropped (and logged) instead of piling up in memory or
//! delaying every later webhook.

use std::{sync::Arc, time::Duration};

use reqwest::Client;
use serde_json::Value;
use tokio::sync::{Semaphore, mpsc};

const X_XGUARD_EVENT: &str = "x-xguard-event";

/// Deliveries waiting to be sent; more are dropped.
pub const QUEUE_CAPACITY: usize = 1024;
/// Deliveries in flight at once.
pub const MAX_CONCURRENT: usize = 4;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// One notification for one webhook.
#[derive(Clone)]
pub struct Delivery {
    pub url: String,
    pub token: String,
    pub event: &'static str,
    /// Shared by every webhook notified of the same event.
    pub payload: Arc<Value>,
}

/// An HTTP client for webhooks: bounded in time and never following redirects, so a receiver
/// can't bounce the bearer token to another host.
#[must_use]
pub fn client(connect_timeout: Duration, request_timeout: Duration) -> Client {
    Client::builder()
        .user_agent(concat!("xguard-webhook/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("webhook HTTP client builds")
}

/// Handle to the delivery worker.
#[derive(Clone)]
pub struct Deliverer {
    tx: mpsc::Sender<Delivery>,
}

impl Deliverer {
    /// Starts the worker with the production limits.
    #[must_use]
    pub fn spawn_default() -> Self {
        Self::spawn(
            client(CONNECT_TIMEOUT, REQUEST_TIMEOUT),
            QUEUE_CAPACITY,
            MAX_CONCURRENT,
        )
    }

    /// Starts a worker that queues up to `capacity` deliveries and sends `concurrency` at once.
    #[must_use]
    pub fn spawn(client: Client, capacity: usize, concurrency: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        tokio::spawn(worker(client, rx, concurrency.max(1)));
        Self { tx }
    }

    /// Queues `delivery`; returns `false` (and logs) when the queue is full.
    pub fn enqueue(&self, delivery: Delivery) -> bool {
        match self.tx.try_send(delivery) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(delivery)) => {
                warn!(
                    "Webhook queue is full ({} waiting); dropped the {} notification for {}",
                    self.tx.max_capacity(),
                    delivery.event,
                    delivery.url
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(delivery)) => {
                error!(
                    "Webhook worker has stopped; dropped the {} notification for {}",
                    delivery.event, delivery.url
                );
                false
            }
        }
    }
}

async fn worker(client: Client, mut rx: mpsc::Receiver<Delivery>, concurrency: usize) {
    let permits = Arc::new(Semaphore::new(concurrency));
    while let Some(delivery) = rx.recv().await {
        // Waiting here leaves later deliveries in the bounded queue.
        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            break;
        };
        let client = client.clone();
        tokio::spawn(async move {
            deliver(&client, &delivery).await;
            drop(permit);
        });
    }
}

/// Sends one notification. Returns whether the receiver answered with a success status.
pub async fn deliver(client: &Client, delivery: &Delivery) -> bool {
    match client
        .post(&delivery.url)
        .bearer_auth(&delivery.token)
        .header(X_XGUARD_EVENT, delivery.event)
        .json(delivery.payload.as_ref())
        .send()
        .await
    {
        Ok(res) => {
            info!(
                "Webhook {} sent to {}, status {}",
                delivery.event,
                delivery.url,
                res.status()
            );
            res.status().is_success()
        }
        Err(err) => {
            error!(
                "Error sending webhook {} to {}: {err}",
                delivery.event, delivery.url
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    use axum::{Router, extract::State, http::HeaderMap, routing::post};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Clone, Default)]
    struct Receiver {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        received: Arc<AtomicUsize>,
        delay: Duration,
    }

    async fn receive(State(r): State<Receiver>, headers: HeaderMap) -> &'static str {
        assert_eq!(headers["authorization"], "Bearer tok");
        assert_eq!(headers[X_XGUARD_EVENT], "user_created");
        let now = r.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        r.max_in_flight.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(r.delay).await;
        r.in_flight.fetch_sub(1, Ordering::SeqCst);
        r.received.fetch_add(1, Ordering::SeqCst);
        "ok"
    }

    async fn serve(receiver: Receiver) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/hook", post(receive))
            .route(
                "/redirect",
                post(|| async {
                    (
                        axum::http::StatusCode::TEMPORARY_REDIRECT,
                        [("location", "/hook")],
                    )
                }),
            )
            .with_state(receiver);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn delivery(url: String) -> Delivery {
        Delivery {
            url,
            token: "tok".into(),
            event: "user_created",
            payload: Arc::new(serde_json::json!({ "username": "alice" })),
        }
    }

    #[tokio::test]
    async fn a_slow_receiver_times_out() {
        let receiver = Receiver {
            delay: Duration::from_secs(30),
            ..Receiver::default()
        };
        let base = serve(receiver).await;
        let client = client(Duration::from_secs(1), Duration::from_millis(300));
        let started = Instant::now();
        assert!(!deliver(&client, &delivery(format!("{base}/hook"))).await);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let receiver = Receiver::default();
        let base = serve(receiver.clone()).await;
        let client = client(Duration::from_secs(1), Duration::from_secs(5));
        assert!(!deliver(&client, &delivery(format!("{base}/redirect"))).await);
        assert_eq!(receiver.received.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn deliveries_run_concurrently_up_to_the_limit() {
        let receiver = Receiver {
            delay: Duration::from_millis(300),
            ..Receiver::default()
        };
        let base = serve(receiver.clone()).await;
        let deliverer = Deliverer::spawn(
            client(Duration::from_secs(1), Duration::from_secs(5)),
            100,
            3,
        );
        let started = Instant::now();
        for _ in 0..9 {
            assert!(deliverer.enqueue(delivery(format!("{base}/hook"))));
        }
        while receiver.received.load(Ordering::SeqCst) < 9 {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "deliveries stalled"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(receiver.max_in_flight.load(Ordering::SeqCst), 3);
        // Three rounds of 300 ms, not nine one after another.
        assert!(started.elapsed() < Duration::from_millis(2500));
    }

    #[tokio::test]
    async fn a_full_queue_drops_new_deliveries() {
        let receiver = Receiver {
            delay: Duration::from_secs(2),
            ..Receiver::default()
        };
        let base = serve(receiver).await;
        let deliverer =
            Deliverer::spawn(client(Duration::from_secs(1), Duration::from_secs(5)), 2, 1);
        let accepted = (0..20)
            .filter(|_| deliverer.enqueue(delivery(format!("{base}/hook"))))
            .count();
        // Two queued, plus at most the one the worker holds while it waits for a permit and the
        // one in flight.
        assert!((2..=4).contains(&accepted), "accepted {accepted}");
    }
}
