use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, State as St},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::PgPool;
use tokio::{
    sync::mpsc::{self, error::TrySendError},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{AppState, State};

pub fn router(state: State) -> Router {
    Router::new()
        .route("/hook/{id}", post(receive))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

/// Checks a GitHub `X-Hub-Signature-256` value ("sha256=<hex>") in constant time.
pub fn signature_ok(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(sig) = header.strip_prefix("sha256=").and_then(|h| hex::decode(h).ok()) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

async fn receive(
    St(state): St<State>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> StatusCode {
    let Ok(id) = Uuid::parse_str(&id) else {
        return StatusCode::NOT_FOUND;
    };
    let endpoint: Option<(String, String)> =
        match sqlx::query_as("SELECT repo, secret FROM endpoints WHERE identifier = $1")
            .bind(id)
            .fetch_optional(&state.db)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                eprintln!("endpoint lookup failed: {e}");
                return StatusCode::SERVICE_UNAVAILABLE;
            }
        };
    let Some((repo, secret)) = endpoint else {
        return StatusCode::NOT_FOUND;
    };

    let Ok(body) = to_bytes(body, state.cfg.max_body).await else {
        return StatusCode::PAYLOAD_TOO_LARGE;
    };
    let sig = header_str(&headers, "x-hub-signature-256").unwrap_or("");
    if !signature_ok(secret.as_bytes(), &body, sig) {
        return StatusCode::UNAUTHORIZED;
    }
    let is_json = header_str(&headers, header::CONTENT_TYPE.as_str())
        .is_some_and(|ct| ct.split(';').next().unwrap_or("").trim() == "application/json");
    if !is_json {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE;
    }
    let (Some(event), Some(Ok(delivery))) = (
        header_str(&headers, "x-github-event"),
        header_str(&headers, "x-github-delivery").map(Uuid::parse_str),
    ) else {
        return StatusCode::BAD_REQUEST;
    };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return StatusCode::BAD_REQUEST;
    };

    let ev = Event { repo, event: event.to_string(), delivery, payload };
    let mut queues = state.queues.lock().unwrap();
    if *state.shutdown.borrow() {
        return StatusCode::SERVICE_UNAVAILABLE; // queues are being flushed, nobody would write this
    }
    let q = queues.entry(id).or_insert_with(|| Queue::spawn(&state));
    match q.tx.try_send(ev) {
        Ok(()) => StatusCode::ACCEPTED,
        Err(TrySendError::Full(ev)) => {
            eprintln!("queue full for {}, rejected delivery {}", ev.repo, ev.delivery);
            StatusCode::TOO_MANY_REQUESTS
        }
        Err(TrySendError::Closed(_)) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub struct Event {
    repo: String,
    event: String,
    delivery: Uuid,
    payload: serde_json::Value,
}

/// Bounded per-endpoint queue; its writer inserts at most RATE_LIMIT_EVENTS per RATE_LIMIT_WINDOW.
pub struct Queue {
    tx: mpsc::Sender<Event>,
    task: JoinHandle<()>,
}

impl Queue {
    fn spawn(state: &AppState) -> Queue {
        let (tx, mut rx) = mpsc::channel::<Event>(state.cfg.max_cached_events);
        let db = state.db.clone();
        let (max, window) = (state.cfg.rate_events, state.cfg.rate_window);
        let mut shutdown = state.shutdown.subscribe();
        let task = tokio::spawn(async move {
            let mut recent = RateWindow::new(max, window);
            while let Some(ev) = rx.recv().await {
                if let Some(until) = recent.wait_until(Instant::now())
                    && !*shutdown.borrow()
                {
                    tokio::select! {
                        _ = tokio::time::sleep_until(until.into()) => {}
                        _ = shutdown.changed() => {}
                    }
                }
                // Already acknowledged to GitHub: retry until written, never drop.
                while let Err(e) = insert(&db, &ev).await {
                    eprintln!("insert failed for {} {}, retrying: {e}", ev.repo, ev.delivery);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                recent.record(Instant::now());
            }
        });
        Queue { tx, task }
    }

    /// Stops accepting events and waits until the queued ones are written.
    pub async fn close(self) {
        drop(self.tx);
        let _ = self.task.await;
    }
}

/// Sliding window: at most `max` writes within any `window`.
struct RateWindow {
    max: usize,
    window: Duration,
    writes: VecDeque<Instant>,
}

impl RateWindow {
    fn new(max: usize, window: Duration) -> Self {
        RateWindow { max, window, writes: VecDeque::with_capacity(max) }
    }

    /// When the next write may happen, or None if it may happen now.
    fn wait_until(&mut self, now: Instant) -> Option<Instant> {
        while self.writes.front().is_some_and(|t| now.duration_since(*t) >= self.window) {
            self.writes.pop_front();
        }
        (self.writes.len() >= self.max).then(|| self.writes[0] + self.window)
    }

    fn record(&mut self, at: Instant) {
        if self.writes.len() >= self.max {
            self.writes.pop_front(); // only reachable when the wait was skipped for shutdown
        }
        self.writes.push_back(at);
    }
}

async fn insert(db: &PgPool, ev: &Event) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO events (repo, event, delivery_id, payload) VALUES ($1, $2, $3, $4)
         ON CONFLICT (repo, delivery_id) DO NOTHING",
    )
    .bind(&ev.repo)
    .bind(&ev.event)
    .bind(ev.delivery)
    .bind(&ev.payload)
    .execute(db)
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{RateWindow, signature_ok};
    use std::time::{Duration, Instant};

    #[test]
    fn rate_window() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut w = RateWindow::new(3, ms(1000));
        for i in 0..3 {
            assert_eq!(w.wait_until(t0 + ms(i)), None, "burst of 3 allowed");
            w.record(t0 + ms(i));
        }
        assert_eq!(w.wait_until(t0 + ms(10)), Some(t0 + ms(1000)), "4th waits for oldest to leave");
        assert_eq!(w.wait_until(t0 + ms(1000)), None, "oldest left the window");
        w.record(t0 + ms(1000));
        assert_eq!(w.wait_until(t0 + ms(1000)), Some(t0 + ms(1001)));
    }

    #[test]
    fn github_doc_example() {
        // Test vector from GitHub's "Validating webhook deliveries" docs.
        let sig = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(signature_ok(b"It's a Secret to Everybody", b"Hello, World!", sig));
        assert!(!signature_ok(b"wrong", b"Hello, World!", sig));
        assert!(!signature_ok(b"It's a Secret to Everybody", b"Hello, World?", sig));
        assert!(!signature_ok(b"It's a Secret to Everybody", b"Hello, World!", ""));
        assert!(!signature_ok(b"It's a Secret to Everybody", b"Hello, World!", "sha256=zz"));
    }
}
