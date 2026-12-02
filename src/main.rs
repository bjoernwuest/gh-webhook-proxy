mod admin;
mod hook;

use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    str::FromStr,
    sync::{Arc, Mutex},
    time::Duration,
};

use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::sync::watch;
use uuid::Uuid;

pub struct Config {
    pub admin_token: String,
    pub public_base_url: String,
    pub session_ttl: Duration,
    pub max_body: usize,
    pub rate_events: usize,
    pub rate_window: Duration,
    pub max_cached_events: usize,
}

pub struct AppState {
    pub db: PgPool,
    pub cfg: Config,
    /// One write queue per endpoint identifier, created on first delivery.
    pub queues: Mutex<HashMap<Uuid, hook::Queue>>,
    /// Flips to true on SIGTERM/SIGINT: servers stop, writers flush without delay.
    pub shutdown: watch::Sender<bool>,
}

pub type State = Arc<AppState>;

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| fail(&format!("{name} is required")))
}

fn var_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn fail(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1)
}

fn positive(name: &str, default: &str) -> usize {
    var_or(name, default)
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or_else(|| fail(&format!("{name}: expected a positive integer")))
}

fn duration(name: &str, default: &str) -> Duration {
    humantime::parse_duration(&var_or(name, default))
        .unwrap_or_else(|e| fail(&format!("{name}: {e}")))
}

/// "25MB", "512KB", "1048576" -> bytes (1024-based).
fn parse_size(s: &str) -> Option<usize> {
    let s = s.trim().to_ascii_uppercase();
    let (num, mult) = match s.find(|c: char| !c.is_ascii_digit()) {
        None => (s.as_str(), 1),
        Some(i) => (
            &s[..i],
            match s[i..].trim() {
                "B" => 1,
                "KB" | "K" => 1 << 10,
                "MB" | "M" => 1 << 20,
                "GB" | "G" => 1 << 30,
                _ => return None,
            },
        ),
    };
    num.parse::<usize>().ok()?.checked_mul(mult)
}

fn addr(name: &str, default: &str) -> SocketAddr {
    var_or(name, default)
        .parse()
        .unwrap_or_else(|e| fail(&format!("{name}: {e}")))
}

/// `--healthcheck`: GET /healthz on the public listener; exit 0 if it answers 200.
fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let mut a = addr("PUBLIC_ADDR", "0.0.0.0:80");
    if a.ip().is_unspecified() {
        a.set_ip([127, 0, 0, 1].into());
    }
    let ok = (|| -> std::io::Result<bool> {
        let mut s = std::net::TcpStream::connect_timeout(&a, Duration::from_secs(3))?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"GET /healthz HTTP/1.0\r\n\r\n")?;
        let mut buf = [0u8; 12];
        s.read_exact(&mut buf)?;
        Ok(buf.ends_with(b" 200"))
    })()
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 })
}

#[tokio::main]
async fn main() {
    if env::args().any(|a| a == "--healthcheck") {
        healthcheck();
    }

    let cfg = Config {
        admin_token: var("ADMIN_TOKEN"),
        public_base_url: var("PUBLIC_BASE_URL").trim_end_matches('/').to_string(),
        session_ttl: duration("SESSION_TTL", "12h"),
        max_body: parse_size(&var_or("MAX_BODY", "25MB"))
            .unwrap_or_else(|| fail("MAX_BODY: expected e.g. 25MB")),
        rate_events: positive("RATE_LIMIT_EVENTS", "1"),
        rate_window: duration("RATE_LIMIT_WINDOW", "1s"),
        max_cached_events: positive("MAX_CACHED_EVENTS", "30"),
    };
    if cfg.admin_token.is_empty() {
        fail("ADMIN_TOKEN must not be empty");
    }
    if cfg.rate_window < Duration::from_millis(1) {
        fail("RATE_LIMIT_WINDOW: minimum is 1ms");
    }
    let event_ttl = duration("EVENT_TTL", "1h");
    let public_addr = addr("PUBLIC_ADDR", "0.0.0.0:80");
    let admin_addr = addr("ADMIN_ADDR", "0.0.0.0:81");

    let opts = PgConnectOptions::from_str(&var("DATABASE_URL"))
        .unwrap_or_else(|e| fail(&format!("DATABASE_URL: {e}")))
        .options([("search_path", "public")]);
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect_with(opts)
        .await
        .unwrap_or_else(|e| fail(&format!("database: {e}")));
    sqlx::migrate!()
        .run(&db)
        .await
        .unwrap_or_else(|e| fail(&format!("migrate: {e}")));

    // Expire events every minute.
    let expire_db = db.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let r = sqlx::query(
                "DELETE FROM events WHERE received_at < now() - make_interval(secs => $1)",
            )
            .bind(event_ttl.as_secs_f64())
            .execute(&expire_db)
            .await;
            match r {
                Ok(r) if r.rows_affected() > 0 => println!("expired {} events", r.rows_affected()),
                Ok(_) => {}
                Err(e) => eprintln!("expire failed: {e}"),
            }
        }
    });

    let state = Arc::new(AppState {
        db,
        cfg,
        queues: Mutex::default(),
        shutdown: watch::channel(false).0,
    });
    let signal_state = state.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        println!("shutting down, flushing queued events");
        signal_state.shutdown.send_replace(true);
    });
    let stopped = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|v| *v).await;
    };

    let public = tokio::net::TcpListener::bind(public_addr)
        .await
        .unwrap_or_else(|e| fail(&format!("bind {public_addr}: {e}")));
    let admin = tokio::net::TcpListener::bind(admin_addr)
        .await
        .unwrap_or_else(|e| fail(&format!("bind {admin_addr}: {e}")));
    println!("public listener on {public_addr}, admin listener on {admin_addr}");

    let r = tokio::try_join!(
        axum::serve(public, hook::router(state.clone()))
            .with_graceful_shutdown(stopped(state.shutdown.subscribe()))
            .into_future(),
        axum::serve(admin, admin::router(state.clone()))
            .with_graceful_shutdown(stopped(state.shutdown.subscribe()))
            .into_future(),
    );
    if let Err(e) = r {
        fail(&format!("server: {e}"));
    }
    // Events were acknowledged to GitHub with 202; write them all before exiting.
    let queues = std::mem::take(&mut *state.queues.lock().unwrap());
    for q in queues.into_values() {
        q.close().await;
    }
    println!("flushed, bye");
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("25MB"), Some(25 << 20));
        assert_eq!(parse_size("512kb"), Some(512 << 10));
        assert_eq!(parse_size("1000"), Some(1000));
        assert_eq!(parse_size("1 GB"), Some(1 << 30));
        assert_eq!(parse_size("10XB"), None);
        assert_eq!(parse_size("MB"), None);
    }
}
