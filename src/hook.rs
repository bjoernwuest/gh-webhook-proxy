use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, State as St},
    http::{HeaderMap, StatusCode, header},
    routing::{get, post},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use uuid::Uuid;

use crate::State;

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

    let r = sqlx::query(
        "INSERT INTO events (repo, event, delivery_id, payload) VALUES ($1, $2, $3, $4)
         ON CONFLICT (repo, delivery_id) DO NOTHING",
    )
    .bind(&repo)
    .bind(event)
    .bind(delivery)
    .bind(payload)
    .execute(&state.db)
    .await;
    match r {
        Ok(_) => StatusCode::NO_CONTENT,
        Err(e) => {
            eprintln!("insert failed: {e}");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::signature_ok;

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
