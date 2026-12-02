use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Form, Json, Router,
    extract::{Path, State as St},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use uuid::Uuid;

use crate::State;

const COOKIE: &str = "ghwp_session";

pub fn router(state: State) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/api/endpoints", post(create))
        .route("/endpoints/{id}/terminate", post(terminate))
        .with_state(state)
}

// ---------- session ----------

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn mac(token: &str, msg: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("any key length");
    m.update(msg);
    m
}

/// Cookie value "<expiry>.<hex hmac>"; signed with ADMIN_TOKEN, so rotating it logs everyone out.
pub fn make_session(token: &str, ttl: Duration, now: u64) -> String {
    let exp = now + ttl.as_secs();
    let sig = mac(token, format!("session:{exp}").as_bytes()).finalize().into_bytes();
    format!("{exp}.{}", hex::encode(sig))
}

pub fn session_valid(token: &str, value: &str, now: u64) -> bool {
    let Some((exp, sig)) = value.split_once('.') else { return false };
    let (Ok(exp_n), Ok(sig)) = (exp.parse::<u64>(), hex::decode(sig)) else { return false };
    exp_n > now && mac(token, format!("session:{exp}").as_bytes()).verify_slice(&sig).is_ok()
}

fn authed(state: &State, headers: &HeaderMap) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix(&format!("{COOKIE}=")).map(str::to_string))
        .any(|v| session_valid(&state.cfg.admin_token, &v, now()))
}

/// Constant-time password check: compare HMACs keyed by the token.
fn password_ok(token: &str, given: &str) -> bool {
    let expected = mac(token, token.as_bytes()).finalize().into_bytes();
    mac(token, given.as_bytes()).verify_slice(&expected).is_ok()
}

// ---------- validation / helpers ----------

pub fn repo_valid(repo: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    matches!(repo.split_once('/'), Some((o, n)) if ok(o) && ok(n) && !n.contains('/'))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn new_secret() -> String {
    // 64 bytes = HMAC-SHA256 block size; longer keys get hashed down, so this is the useful max.
    let mut b = [0u8; 64];
    getrandom::fill(&mut b).expect("os rng");
    URL_SAFE_NO_PAD.encode(b)
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>"#
    ))
}

const CSS: &str = r#"
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#1d2228;--muted:#626b75;--card:#fff;--line:#d9dde2;--accent:#2457c5;--danger:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14171b;--fg:#e6e8eb;--muted:#9aa3ad;--card:#1d2126;--line:#30363d;--accent:#6c9cff;--danger:#ff6b5e}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:960px;margin:0 auto;padding:24px 16px}
h1{font-size:20px;margin:0}header{display:flex;gap:12px;align-items:center;justify-content:space-between;margin-bottom:20px;flex-wrap:wrap}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;overflow-x:auto}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:13px}td code{font-size:12px;word-break:break-all}
button{font:inherit;padding:6px 14px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{color:var(--danger)}
input{font:inherit;width:100%;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--fg)}
label{display:block;font-weight:600;margin:12px 0 4px}.row{display:flex;gap:8px}.row input{flex:1}
.muted{color:var(--muted)}.err{color:var(--danger);min-height:1.5em;margin:8px 0}.warn{color:var(--danger);font-weight:600}
dialog{border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--fg);width:min(560px,calc(100vw - 32px));padding:20px}
dialog::backdrop{background:rgb(0 0 0/.45)}.actions{display:flex;gap:8px;justify-content:flex-end;margin-top:16px}
.offscreen{position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden}
.login{max-width:360px;margin:80px auto}
"#;

// ---------- handlers ----------

async fn login_page() -> Html<String> {
    login_html("")
}

fn login_html(err: &str) -> Html<String> {
    page(
        "Webhook proxy login",
        &format!(
            r#"<div class="card login"><h1>Webhook proxy</h1>
<form method="post" action="/login">
<div class="offscreen" aria-hidden="true"><input type="text" name="username" autocomplete="username" value="admin" tabindex="-1"></div>
<label for="password">Admin token</label>
<input id="password" type="password" name="password" autocomplete="current-password" required autofocus>
<p class="err">{}</p>
<div class="actions"><button class="primary" type="submit">Log in</button></div>
</form></div>"#,
            esc(err)
        ),
    )
}

#[derive(Deserialize)]
struct Login {
    password: String,
}

async fn login(St(state): St<State>, Form(f): Form<Login>) -> Response {
    if !password_ok(&state.cfg.admin_token, &f.password) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        return (StatusCode::UNAUTHORIZED, login_html("Wrong token")).into_response();
    }
    let v = make_session(&state.cfg.admin_token, state.cfg.session_ttl, now());
    // No Max-Age/Expires: browser keeps it in memory only; expiry is enforced via the signed value.
    let cookie = format!("{COOKIE}={v}; Path=/; HttpOnly; Secure; SameSite=Strict");
    ([(header::SET_COOKIE, cookie)], Redirect::to("/")).into_response()
}

async fn logout() -> Response {
    let cookie = format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    ([(header::SET_COOKIE, cookie)], Redirect::to("/login")).into_response()
}

async fn index(St(state): St<State>, headers: HeaderMap) -> Response {
    if !authed(&state, &headers) {
        return Redirect::to("/login").into_response();
    }
    let rows: Vec<(Uuid, String, String, i64, Option<String>)> = match sqlx::query_as(
        "SELECT e.identifier, e.repo,
                to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'),
                count(ev.identifier),
                to_char(max(ev.received_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS')
         FROM endpoints e LEFT JOIN events ev ON ev.repo = e.repo
         GROUP BY e.identifier ORDER BY lower(e.repo)",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("list failed: {e}");
            return (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response();
        }
    };

    let base = &state.cfg.public_base_url;
    let body_rows: String = if rows.is_empty() {
        r#"<tr><td colspan="6" class="muted">No endpoints yet.</td></tr>"#.into()
    } else {
        rows.iter()
            .map(|(id, repo, created, count, last)| {
                format!(
                    r#"<tr><td>{repo}</td><td><code>{url}</code></td><td>{created}</td><td>{count}</td><td>{last}</td>
<td><form method="post" action="/endpoints/{id}/terminate" onsubmit="return confirm('Terminate endpoint for {repo}? GitHub deliveries will be rejected.')"><button class="danger" type="submit">Terminate</button></form></td></tr>"#,
                    repo = esc(repo),
                    url = esc(&format!("{base}/hook/{id}")),
                    last = last.as_deref().unwrap_or("–"),
                )
            })
            .collect()
    };

    page(
        "Webhook proxy",
        &format!(
            r#"<header><h1>Webhook proxy</h1><div class="row">
<button class="primary" id="open">Create endpoint</button>
<form method="post" action="/logout"><button type="submit">Log out</button></form></div></header>
<div class="card"><table><thead><tr><th>Repository</th><th>Webhook URL</th><th>Created (UTC)</th><th>Events</th><th>Last event (UTC)</th><th></th></tr></thead>
<tbody>{body_rows}</tbody></table></div>
<p class="muted">In GitHub: Settings → Webhooks → Add webhook. Content type: <code>application/json</code>.</p>
<dialog id="dlg">
 <form id="create-form">
  <h1>Create endpoint</h1>
  <label for="repo">Repository (owner/name)</label>
  <input id="repo" name="repo" required autocomplete="off" placeholder="octocat/hello-world">
  <p class="err" id="err"></p>
  <div class="actions"><button type="button" id="cancel">Cancel</button><button class="primary" type="submit">Create</button></div>
 </form>
 <div id="result" hidden>
  <h1>Endpoint created</h1>
  <p class="warn">The secret is shown only once. Copy it now.</p>
  <label for="r-url">Payload URL</label><div class="row"><input id="r-url" readonly><button type="button" data-copy="r-url">Copy</button></div>
  <label for="r-secret">Secret</label><div class="row"><input id="r-secret" readonly><button type="button" data-copy="r-secret">Copy</button></div>
  <div class="actions"><button class="primary" type="button" id="done">Done</button></div>
 </div>
</dialog>
<script>{JS}</script>"#
        ),
    )
    .into_response()
}

const JS: &str = r#"
const $ = id => document.getElementById(id);
const dlg = $('dlg'), form = $('create-form'), result = $('result');
let created = false;
$('open').onclick = () => { form.hidden = false; result.hidden = true; $('err').textContent = ''; form.reset(); dlg.showModal(); };
$('cancel').onclick = () => dlg.close();
$('done').onclick = () => dlg.close();
dlg.addEventListener('close', () => { if (created) location.reload(); });
form.onsubmit = async e => {
  e.preventDefault();
  $('err').textContent = '';
  try {
    const r = await fetch('/api/endpoints', {method: 'POST', headers: {'content-type': 'application/json'},
      body: JSON.stringify({repo: $('repo').value.trim()})});
    const j = await r.json().catch(() => ({error: 'Unexpected response (' + r.status + ')'}));
    if (!r.ok) { $('err').textContent = j.error || 'Failed'; return; }
    created = true;
    $('r-url').value = j.url; $('r-secret').value = j.secret;
    form.hidden = true; result.hidden = false;
  } catch (err) { $('err').textContent = 'Request failed: ' + err; }
};
document.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
  const i = $(b.dataset.copy); i.select();
  try { await navigator.clipboard.writeText(i.value); b.textContent = 'Copied'; } catch { document.execCommand('copy'); }
});
"#;

#[derive(Deserialize)]
struct Create {
    repo: String,
}

async fn create(St(state): St<State>, headers: HeaderMap, Json(c): Json<Create>) -> Response {
    let err = |code: StatusCode, msg: &str| (code, Json(json!({ "error": msg }))).into_response();
    if !authed(&state, &headers) {
        return err(StatusCode::UNAUTHORIZED, "Session expired, reload and log in again");
    }
    let repo = c.repo.trim();
    if !repo_valid(repo) {
        return err(StatusCode::BAD_REQUEST, "Expected owner/name (letters, digits, - _ .)");
    }
    let secret = new_secret();
    let r: Result<(Uuid,), _> =
        sqlx::query_as("INSERT INTO endpoints (repo, secret) VALUES ($1, $2) RETURNING identifier")
            .bind(repo)
            .bind(&secret)
            .fetch_one(&state.db)
            .await;
    match r {
        Ok((id,)) => {
            println!("endpoint created for {repo}");
            Json(json!({
                "repo": repo,
                "url": format!("{}/hook/{id}", state.cfg.public_base_url),
                "secret": secret,
            }))
            .into_response()
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => err(
            StatusCode::CONFLICT,
            "This repository already has an endpoint. Terminate it first.",
        ),
        Err(e) => {
            eprintln!("create failed: {e}");
            err(StatusCode::SERVICE_UNAVAILABLE, "Database unavailable")
        }
    }
}

async fn terminate(St(state): St<State>, headers: HeaderMap, Path(id): Path<Uuid>) -> Response {
    if !authed(&state, &headers) {
        return Redirect::to("/login").into_response();
    }
    let r = sqlx::query("DELETE FROM endpoints WHERE identifier = $1 RETURNING repo")
        .bind(id)
        .fetch_optional(&state.db)
        .await;
    // Dropping the queue closes it; its writer still writes what is already queued, then exits.
    state.queues.lock().unwrap().remove(&id);
    match r {
        Ok(Some(row)) => {
            use sqlx::Row;
            println!("endpoint terminated for {}", row.get::<String, _>(0));
            Redirect::to("/").into_response()
        }
        Ok(None) => Redirect::to("/").into_response(),
        Err(e) => {
            eprintln!("terminate failed: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_roundtrip() {
        let v = make_session("tok", Duration::from_secs(60), 1000);
        assert!(session_valid("tok", &v, 1000));
        assert!(!session_valid("tok", &v, 1060), "expired");
        assert!(!session_valid("other", &v, 1000), "rotated token");
        let (_, sig) = v.split_once('.').unwrap();
        assert!(!session_valid("tok", &format!("9999999999.{sig}"), 1000), "tampered expiry");
        assert!(!session_valid("tok", "garbage", 1000));
    }

    #[test]
    fn password() {
        assert!(password_ok("s3cret", "s3cret"));
        assert!(!password_ok("s3cret", "s3cre"));
        assert!(!password_ok("s3cret", ""));
    }

    #[test]
    fn repos() {
        assert!(repo_valid("octocat/hello-world"));
        assert!(repo_valid("a.b/c_d"));
        assert!(!repo_valid("octocat"));
        assert!(!repo_valid("a/b/c"));
        assert!(!repo_valid("/b"));
        assert!(!repo_valid("a/<script>"));
    }

    #[test]
    fn secret_len() {
        let s = new_secret();
        assert_eq!(s.len(), 86);
        assert_ne!(s, new_secret());
    }
}
