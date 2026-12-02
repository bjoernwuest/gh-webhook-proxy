# gh-webhook-proxy

Receives GitHub webhooks, verifies the per-repository HMAC signature and stores each event in PostgreSQL.
Consumers read events straight from the database. Events expire automatically.

- **Public listener** (`:80`): `POST /hook/{identifier}` for GitHub, `GET /healthz`.
- **Admin listener** (`:81`): web page to create and terminate repository endpoints. Keep it internal (e.g. an NPM access list).

## Run

See [`compose.yaml`](compose.yaml) for an example, or:

```sh
docker run -d --restart unless-stopped \
  -e DATABASE_URL=postgres://user:pass@db:5432/dbname \
  -e ADMIN_TOKEN=change-me \
  -e PUBLIC_BASE_URL=https://hooks.example.com \
  -p 8080:80 -p 8081:81 \
  ghcr.io/bjoernwuest/gh-webhook-proxy:latest
```

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL 18+ connection URL |
| `ADMIN_TOKEN` | required | Admin page password; rotating it logs out all sessions |
| `PUBLIC_BASE_URL` | required | Public URL of the hook listener, used to show webhook URLs |
| `PUBLIC_ADDR` | `0.0.0.0:80` | Hook listener address |
| `ADMIN_ADDR` | `0.0.0.0:81` | Admin listener address |
| `EVENT_TTL` | `1h` | Events older than this are deleted, consumed or not (checked every minute) |
| `SESSION_TTL` | `12h` | Admin session lifetime |
| `MAX_BODY` | `25MB` | Max webhook payload size |
| `RATE_LIMIT_EVENTS` | `1` | Per endpoint: at most this many event writes ... |
| `RATE_LIMIT_WINDOW` | `1s` | ... within any window of this length (min `1ms`) |
| `MAX_CACHED_EVENTS` | `30` | Per endpoint: events waiting to be written; further deliveries get 429 |

The admin session cookie is `Secure`, so the admin page must be served over HTTPS (or `localhost`).
The container has a `HEALTHCHECK` (`/gh-webhook-proxy --healthcheck`).

## GitHub setup

1. Admin page → **Create endpoint** → enter `owner/name`. Copy the URL and secret (the secret is shown once).
2. Repository → Settings → Webhooks → Add webhook: paste URL and secret, **Content type `application/json`** (form encoding is rejected with 415).

**Terminate** deletes the endpoint and its secret; further deliveries get 404. Stored events stay until they expire.

## Database

On start the proxy runs its migrations in schema `public`, so its DB user needs `CREATE` on `public`.

```sql
events (
  identifier  uuid PRIMARY KEY DEFAULT uuidv7(),
  repo        text NOT NULL,          -- owner/name as entered on the admin page
  event       text NOT NULL,          -- X-GitHub-Event (push, pull_request, ping, ...)
  delivery_id uuid NOT NULL,          -- X-GitHub-Delivery; UNIQUE (repo, delivery_id), redeliveries are ignored
  received_at timestamptz NOT NULL,
  consumed_at timestamptz,            -- set by consumers
  payload     jsonb NOT NULL
)
```

Grant consumers access to events only. `endpoints` holds the secrets in plaintext.

```sql
GRANT USAGE ON SCHEMA public TO consumer;
GRANT SELECT, UPDATE (consumed_at) ON events TO consumer;
```

Consume safely with several workers:

```sql
UPDATE events SET consumed_at = now()
WHERE identifier IN (
  SELECT identifier FROM events
  WHERE consumed_at IS NULL AND repo = 'owner/name'
  ORDER BY received_at
  LIMIT 50
  FOR UPDATE SKIP LOCKED
)
RETURNING event, payload;
```

Unconsumed events are still deleted after `EVENT_TTL`. Size it for your longest consumer outage.

## Rate limiting

Each endpoint has an in-memory queue of up to `MAX_CACHED_EVENTS` events. A writer inserts them one at a time,
at most `RATE_LIMIT_EVENTS` within any `RATE_LIMIT_WINDOW`
(e.g. `20` per `10s` writes a burst of 20 immediately, then waits for the window to slide). GitHub gets `202` as soon as an event is queued.

- Queue full: `429`. GitHub does not retry automatically, so redeliver from the webhook's "Recent Deliveries".
- Database error while writing: the event is retried until written, not dropped.
- `SIGTERM` (`docker stop`): the proxy stops accepting deliveries and writes all queued events without delay before exiting.
  Only a hard kill or crash loses queued events.

## Responses to GitHub

| Case | Status |
|---|---|
| Queued for writing (duplicates are ignored when written) | 202 |
| Malformed headers or body | 400 |
| Bad or missing `X-Hub-Signature-256` | 401 |
| Unknown or terminated endpoint | 404 |
| Body over `MAX_BODY` | 413 |
| Not `application/json` | 415 |
| Endpoint's queue full (`MAX_CACHED_EVENTS`) | 429 (redeliver from GitHub) |
| Database unavailable (endpoint lookup), or shutting down | 503 (redeliver from GitHub) |

## Develop

```sh
cargo test
cargo clippy --all-targets -- -D warnings
docker build -t gh-webhook-proxy .
```

Images are built by GitHub Actions: `main` → `:latest` and `:sha-…`, tag `v1.2.3` → `:1.2.3` and `:1.2`.
