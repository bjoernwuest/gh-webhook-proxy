-- Tables live in schema public (the app pins search_path to public).
CREATE TABLE endpoints (
  identifier UUID        PRIMARY KEY DEFAULT uuidv7(),
  repo       TEXT        NOT NULL,
  secret     TEXT        NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX endpoints_repo_ci ON endpoints (lower(repo));

CREATE TABLE events (
  identifier  UUID        PRIMARY KEY DEFAULT uuidv7(),
  repo        TEXT        NOT NULL,
  event       TEXT        NOT NULL,
  delivery_id UUID        NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  consumed_at TIMESTAMPTZ DEFAULT NULL,
  payload     JSONB       NOT NULL,
  UNIQUE (repo, delivery_id)
);
CREATE INDEX events_unconsumed ON events (repo, received_at) WHERE consumed_at IS NULL;
CREATE INDEX events_received_at ON events (received_at);
