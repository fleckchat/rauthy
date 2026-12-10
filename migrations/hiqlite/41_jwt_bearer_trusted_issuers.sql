CREATE TABLE jwt_bearer_issuers
(
    id                TEXT    NOT NULL PRIMARY KEY,
    issuer            TEXT    NOT NULL UNIQUE,
    enabled           INTEGER NOT NULL DEFAULT 1,
    jwks_uri          TEXT,
    jwks              TEXT,
    allowed_algs      TEXT    NOT NULL,
    allowed_clients   TEXT    NOT NULL,
    allowed_scopes    TEXT    NOT NULL,
    subject_mode      TEXT    NOT NULL,
    subject_attribute TEXT,
    allow_any_subject INTEGER NOT NULL DEFAULT 0,
    require_jti       INTEGER NOT NULL DEFAULT 1,
    max_lifetime      INTEGER NOT NULL DEFAULT 300,
    leeway            INTEGER NOT NULL DEFAULT 60,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
) STRICT;

-- Replay guard for RFC 7523 assertions. The primary key is the atomic part: an
-- `INSERT` that loses the race violates it, which is how a replay is detected
-- across all nodes instead of in one process.
CREATE TABLE jwt_bearer_replay
(
    issuer_id TEXT    NOT NULL,
    jti       TEXT    NOT NULL,
    exp       INTEGER NOT NULL,
    PRIMARY KEY (issuer_id, jti)
) STRICT;

CREATE INDEX idx_jwt_bearer_replay_exp ON jwt_bearer_replay (exp);
