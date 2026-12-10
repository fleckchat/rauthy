CREATE TABLE jwt_bearer_issuers
(
    id                VARCHAR(36)  NOT NULL PRIMARY KEY,
    issuer            VARCHAR(256) NOT NULL UNIQUE,
    enabled           BOOLEAN      NOT NULL DEFAULT TRUE,
    jwks_uri          VARCHAR(256),
    jwks              TEXT,
    allowed_algs      TEXT         NOT NULL,
    allowed_clients   TEXT         NOT NULL,
    allowed_scopes    TEXT         NOT NULL,
    subject_mode      VARCHAR(32)  NOT NULL,
    subject_attribute VARCHAR(128),
    allow_any_subject BOOLEAN      NOT NULL DEFAULT FALSE,
    require_jti       BOOLEAN      NOT NULL DEFAULT TRUE,
    max_lifetime      INTEGER      NOT NULL DEFAULT 300,
    leeway            INTEGER      NOT NULL DEFAULT 60,
    created_at        BIGINT       NOT NULL,
    updated_at        BIGINT       NOT NULL
);

-- Replay guard for RFC 7523 assertions. The primary key is the atomic part: an
-- `INSERT` that loses the race violates it, which is how a replay is detected
-- across all nodes instead of in one process.
CREATE TABLE jwt_bearer_replay
(
    issuer_id VARCHAR(36)  NOT NULL,
    jti       VARCHAR(256) NOT NULL,
    exp       BIGINT       NOT NULL,
    PRIMARY KEY (issuer_id, jti)
);

CREATE INDEX idx_jwt_bearer_replay_exp ON jwt_bearer_replay (exp);
