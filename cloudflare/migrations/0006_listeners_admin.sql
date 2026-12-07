-- Painel administrativo da psicóloga: cadastro de ouvintes, códigos e permissões

CREATE TABLE IF NOT EXISTS listeners (
    listener_id            TEXT PRIMARY KEY,
    name                   TEXT NOT NULL,
    access_code            TEXT UNIQUE NOT NULL,
    public_name            INTEGER NOT NULL DEFAULT 0,
    censor_phone           INTEGER NOT NULL DEFAULT 1,
    allow_contact_request  INTEGER NOT NULL DEFAULT 0,
    active                 INTEGER NOT NULL DEFAULT 1,
    created_at             REAL NOT NULL,
    updated_at             REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash  TEXT PRIMARY KEY,
    expires_at  REAL NOT NULL
);

ALTER TABLE participants ADD COLUMN listener_permissions TEXT;
