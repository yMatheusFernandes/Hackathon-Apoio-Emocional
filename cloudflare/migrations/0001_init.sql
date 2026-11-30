-- Schema inicial para Cloudflare D1 (SQLite serverless na borda)

CREATE TABLE IF NOT EXISTS participants (
    user_id TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('estudante', 'ouvinte')),
    status TEXT NOT NULL CHECK (status IN ('waiting', 'paired', 'ended')),
    session_id TEXT,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_participants_queue
    ON participants (role, status, created_at);

CREATE INDEX IF NOT EXISTS idx_participants_session
    ON participants (session_id);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    student_id TEXT NOT NULL,
    student_alias TEXT NOT NULL,
    listener_id TEXT NOT NULL,
    listener_alias TEXT NOT NULL,
    session_key TEXT NOT NULL,
    cipher_backend TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_alias TEXT NOT NULL,
    sender_role TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    risk_alert INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session_id
    ON messages (session_id, id);

CREATE TABLE IF NOT EXISTS session_summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    summary_id TEXT UNIQUE NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL NOT NULL,
    duration_seconds REAL NOT NULL,
    message_count INTEGER NOT NULL,
    purged_messages INTEGER NOT NULL,
    risk_alert_triggered INTEGER NOT NULL DEFAULT 0,
    cipher_backend TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_summaries_ended
    ON session_summaries (ended_at DESC);

CREATE TABLE IF NOT EXISTS anonymous_feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    helped INTEGER NOT NULL CHECK (helped IN (0, 1)),
    created_at REAL NOT NULL
);
