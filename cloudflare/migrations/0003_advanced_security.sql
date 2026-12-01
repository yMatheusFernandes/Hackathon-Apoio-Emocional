-- Adiciona suporte a troca de chaves E2EE (ECDH), expiração por inatividade,
-- indicador de digitação, motivo de encerramento e rate limiting anti-spam.

ALTER TABLE participants ADD COLUMN public_key TEXT;

ALTER TABLE sessions ADD COLUMN student_public_key TEXT;
ALTER TABLE sessions ADD COLUMN listener_public_key TEXT;
ALTER TABLE sessions ADD COLUMN last_activity_at REAL NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN student_typing_until REAL NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN listener_typing_until REAL NOT NULL DEFAULT 0;

ALTER TABLE messages ADD COLUMN e2ee INTEGER NOT NULL DEFAULT 0;

ALTER TABLE session_summaries ADD COLUMN ended_reason TEXT NOT NULL DEFAULT 'normal';

CREATE TABLE IF NOT EXISTS rate_limits (
    actor_key TEXT PRIMARY KEY,
    window_start REAL NOT NULL,
    request_count INTEGER NOT NULL
);
