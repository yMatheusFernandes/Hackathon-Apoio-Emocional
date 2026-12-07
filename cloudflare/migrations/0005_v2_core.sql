-- Atualiza o schema D1 para a v2 do EntreNos:
-- - fila FIFO com prioridade declarada (urgency) e heartbeat (last_seen)
-- - retencao curta de encerramento e token de avaliacao de uso unico
-- - niveis de risco (0, 1, 2) nas mensagens e sinais de atencao no resumo

ALTER TABLE participants ADD COLUMN urgency INTEGER NOT NULL DEFAULT 1;
ALTER TABLE participants ADD COLUMN last_seen REAL NOT NULL DEFAULT 0;
ALTER TABLE participants ADD COLUMN feedback_token TEXT;
ALTER TABLE participants ADD COLUMN forget_at REAL;

CREATE INDEX IF NOT EXISTS idx_participants_priority_queue
    ON participants (role, status, urgency, created_at);

ALTER TABLE messages ADD COLUMN risk_level INTEGER NOT NULL DEFAULT 0;

ALTER TABLE session_summaries ADD COLUMN attention_signal INTEGER NOT NULL DEFAULT 0;
ALTER TABLE session_summaries ADD COLUMN duration_minutes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE session_summaries ADD COLUMN started_hour TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS feedback_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at REAL NOT NULL
);
