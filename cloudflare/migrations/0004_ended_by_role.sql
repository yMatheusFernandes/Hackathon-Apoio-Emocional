-- Registra papel efêmero que encerrou a sessão apenas na tabela transitória participants
-- (nunca em session_summaries), permitindo avisar o outro participante quem fechou o chat.

ALTER TABLE participants ADD COLUMN ended_by_role TEXT;
ALTER TABLE participants ADD COLUMN ended_reason TEXT;
