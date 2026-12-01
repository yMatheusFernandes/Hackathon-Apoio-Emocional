-- Adiciona coluna de categoria/tema fixo (sem texto livre) para enriquecer estatísticas anônimas

ALTER TABLE participants ADD COLUMN topic TEXT NOT NULL DEFAULT 'geral';
ALTER TABLE sessions ADD COLUMN topic TEXT NOT NULL DEFAULT 'geral';
ALTER TABLE session_summaries ADD COLUMN topic TEXT NOT NULL DEFAULT 'geral';
