"""Arquivo estatístico anônimo das sessões encerradas.

Depois que a conversa é apagada, só fica um resumo **sem** texto, **sem**
token e **sem** apelido. Para dificultar a reidentificação por horário
(por exemplo, "quem estava no intervalo das 10h12"), o início é arredondado
para a hora cheia e a duração para minutos.
"""

from __future__ import annotations

import json
import math
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .identity import SESSION_TOPICS, normalize_topic, topic_label
from .storage import PurgeReport, connect_sqlite

_SCHEMA = """
CREATE TABLE IF NOT EXISTS session_summaries (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    summary_id            TEXT UNIQUE NOT NULL,
    started_hour          TEXT NOT NULL,
    duration_minutes      INTEGER NOT NULL,
    message_count         INTEGER NOT NULL,
    risk_alert_triggered  INTEGER NOT NULL,
    attention_signal      INTEGER NOT NULL,
    cipher_backend        TEXT NOT NULL,
    topic                 TEXT NOT NULL,
    ended_reason          TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anonymous_feedback (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    helped   INTEGER NOT NULL
);
"""


def _hour_bucket(timestamp: float) -> str:
    moment = datetime.fromtimestamp(timestamp, tz=timezone.utc).replace(minute=0, second=0)
    return moment.strftime("%Y-%m-%dT%H:00Z")


@dataclass(frozen=True)
class SessionSummary:
    """Resumo anônimo de uma sessão encerrada."""

    summary_id: str
    started_hour: str
    duration_minutes: int
    message_count: int
    risk_alert_triggered: bool
    attention_signal: bool
    cipher_backend: str
    topic: str
    ended_reason: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["topic_label"] = topic_label(self.topic)
        return data


class AnonymousArchive:
    """Banco leve (SQLite) + snapshots JSON apenas com dados agregados."""

    def __init__(self, db_path: str | Path = ":memory:", json_dir: str | Path | None = None) -> None:
        self._lock = threading.RLock()
        self._conn = connect_sqlite(db_path)
        self._conn.executescript(_SCHEMA)
        self._json_dir = Path(json_dir) if json_dir is not None else None

    def record_session(self, report: PurgeReport, ended_reason: str) -> SessionSummary:
        """Grava o resumo de uma sessão recém-apagada."""
        elapsed = max(0.0, time.time() - report.session.created_at)
        summary = SessionSummary(
            summary_id=uuid.uuid4().hex[:16],          # aleatório: não liga à sessão original
            started_hour=_hour_bucket(report.session.created_at),
            duration_minutes=math.ceil(elapsed / 60) if elapsed else 0,
            message_count=report.purged_messages,
            risk_alert_triggered=report.max_risk_level >= 2,
            attention_signal=report.max_risk_level >= 1,
            cipher_backend=report.session.cipher_backend,
            topic=normalize_topic(report.session.topic),
            ended_reason=ended_reason,
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO session_summaries (
                    summary_id, started_hour, duration_minutes, message_count,
                    risk_alert_triggered, attention_signal, cipher_backend, topic, ended_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.summary_id, summary.started_hour, summary.duration_minutes,
                    summary.message_count, int(summary.risk_alert_triggered),
                    int(summary.attention_signal), summary.cipher_backend, summary.topic,
                    summary.ended_reason,
                ),
            )
            self._conn.commit()
        self._write_json_snapshot(summary)
        return summary

    def _write_json_snapshot(self, summary: SessionSummary) -> None:
        if self._json_dir is None:
            return
        self._json_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 2,
            "privacy_note": "Resumo anonimo: sem dados pessoais, sem identificadores e sem mensagens.",
            "session": summary.to_dict(),
        }
        target = self._json_dir / f"session_{summary.summary_id}.json"
        temporary = target.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(target)

    def list_summaries(self, limit: int = 100) -> list[SessionSummary]:
        safe_limit = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM session_summaries ORDER BY id DESC LIMIT ?", (safe_limit,)
            ).fetchall()
        return [
            SessionSummary(
                summary_id=row["summary_id"],
                started_hour=row["started_hour"],
                duration_minutes=row["duration_minutes"],
                message_count=row["message_count"],
                risk_alert_triggered=bool(row["risk_alert_triggered"]),
                attention_signal=bool(row["attention_signal"]),
                cipher_backend=row["cipher_backend"],
                topic=row["topic"],
                ended_reason=row["ended_reason"],
            )
            for row in rows
        ]

    def stats(self) -> dict[str, Any]:
        """Estatísticas agregadas para o painel de métricas."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS total_sessions,
                       COALESCE(SUM(message_count), 0) AS total_messages,
                       COALESCE(SUM(risk_alert_triggered), 0) AS total_risk_alerts,
                       COALESCE(SUM(attention_signal), 0) AS total_attention,
                       COALESCE(SUM(ended_reason = 'reported'), 0) AS total_reports,
                       COALESCE(SUM(ended_reason = 'expired_inactivity'), 0) AS total_expired,
                       COALESCE(AVG(duration_minutes), 0) AS avg_duration_minutes
                FROM session_summaries
                """
            ).fetchone()
            topic_rows = self._conn.execute(
                "SELECT topic, COUNT(*) AS total FROM session_summaries GROUP BY topic"
            ).fetchall()
        topic_counts = {key: 0 for key in SESSION_TOPICS}
        for topic_row in topic_rows:
            key = normalize_topic(topic_row["topic"])
            topic_counts[key] += int(topic_row["total"])
        return {
            "total_sessions": int(row["total_sessions"]),
            "total_messages_purged": int(row["total_messages"]),
            "total_risk_alerts": int(row["total_risk_alerts"]),
            "total_attention_signals": int(row["total_attention"]),
            "total_reports": int(row["total_reports"]),
            "total_expired": int(row["total_expired"]),
            "avg_duration_minutes": round(float(row["avg_duration_minutes"]), 1),
            "topics_breakdown": [
                {"topic": key, "label": topic_label(key), "count": count}
                for key, count in topic_counts.items()
            ],
        }

    def record_feedback(self, helped: bool) -> dict[str, int]:
        """Registra "Esta conversa ajudou?" sem vínculo com sessão ou pessoa."""
        with self._lock:
            self._conn.execute("INSERT INTO anonymous_feedback (helped) VALUES (?)", (int(helped),))
            self._conn.commit()
        return self.feedback_summary()

    def feedback_summary(self) -> dict[str, int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(SUM(helped), 0) AS yes FROM anonymous_feedback"
            ).fetchone()
        total, yes = int(row["total"]), int(row["yes"])
        return {"total": total, "helped_yes": yes, "helped_no": total - yes}

    def export_payload(self, limit: int = 200) -> dict[str, Any]:
        return {
            "exported_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "privacy_note": "Exportacao anonima: nenhum dado pessoal, identificador ou mensagem.",
            "stats": self.stats(),
            "feedback": self.feedback_summary(),
            "sessions": [summary.to_dict() for summary in self.list_summaries(limit)],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
