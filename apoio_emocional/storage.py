"""Armazenamento temporário em SQLite com descarte completo ao fim da sessão
e persistência leve de resumos anônimos em SQLite e JSON.

As mensagens são cifradas antes de serem gravadas no SQLite e mantidas
exclusivamente durante a sessão ativa. Ao encerrar o atendimento, todas as
mensagens e metadados da sessão são apagados, a chave efêmera é destruída,
e apenas um resumo anônimo (sem dados pessoais nem conteúdo de mensagens)
é registrado no banco leve (SQLite) e opcionalmente em snapshot JSON.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import SessionCipher
from .identity import AnonymousParticipant, SESSION_TOPICS, UserRole, normalize_topic, topic_label


E2EE_CIPHER_BACKEND = "e2ee-ecdh-p256-aes-gcm"


def _iso_utc(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class StoredMessage:
    """Mensagem retornada para uma sessão ativa (decifrada ou E2EE opaca)."""

    message_id: int
    session_id: str
    sender_id: str
    sender_alias: str
    sender_role: UserRole
    content: str
    risk_alert: bool
    created_at: float
    e2ee: bool = False


@dataclass(frozen=True)
class SessionRecord:
    """Metadados de uma sessão ativa entre Estudante e Ouvinte."""

    session_id: str
    student_id: str
    student_alias: str
    listener_id: str
    listener_alias: str
    created_at: float
    cipher_backend: str
    topic: str = "geral"
    student_public_key: str | None = None
    listener_public_key: str | None = None
    last_activity_at: float = 0.0


@dataclass(frozen=True)
class SessionSummary:
    """Resumo anônimo gravado ao encerrar uma sessão (sem PII nem mensagens)."""

    summary_id: str
    started_at: float
    ended_at: float
    duration_seconds: float
    message_count: int
    purged_messages: int
    risk_alert_triggered: bool
    cipher_backend: str
    topic: str = "geral"
    ended_reason: str = "normal"

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo anônimo para dicionário compatível com JSON."""
        return {
            "summary_id": self.summary_id,
            "started_at": self.started_at,
            "started_at_iso": _iso_utc(self.started_at),
            "ended_at": self.ended_at,
            "ended_at_iso": _iso_utc(self.ended_at),
            "duration_seconds": self.duration_seconds,
            "message_count": self.message_count,
            "purged_messages": self.purged_messages,
            "risk_alert_triggered": self.risk_alert_triggered,
            "cipher_backend": self.cipher_backend,
            "topic": self.topic,
            "topic_label": topic_label(self.topic),
            "ended_reason": self.ended_reason,
        }


def _connect_sqlite(path_value: str) -> sqlite3.Connection:
    if path_value != ":memory:":
        Path(path_value).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_value, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


class EphemeralStorage:
    """Gerencia sessões ativas e persistência leve de resumos ao encerrar."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        archive_db_path: str | Path | None = None,
        json_archive_dir: str | Path | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._archive_db_path = str(archive_db_path) if archive_db_path is not None else None
        self._json_archive_dir = Path(json_archive_dir) if json_archive_dir is not None else None
        self._lock = threading.RLock()
        self._conn = _connect_sqlite(self._db_path)
        if self._archive_db_path is not None and self._archive_db_path != self._db_path:
            self._archive_conn = _connect_sqlite(self._archive_db_path)
        else:
            self._archive_conn = self._conn
        self._ciphers: dict[str, SessionCipher] = {}
        self._last_summary: SessionSummary | None = None
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    student_id TEXT NOT NULL,
                    student_alias TEXT NOT NULL,
                    listener_id TEXT NOT NULL,
                    listener_alias TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    cipher_backend TEXT NOT NULL,
                    topic TEXT NOT NULL DEFAULT 'geral',
                    student_public_key TEXT,
                    listener_public_key TEXT,
                    last_activity_at REAL NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    sender_alias TEXT NOT NULL,
                    sender_role TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    risk_alert INTEGER NOT NULL DEFAULT 0,
                    e2ee INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                """
            )
            self._ensure_column(self._conn, "sessions", "topic", "TEXT NOT NULL DEFAULT 'geral'")
            self._ensure_column(self._conn, "sessions", "student_public_key", "TEXT")
            self._ensure_column(self._conn, "sessions", "listener_public_key", "TEXT")
            self._ensure_column(self._conn, "sessions", "last_activity_at", "REAL NOT NULL DEFAULT 0")
            self._ensure_column(self._conn, "messages", "e2ee", "INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

            self._archive_conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS session_summaries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    summary_id TEXT UNIQUE NOT NULL,
                    started_at REAL NOT NULL,
                    ended_at REAL NOT NULL,
                    duration_seconds REAL NOT NULL,
                    message_count INTEGER NOT NULL,
                    purged_messages INTEGER NOT NULL,
                    risk_alert_triggered INTEGER NOT NULL DEFAULT 0,
                    cipher_backend TEXT NOT NULL,
                    topic TEXT NOT NULL DEFAULT 'geral',
                    ended_reason TEXT NOT NULL DEFAULT 'normal'
                );

                CREATE TABLE IF NOT EXISTS anonymous_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    helped INTEGER NOT NULL,
                    created_at REAL NOT NULL DEFAULT 0
                );
                """
            )
            self._ensure_column(
                self._archive_conn,
                "session_summaries",
                "topic",
                "TEXT NOT NULL DEFAULT 'geral'",
            )
            self._ensure_column(
                self._archive_conn,
                "session_summaries",
                "ended_reason",
                "TEXT NOT NULL DEFAULT 'normal'",
            )
            self._archive_conn.commit()

    @staticmethod
    def _ensure_column(
        conn: sqlite3.Connection,
        table: str,
        column: str,
        definition: str,
    ) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def create_session(
        self,
        session_id: str,
        student: AnonymousParticipant,
        listener: AnonymousParticipant,
        topic: str = "geral",
        student_public_key: str | None = None,
        listener_public_key: str | None = None,
    ) -> SessionRecord:
        """Cria uma sessão ativa com E2EE (ECDH) ou cifra efêmera no servidor."""
        created_at = time.time()
        safe_topic = normalize_topic(topic)
        use_e2ee = bool(student_public_key and listener_public_key)
        cipher: SessionCipher | None = None if use_e2ee else SessionCipher()
        backend_name = E2EE_CIPHER_BACKEND if use_e2ee else cipher.backend_name  # type: ignore[union-attr]
        with self._lock:
            if cipher is not None:
                self._ciphers[session_id] = cipher
            self._conn.execute(
                """
                INSERT INTO sessions (
                    session_id, student_id, student_alias,
                    listener_id, listener_alias, created_at, cipher_backend,
                    topic, student_public_key, listener_public_key, last_activity_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    student.user_id,
                    student.alias,
                    listener.user_id,
                    listener.alias,
                    created_at,
                    backend_name,
                    safe_topic,
                    student_public_key,
                    listener_public_key,
                    created_at,
                ),
            )
            self._conn.commit()
        return SessionRecord(
            session_id=session_id,
            student_id=student.user_id,
            student_alias=student.alias,
            listener_id=listener.user_id,
            listener_alias=listener.alias,
            created_at=created_at,
            cipher_backend=backend_name,
            topic=safe_topic,
            student_public_key=student_public_key,
            listener_public_key=listener_public_key,
            last_activity_at=created_at,
        )

    def get_session(self, session_id: str) -> SessionRecord | None:
        """Obtém uma sessão ativa pelo ID, ou None se já encerrada."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            keys = set(row.keys())
            return SessionRecord(
                session_id=row["session_id"],
                student_id=row["student_id"],
                student_alias=row["student_alias"],
                listener_id=row["listener_id"],
                listener_alias=row["listener_alias"],
                created_at=row["created_at"],
                cipher_backend=row["cipher_backend"],
                topic=normalize_topic(row["topic"]) if "topic" in keys else "geral",
                student_public_key=row["student_public_key"] if "student_public_key" in keys else None,
                listener_public_key=row["listener_public_key"] if "listener_public_key" in keys else None,
                last_activity_at=float(row["last_activity_at"]) if "last_activity_at" in keys else row["created_at"],
            )

    def touch_session(self, session_id: str) -> None:
        """Atualiza o timestamp de atividade da sessão para controle de expiração."""
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET last_activity_at = ? WHERE session_id = ?",
                (time.time(), session_id),
            )
            self._conn.commit()

    def save_message(
        self,
        session_id: str,
        sender: AnonymousParticipant,
        plaintext: str,
        risk_alert: bool = False,
        e2ee: bool = False,
    ) -> StoredMessage:
        """Armazena temporariamente uma mensagem cifrada (E2EE do cliente ou cifra do servidor)."""
        with self._lock:
            session = self.get_session(session_id)
            if session is None:
                raise KeyError("Sessão inexistente ou já encerrada.")
            if e2ee:
                if session.cipher_backend != E2EE_CIPHER_BACKEND:
                    raise ValueError("Esta sessão não está configurada para E2EE.")
                ciphertext = plaintext
            else:
                cipher = self._ciphers.get(session_id)
                if cipher is None:
                    raise KeyError("Sessão inexistente ou já encerrada.")
                ciphertext = cipher.encrypt(plaintext)
            created_at = time.time()
            cursor = self._conn.execute(
                """
                INSERT INTO messages (
                    session_id, sender_id, sender_alias, sender_role,
                    ciphertext, risk_alert, e2ee, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    sender.user_id,
                    sender.alias,
                    sender.role.value,
                    ciphertext,
                    1 if risk_alert else 0,
                    1 if e2ee else 0,
                    created_at,
                ),
            )
            self._conn.execute(
                "UPDATE sessions SET last_activity_at = ? WHERE session_id = ?",
                (created_at, session_id),
            )
            self._conn.commit()
            message_id = int(cursor.lastrowid)
        return StoredMessage(
            message_id=message_id,
            session_id=session_id,
            sender_id=sender.user_id,
            sender_alias=sender.alias,
            sender_role=sender.role,
            content=plaintext,
            risk_alert=risk_alert,
            created_at=created_at,
            e2ee=e2ee,
        )

    def get_messages(self, session_id: str, after_id: int = 0) -> list[StoredMessage]:
        """Recupera mensagens de uma sessão ativa (decifra apenas quando não é E2EE)."""
        with self._lock:
            session = self.get_session(session_id)
            if session is None:
                return []
            cipher = self._ciphers.get(session_id)
            if session.cipher_backend != E2EE_CIPHER_BACKEND and cipher is None:
                return []
            rows = self._conn.execute(
                """
                SELECT id, session_id, sender_id, sender_alias, sender_role,
                       ciphertext, risk_alert, e2ee, created_at
                FROM messages
                WHERE session_id = ? AND id > ?
                ORDER BY id ASC
                """,
                (session_id, after_id),
            ).fetchall()
            result: list[StoredMessage] = []
            for row in rows:
                is_e2ee = bool(row["e2ee"])
                if is_e2ee:
                    content = str(row["ciphertext"])
                else:
                    assert cipher is not None
                    content = cipher.decrypt(row["ciphertext"])
                result.append(
                    StoredMessage(
                        message_id=row["id"],
                        session_id=row["session_id"],
                        sender_id=row["sender_id"],
                        sender_alias=row["sender_alias"],
                        sender_role=UserRole(row["sender_role"]),
                        content=content,
                        risk_alert=bool(row["risk_alert"]),
                        created_at=row["created_at"],
                        e2ee=is_e2ee,
                    )
                )
            return result

    @staticmethod
    def _summary_id_for_session(session_id: str) -> str:
        return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]

    def _write_json_snapshot(self, summary: SessionSummary) -> Path | None:
        if self._json_archive_dir is None:
            return None
        self._json_archive_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.fromtimestamp(summary.ended_at, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = self._json_archive_dir / f"session_{stamp}_{summary.summary_id}.json"
        tmp_target = self._json_archive_dir / f".tmp_{stamp}_{summary.summary_id}.json"
        payload = {
            "schema_version": 1,
            "privacy_note": "Resumo estritamente anonimo; sem PII e sem conteudo de mensagens.",
            "session": summary.to_dict(),
        }
        tmp_target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp_target.replace(target)
        return target

    def end_session(self, session_id: str, reason: str = "normal") -> int:
        """Apaga o histórico da conversa, destrói a chave e grava resumo anônimo."""
        safe_reason = reason if reason in ("normal", "reported", "expired_inactivity") else "normal"
        with self._lock:
            session_row = self._conn.execute(
                "SELECT created_at, cipher_backend, topic FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            stats_row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS msg_count,
                    COALESCE(MAX(risk_alert), 0) AS had_risk
                FROM messages
                WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()

            deleted_msgs = self._conn.execute(
                "DELETE FROM messages WHERE session_id = ?",
                (session_id,),
            ).rowcount
            self._conn.execute(
                "DELETE FROM sessions WHERE session_id = ?",
                (session_id,),
            )
            self._conn.commit()
            cipher = self._ciphers.pop(session_id, None)
            if cipher is not None:
                cipher.destroy()
            if self._db_path != ":memory:":
                self._conn.execute("VACUUM")

            purged_count = max(deleted_msgs, 0)
            if session_row is not None:
                ended_at = time.time()
                started_at = float(session_row["created_at"])
                msg_count = int(stats_row["msg_count"]) if stats_row is not None else purged_count
                had_risk = bool(stats_row["had_risk"]) if stats_row is not None else False
                session_topic = (
                    normalize_topic(session_row["topic"])
                    if "topic" in session_row.keys()
                    else "geral"
                )
                summary = SessionSummary(
                    summary_id=self._summary_id_for_session(session_id),
                    started_at=started_at,
                    ended_at=ended_at,
                    duration_seconds=round(max(0.0, ended_at - started_at), 3),
                    message_count=msg_count,
                    purged_messages=purged_count,
                    risk_alert_triggered=had_risk,
                    cipher_backend=str(session_row["cipher_backend"]),
                    topic=session_topic,
                    ended_reason=safe_reason,
                )
                self._archive_conn.execute(
                    """
                    INSERT OR REPLACE INTO session_summaries (
                        summary_id, started_at, ended_at, duration_seconds,
                        message_count, purged_messages, risk_alert_triggered,
                        cipher_backend, topic, ended_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        summary.summary_id,
                        summary.started_at,
                        summary.ended_at,
                        summary.duration_seconds,
                        summary.message_count,
                        summary.purged_messages,
                        1 if summary.risk_alert_triggered else 0,
                        summary.cipher_backend,
                        summary.topic,
                        summary.ended_reason,
                    ),
                )
                self._archive_conn.commit()
                self._last_summary = summary
                self._write_json_snapshot(summary)

            return purged_count

    def purge_expired_sessions(self, inactivity_seconds: float = 1800.0) -> list[str]:
        """Encerra e limpa sessões abandonadas sem atividade dentro do limite."""
        cutoff = time.time() - max(0.01, float(inactivity_seconds))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT session_id FROM sessions
                WHERE (CASE WHEN last_activity_at > 0 THEN last_activity_at ELSE created_at END) < ?
                """,
                (cutoff,),
            ).fetchall()
            expired_ids = [str(row["session_id"]) for row in rows]
            for sid in expired_ids:
                self.end_session(sid, reason="expired_inactivity")
            return expired_ids

    def get_summary_for_session(self, session_id: str) -> SessionSummary | None:
        """Retorna o resumo anônimo gravado para um session_id encerrado."""
        summary_id = self._summary_id_for_session(session_id)
        with self._lock:
            row = self._archive_conn.execute(
                "SELECT * FROM session_summaries WHERE summary_id = ?",
                (summary_id,),
            ).fetchone()
            if row is None:
                return None
            return self._row_to_summary(row)

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> SessionSummary:
        keys = set(row.keys())
        return SessionSummary(
            summary_id=str(row["summary_id"]),
            started_at=float(row["started_at"]),
            ended_at=float(row["ended_at"]),
            duration_seconds=float(row["duration_seconds"]),
            message_count=int(row["message_count"]),
            purged_messages=int(row["purged_messages"]),
            risk_alert_triggered=bool(row["risk_alert_triggered"]),
            cipher_backend=str(row["cipher_backend"]),
            topic=normalize_topic(row["topic"]) if "topic" in keys else "geral",
            ended_reason=str(row["ended_reason"]) if "ended_reason" in keys else "normal",
        )

    def get_session_summaries(self, limit: int = 100) -> list[SessionSummary]:
        """Lista os resumos anônimos de sessões encerradas (mais recentes primeiro)."""
        safe_limit = max(1, min(int(limit), 1000))
        with self._lock:
            rows = self._archive_conn.execute(
                """
                SELECT * FROM session_summaries
                ORDER BY ended_at DESC, id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [self._row_to_summary(row) for row in rows]

    def get_archive_stats(self) -> dict[str, Any]:
        """Retorna estatísticas agregadas e anônimas de sessões encerradas."""
        with self._lock:
            row = self._archive_conn.execute(
                """
                SELECT
                    COUNT(*) AS total_sessions,
                    COALESCE(SUM(message_count), 0) AS total_messages_exchanged,
                    COALESCE(SUM(purged_messages), 0) AS total_messages_purged,
                    COALESCE(SUM(risk_alert_triggered), 0) AS total_risk_alerts,
                    COALESCE(SUM(CASE WHEN ended_reason = 'reported' THEN 1 ELSE 0 END), 0) AS total_reports,
                    COALESCE(SUM(CASE WHEN ended_reason = 'expired_inactivity' THEN 1 ELSE 0 END), 0) AS total_expired,
                    COALESCE(AVG(duration_seconds), 0.0) AS avg_duration_seconds
                FROM session_summaries
                """
            ).fetchone()
            topic_rows = self._archive_conn.execute(
                """
                SELECT topic, COUNT(*) AS total
                FROM session_summaries
                GROUP BY topic
                """
            ).fetchall()
            topic_counts = {key: 0 for key in SESSION_TOPICS}
            for t_row in topic_rows:
                t_key = normalize_topic(t_row["topic"])
                topic_counts[t_key] = topic_counts.get(t_key, 0) + int(t_row["total"])

            total_sessions = int(row["total_sessions"]) if row else 0
            return {
                "total_sessions": total_sessions,
                "total_messages_exchanged": int(row["total_messages_exchanged"]) if row else 0,
                "total_messages_purged": int(row["total_messages_purged"]) if row else 0,
                "total_risk_alerts": int(row["total_risk_alerts"]) if row else 0,
                "total_reports": int(row["total_reports"]) if row else 0,
                "total_expired": int(row["total_expired"]) if row else 0,
                "avg_duration_seconds": round(float(row["avg_duration_seconds"]), 2) if row else 0.0,
                "topics_breakdown": [
                    {"topic": key, "label": topic_label(key), "count": topic_counts.get(key, 0)}
                    for key in SESSION_TOPICS
                ],
            }

    def export_archive_payload(self, limit: int = 200) -> dict[str, Any]:
        """Monta payload JSON leve com resumos anônimos e avaliações."""
        with self._lock:
            summaries = self.get_session_summaries(limit=limit)
            return {
                "exported_at": _iso_utc(time.time()),
                "privacy_note": "Exportacao anonima: nenhum dado pessoal ou mensagem e armazenado.",
                "stats": self.get_archive_stats(),
                "feedback": self.get_feedback_summary(),
                "sessions": [item.to_dict() for item in summaries],
            }

    def count_raw_messages(self, session_id: str | None = None) -> int:
        """Conta registros brutos de mensagens (útil para auditoria/testes)."""
        with self._lock:
            if session_id is None:
                row = self._conn.execute("SELECT COUNT(*) AS total FROM messages").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS total FROM messages WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
            return int(row["total"]) if row is not None else 0

    def fetch_raw_ciphertexts(self, session_id: str) -> list[str]:
        """Retorna os textos cifrados armazenados no SQLite (para auditoria/testes)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT ciphertext FROM messages WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
            return [str(row["ciphertext"]) for row in rows]

    def record_anonymous_feedback(self, helped: bool) -> dict[str, int]:
        """Registra avaliação anônima sem vínculo com usuário, sessão ou mensagens."""
        with self._lock:
            self._archive_conn.execute(
                "INSERT INTO anonymous_feedback (helped, created_at) VALUES (?, ?)",
                (1 if helped else 0, time.time()),
            )
            self._archive_conn.commit()
            return self.get_feedback_summary()

    def get_feedback_summary(self) -> dict[str, int]:
        """Retorna totalizadores anônimos das avaliações recebidas."""
        with self._lock:
            row = self._archive_conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(helped), 0) AS helped_yes
                FROM anonymous_feedback
                """
            ).fetchone()
            total = int(row["total"]) if row else 0
            yes = int(row["helped_yes"]) if row else 0
            return {
                "total": total,
                "helped_yes": yes,
                "helped_no": total - yes,
            }

    def close(self) -> None:
        """Destrói todas as chaves ativas e fecha as conexões SQLite."""
        with self._lock:
            for cipher in self._ciphers.values():
                cipher.destroy()
            self._ciphers.clear()
            self._conn.execute("DELETE FROM messages")
            self._conn.execute("DELETE FROM sessions")
            self._conn.commit()
            self._conn.close()
            if self._archive_conn is not self._conn:
                self._archive_conn.close()
