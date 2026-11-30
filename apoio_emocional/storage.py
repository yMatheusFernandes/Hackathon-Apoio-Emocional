"""Armazenamento temporário em SQLite com descarte completo ao fim da sessão.

As mensagens são cifradas antes de serem gravadas no SQLite e mantidas
exclusivamente durante a sessão ativa. Ao encerrar o atendimento, todas as
mensagens e metadados da sessão são apagados e a chave efêmera é destruída.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .crypto import SessionCipher
from .identity import AnonymousParticipant, UserRole


@dataclass(frozen=True)
class StoredMessage:
    """Mensagem decifrada retornada para uma sessão ativa."""

    message_id: int
    session_id: str
    sender_id: str
    sender_alias: str
    sender_role: UserRole
    content: str
    risk_alert: bool
    created_at: float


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


class EphemeralStorage:
    """Gerencia sessões ativas e mensagens temporárias em SQLite."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._ciphers: dict[str, SessionCipher] = {}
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
                    cipher_backend TEXT NOT NULL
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

                CREATE TABLE IF NOT EXISTS anonymous_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    helped INTEGER NOT NULL
                );
                """
            )
            self._conn.commit()

    def create_session(
        self,
        session_id: str,
        student: AnonymousParticipant,
        listener: AnonymousParticipant,
    ) -> SessionRecord:
        """Cria uma sessão ativa e gera sua chave criptográfica efêmera."""
        created_at = time.time()
        cipher = SessionCipher()
        with self._lock:
            self._ciphers[session_id] = cipher
            self._conn.execute(
                """
                INSERT INTO sessions (
                    session_id, student_id, student_alias,
                    listener_id, listener_alias, created_at, cipher_backend
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    student.user_id,
                    student.alias,
                    listener.user_id,
                    listener.alias,
                    created_at,
                    cipher.backend_name,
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
            cipher_backend=cipher.backend_name,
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
            return SessionRecord(
                session_id=row["session_id"],
                student_id=row["student_id"],
                student_alias=row["student_alias"],
                listener_id=row["listener_id"],
                listener_alias=row["listener_alias"],
                created_at=row["created_at"],
                cipher_backend=row["cipher_backend"],
            )

    def save_message(
        self,
        session_id: str,
        sender: AnonymousParticipant,
        plaintext: str,
        risk_alert: bool = False,
    ) -> StoredMessage:
        """Cifra e armazena temporariamente uma mensagem da sessão ativa."""
        with self._lock:
            cipher = self._ciphers.get(session_id)
            if cipher is None:
                raise KeyError("Sessão inexistente ou já encerrada.")
            ciphertext = cipher.encrypt(plaintext)
            created_at = time.time()
            cursor = self._conn.execute(
                """
                INSERT INTO messages (
                    session_id, sender_id, sender_alias, sender_role,
                    ciphertext, risk_alert, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    sender.user_id,
                    sender.alias,
                    sender.role.value,
                    ciphertext,
                    1 if risk_alert else 0,
                    created_at,
                ),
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
        )

    def get_messages(self, session_id: str, after_id: int = 0) -> list[StoredMessage]:
        """Recupera e decifra mensagens de uma sessão ativa."""
        with self._lock:
            cipher = self._ciphers.get(session_id)
            if cipher is None:
                return []
            rows = self._conn.execute(
                """
                SELECT id, session_id, sender_id, sender_alias, sender_role,
                       ciphertext, risk_alert, created_at
                FROM messages
                WHERE session_id = ? AND id > ?
                ORDER BY id ASC
                """,
                (session_id, after_id),
            ).fetchall()
            result: list[StoredMessage] = []
            for row in rows:
                plaintext = cipher.decrypt(row["ciphertext"])
                result.append(
                    StoredMessage(
                        message_id=row["id"],
                        session_id=row["session_id"],
                        sender_id=row["sender_id"],
                        sender_alias=row["sender_alias"],
                        sender_role=UserRole(row["sender_role"]),
                        content=plaintext,
                        risk_alert=bool(row["risk_alert"]),
                        created_at=row["created_at"],
                    )
                )
            return result

    def end_session(self, session_id: str) -> int:
        """Apaga todo o histórico da conversa, remove a sessão e destrói a chave."""
        with self._lock:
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
            return max(deleted_msgs, 0)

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
            self._conn.execute(
                "INSERT INTO anonymous_feedback (helped) VALUES (?)",
                (1 if helped else 0,),
            )
            self._conn.commit()
            return self.get_feedback_summary()

    def get_feedback_summary(self) -> dict[str, int]:
        """Retorna totalizadores anônimos das avaliações recebidas."""
        with self._lock:
            row = self._conn.execute(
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
        """Destrói todas as chaves ativas e fecha a conexão SQLite."""
        with self._lock:
            for cipher in self._ciphers.values():
                cipher.destroy()
            self._ciphers.clear()
            self._conn.execute("DELETE FROM messages")
            self._conn.execute("DELETE FROM sessions")
            self._conn.commit()
            self._conn.close()
