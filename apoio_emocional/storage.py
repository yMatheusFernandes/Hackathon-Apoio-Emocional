"""Armazenamento temporário das sessões ativas (requisito 3.4).

* As sessões e mensagens ficam num SQLite **em memória** (``:memory:``):
  nada da conversa é gravado em disco.
* Cada mensagem é cifrada com uma chave exclusiva da sessão (``SessionCipher``)
  antes de entrar no banco.
* ``PRAGMA secure_delete = ON`` faz o SQLite sobrescrever com zeros o que for
  apagado.
* Ao encerrar, ``purge_session`` apaga as mensagens e a sessão e destrói a chave.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .config import ACTIVE_DB_PATH
from .crypto import SessionCipher
from .identity import AnonymousParticipant, UserRole, normalize_topic


@dataclass(frozen=True)
class StoredMessage:
    """Mensagem decifrada de uma sessão ativa (uso interno do servidor)."""

    message_id: int
    session_id: str
    sender_token: str
    sender_alias: str
    sender_role: UserRole
    content: str
    risk_level: int
    created_at: float


@dataclass(frozen=True)
class SessionRecord:
    """Metadados de uma sessão ativa entre Estudante e Ouvinte."""

    session_id: str
    student_token: str
    student_alias: str
    listener_token: str
    listener_alias: str
    created_at: float
    cipher_backend: str
    topic: str

    def has_member(self, token: str) -> bool:
        return token in (self.student_token, self.listener_token)

    def role_of(self, token: str) -> UserRole:
        return UserRole.ESTUDANTE if token == self.student_token else UserRole.OUVINTE

    def partner_of(self, token: str) -> tuple[str, str]:
        """Retorna (token, apelido) do parceiro de ``token``."""
        if token == self.student_token:
            return self.listener_token, self.listener_alias
        return self.student_token, self.student_alias


@dataclass(frozen=True)
class PurgeReport:
    """O que foi apagado ao encerrar uma sessão (sem nenhum conteúdo)."""

    session: SessionRecord
    purged_messages: int
    max_risk_level: int


_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id       TEXT PRIMARY KEY,
    student_token    TEXT NOT NULL,
    student_alias    TEXT NOT NULL,
    listener_token   TEXT NOT NULL,
    listener_alias   TEXT NOT NULL,
    created_at       REAL NOT NULL,
    last_activity    REAL NOT NULL,   -- relógio monotônico (imune a ajuste de hora)
    cipher_backend   TEXT NOT NULL,
    topic            TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    TEXT NOT NULL,
    sender_token  TEXT NOT NULL,
    sender_alias  TEXT NOT NULL,
    sender_role   TEXT NOT NULL,
    ciphertext    TEXT NOT NULL,
    risk_level    INTEGER NOT NULL DEFAULT 0,
    created_at    REAL NOT NULL
);
"""


def connect_sqlite(path: str | Path) -> sqlite3.Connection:
    """Abre uma conexão SQLite com apagamento seguro ligado."""
    path_value = str(path)
    if path_value != ":memory:":
        Path(path_value).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_value, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA secure_delete = ON")
    return conn


class ActiveSessionStore:
    """Sessões e mensagens cifradas que existem apenas enquanto a conversa dura."""

    def __init__(self, db_path: str | Path = ACTIVE_DB_PATH) -> None:
        self._lock = threading.RLock()
        self._conn = connect_sqlite(db_path)
        self._conn.executescript(_SCHEMA)
        self._ciphers: dict[str, SessionCipher] = {}

    # --- Sessões ------------------------------------------------------------
    def create_session(
        self,
        session_id: str,
        student: AnonymousParticipant,
        listener: AnonymousParticipant,
        topic: str,
    ) -> SessionRecord:
        """Abre uma sessão e gera a chave de cifra exclusiva dela."""
        cipher = SessionCipher()
        record = SessionRecord(
            session_id=session_id,
            student_token=student.token,
            student_alias=student.alias,
            listener_token=listener.token,
            listener_alias=listener.alias,
            created_at=time.time(),
            cipher_backend=cipher.backend_name,
            topic=normalize_topic(topic),
        )
        with self._lock:
            self._ciphers[session_id] = cipher
            self._conn.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.session_id, record.student_token, record.student_alias,
                    record.listener_token, record.listener_alias, record.created_at,
                    time.monotonic(), record.cipher_backend, record.topic,
                ),
            )
            self._conn.commit()
        return record

    def get_session(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
        if row is None:
            return None
        return SessionRecord(
            session_id=row["session_id"],
            student_token=row["student_token"],
            student_alias=row["student_alias"],
            listener_token=row["listener_token"],
            listener_alias=row["listener_alias"],
            created_at=row["created_at"],
            cipher_backend=row["cipher_backend"],
            topic=row["topic"],
        )

    def touch(self, session_id: str) -> None:
        """Marca atividade na sessão (adia a expiração por inatividade)."""
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET last_activity = ? WHERE session_id = ?",
                (time.monotonic(), session_id),
            )
            self._conn.commit()

    def inactive_session_ids(self, max_idle_seconds: float) -> list[str]:
        cutoff = time.monotonic() - max_idle_seconds
        with self._lock:
            rows = self._conn.execute(
                "SELECT session_id FROM sessions WHERE last_activity < ?", (cutoff,)
            ).fetchall()
        return [row["session_id"] for row in rows]

    # --- Mensagens ----------------------------------------------------------
    def save_message(
        self,
        session_id: str,
        sender: AnonymousParticipant,
        text: str,
        risk_level: int,
    ) -> StoredMessage:
        """Cifra e guarda uma mensagem na sessão ativa."""
        with self._lock:
            cipher = self._ciphers.get(session_id)
            if cipher is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            created_at = time.time()
            cursor = self._conn.execute(
                """
                INSERT INTO messages
                    (session_id, sender_token, sender_alias, sender_role, ciphertext, risk_level, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id, sender.token, sender.alias, sender.role.value,
                 cipher.encrypt(text), risk_level, created_at),
            )
            self._conn.commit()
            message_id = int(cursor.lastrowid or 0)
        self.touch(session_id)
        return StoredMessage(message_id, session_id, sender.token, sender.alias,
                             sender.role, text, risk_level, created_at)

    def get_messages(self, session_id: str, after_id: int = 0) -> list[StoredMessage]:
        """Lê e decifra as mensagens novas (``id > after_id``) de uma sessão."""
        with self._lock:
            cipher = self._ciphers.get(session_id)
            if cipher is None:
                return []
            rows = self._conn.execute(
                "SELECT * FROM messages WHERE session_id = ? AND id > ? ORDER BY id",
                (session_id, after_id),
            ).fetchall()
            return [
                StoredMessage(
                    message_id=row["id"],
                    session_id=row["session_id"],
                    sender_token=row["sender_token"],
                    sender_alias=row["sender_alias"],
                    sender_role=UserRole(row["sender_role"]),
                    content=cipher.decrypt(row["ciphertext"]),
                    risk_level=row["risk_level"],
                    created_at=row["created_at"],
                )
                for row in rows
            ]

    # --- Encerramento -------------------------------------------------------
    def purge_session(self, session_id: str) -> PurgeReport | None:
        """Apaga mensagens e sessão e destrói a chave. Devolve só contagens."""
        session = self.get_session(session_id)
        if session is None:
            return None
        with self._lock:
            stats = self._conn.execute(
                "SELECT COUNT(*) AS total, COALESCE(MAX(risk_level), 0) AS max_risk "
                "FROM messages WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            self._conn.execute("DELETE FROM messages WHERE session_id = ?", (session_id,))
            self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            self._conn.commit()
            cipher = self._ciphers.pop(session_id, None)
            if cipher is not None:
                cipher.destroy()
        return PurgeReport(session, int(stats["total"]), int(stats["max_risk"]))

    # --- Auditoria (prova de descarte) --------------------------------------
    def count_messages(self, session_id: str | None = None) -> int:
        with self._lock:
            if session_id is None:
                row = self._conn.execute("SELECT COUNT(*) AS total FROM messages").fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) AS total FROM messages WHERE session_id = ?", (session_id,)
                ).fetchone()
        return int(row["total"])

    def count_sessions(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) AS total FROM sessions").fetchone()["total"])

    def count_active_keys(self) -> int:
        with self._lock:
            return len(self._ciphers)

    def raw_ciphertexts(self, session_id: str) -> list[str]:
        """Conteúdo bruto gravado no banco (para provar que está cifrado)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT ciphertext FROM messages WHERE session_id = ? ORDER BY id", (session_id,)
            ).fetchall()
        return [row["ciphertext"] for row in rows]

    def close(self) -> None:
        """Destrói todas as chaves e apaga tudo o que estiver ativo."""
        with self._lock:
            for cipher in self._ciphers.values():
                cipher.destroy()
            self._ciphers.clear()
            self._conn.execute("DELETE FROM messages")
            self._conn.execute("DELETE FROM sessions")
            self._conn.commit()
            self._conn.close()
