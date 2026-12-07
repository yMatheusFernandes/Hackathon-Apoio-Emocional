"""Cadastro administrativo de ouvintes, códigos de acesso e permissões.

Gerenciado pela psicóloga responsável no painel administrativo:
* Cada ouvinte cadastrado possui nome, código de acesso individual, status ativo
  e permissões granulares (nome público no chat, censura de telefone/números e
  permissão para encaminhar ou solicitar contato externo).
* Nada aqui armazena mensagens nem dados de estudantes.
"""

from __future__ import annotations

import hmac
import sqlite3
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .storage import connect_sqlite

_SCHEMA = """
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
"""

MIN_NAME_LENGTH = 2
MAX_NAME_LENGTH = 60
MIN_CODE_LENGTH = 3
MAX_CODE_LENGTH = 64


class ListenerNotFoundError(Exception):
    """Ouvinte não encontrado no cadastro administrativo."""


@dataclass(frozen=True)
class ListenerPermissions:
    """Permissões aplicáveis às mensagens e exibição de um ouvinte."""

    public_name: bool = False
    censor_phone: bool = True
    allow_contact_request: bool = False

    @classmethod
    def from_mapping(cls, raw: Any) -> ListenerPermissions:
        if isinstance(raw, ListenerPermissions):
            return raw
        if not isinstance(raw, dict):
            return cls()
        return cls(
            public_name=bool(raw.get("public_name", False)),
            censor_phone=bool(raw.get("censor_phone", True)),
            allow_contact_request=bool(raw.get("allow_contact_request", False)),
        )

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


@dataclass(frozen=True)
class ListenerProfile:
    """Cadastro de um ouvinte autorizado gerenciado pela psicóloga."""

    listener_id: str
    name: str
    access_code: str
    permissions: ListenerPermissions
    active: bool
    created_at: float
    updated_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.listener_id,
            "name": self.name,
            "access_code": self.access_code,
            "active": self.active,
            "permissions": self.permissions.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _validate_name(raw_name: str) -> str:
    name = " ".join(str(raw_name or "").strip().split())
    if len(name) < MIN_NAME_LENGTH or len(name) > MAX_NAME_LENGTH:
        raise ValueError(
            f"O nome do ouvinte deve ter entre {MIN_NAME_LENGTH} e {MAX_NAME_LENGTH} caracteres."
        )
    return name


def _validate_code(raw_code: str) -> str:
    code = str(raw_code or "").strip()
    if len(code) < MIN_CODE_LENGTH or len(code) > MAX_CODE_LENGTH:
        raise ValueError(
            f"O código de acesso deve ter entre {MIN_CODE_LENGTH} e {MAX_CODE_LENGTH} caracteres."
        )
    return code


def _row_to_profile(row: sqlite3.Row) -> ListenerProfile:
    return ListenerProfile(
        listener_id=str(row["listener_id"]),
        name=str(row["name"]),
        access_code=str(row["access_code"]),
        permissions=ListenerPermissions(
            public_name=bool(row["public_name"]),
            censor_phone=bool(row["censor_phone"]),
            allow_contact_request=bool(row["allow_contact_request"]),
        ),
        active=bool(row["active"]),
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
    )


class ListenerRegistry:
    """Repositório SQLite para cadastro de ouvintes pela psicóloga."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn = connect_sqlite(db_path)
        self._conn.executescript(_SCHEMA)

    def list_listeners(self) -> list[ListenerProfile]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM listeners ORDER BY created_at DESC, name ASC"
            ).fetchall()
            return [_row_to_profile(row) for row in rows]

    def get_listener(self, listener_id: str) -> ListenerProfile | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM listeners WHERE listener_id = ?",
                (str(listener_id or "").strip(),),
            ).fetchone()
            return _row_to_profile(row) if row is not None else None

    def find_by_code(self, code: str | None) -> ListenerProfile | None:
        """Busca um ouvinte pelo código usando comparação em tempo constante."""
        candidate = str(code or "").strip().encode("utf-8")
        if not candidate:
            return None
        with self._lock:
            rows = self._conn.execute("SELECT * FROM listeners").fetchall()
        matched: ListenerProfile | None = None
        for row in rows:
            stored_code = str(row["access_code"]).encode("utf-8")
            if hmac.compare_digest(candidate, stored_code):
                matched = _row_to_profile(row)
        return matched

    def create_listener(
        self,
        *,
        name: str,
        access_code: str,
        permissions: ListenerPermissions | dict[str, Any] | None = None,
        active: bool = True,
    ) -> ListenerProfile:
        clean_name = _validate_name(name)
        clean_code = _validate_code(access_code)
        resolved_perms = ListenerPermissions.from_mapping(permissions)
        now = time.time()
        listener_id = uuid.uuid4().hex[:12]

        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO listeners (
                        listener_id, name, access_code,
                        public_name, censor_phone, allow_contact_request,
                        active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        listener_id,
                        clean_name,
                        clean_code,
                        int(resolved_perms.public_name),
                        int(resolved_perms.censor_phone),
                        int(resolved_perms.allow_contact_request),
                        int(bool(active)),
                        now,
                        now,
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                raise ValueError("Já existe um ouvinte cadastrado com este código de acesso.") from None
        created = self.get_listener(listener_id)
        assert created is not None
        return created

    def update_listener(
        self,
        listener_id: str,
        *,
        name: str | None = None,
        access_code: str | None = None,
        permissions: ListenerPermissions | dict[str, Any] | None = None,
        active: bool | None = None,
    ) -> ListenerProfile:
        with self._lock:
            current = self.get_listener(listener_id)
            if current is None:
                raise ListenerNotFoundError("Ouvinte não encontrado.")

            next_name = _validate_name(name) if name is not None else current.name
            next_code = _validate_code(access_code) if access_code is not None else current.access_code
            next_perms = (
                ListenerPermissions.from_mapping(permissions)
                if permissions is not None
                else current.permissions
            )
            next_active = bool(active) if active is not None else current.active
            now = time.time()

            try:
                self._conn.execute(
                    """
                    UPDATE listeners
                    SET name = ?, access_code = ?,
                        public_name = ?, censor_phone = ?, allow_contact_request = ?,
                        active = ?, updated_at = ?
                    WHERE listener_id = ?
                    """,
                    (
                        next_name,
                        next_code,
                        int(next_perms.public_name),
                        int(next_perms.censor_phone),
                        int(next_perms.allow_contact_request),
                        int(next_active),
                        now,
                        current.listener_id,
                    ),
                )
                self._conn.commit()
            except sqlite3.IntegrityError:
                raise ValueError("Já existe outro ouvinte cadastrado com este código de acesso.") from None

            updated = self.get_listener(current.listener_id)
            assert updated is not None
            return updated

    def delete_listener(self, listener_id: str) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM listeners WHERE listener_id = ?",
                (str(listener_id or "").strip(),),
            )
            self._conn.commit()
            return cursor.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
