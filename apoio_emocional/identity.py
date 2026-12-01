"""Módulo de anonimato e geração de identificadores temporários.

Garante que nenhum dado pessoal identificável (nome, e-mail, matrícula, etc.)
seja solicitado ou armazenado. Cada participante recebe apenas um ID efêmero
derivado de UUID4 + hash SHA-256 curto para exibição na sessão ativa.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from enum import Enum

SESSION_TOPICS: dict[str, str] = {
    "nao_definido": "Não definido",
    "geral": "Desabafo Geral",
    "estudos": "Provas e Estudos",
    "ansiedade": "Ansiedade e Estresse",
    "familia": "Pressão Familiar / Pessoal",
    "solidao": "Solidão e Convivência",
    "outro": "Outro assunto",
}


def normalize_topic(raw_topic: str | None) -> str:
    """Normaliza a tag de tema para uma categoria fixa permitida (sem texto livre)."""
    if not raw_topic:
        return "nao_definido"
    key = raw_topic.strip().lower()
    return key if key in SESSION_TOPICS else "nao_definido"


def topic_label(topic: str) -> str:
    """Retorna o rótulo legível de uma tag de tema."""
    return SESSION_TOPICS.get(topic, SESSION_TOPICS["nao_definido"])


class UserRole(str, Enum):
    """Papéis suportados na rede de apoio."""

    ESTUDANTE = "estudante"
    OUVINTE = "ouvinte"

    @property
    def label(self) -> str:
        return "Estudante" if self is UserRole.ESTUDANTE else "Ouvinte"


@dataclass(frozen=True)
class AnonymousParticipant:
    """Representa um participante temporário sem qualquer dado pessoal."""

    user_id: str
    alias: str
    role: UserRole


def generate_anonymous_participant(role: UserRole | str) -> AnonymousParticipant:
    """Gera um identificador único temporário via uuid e hashlib.

    Args:
        role: Papel do usuário ('estudante' ou 'ouvinte').

    Returns:
        Instância imutável de AnonymousParticipant apenas com ID e apelido efêmero.
    """
    resolved_role = role if isinstance(role, UserRole) else UserRole(role.strip().lower())
    raw_uuid = uuid.uuid4().hex
    digest = hashlib.sha256(raw_uuid.encode("utf-8")).hexdigest()
    prefix = "EST" if resolved_role is UserRole.ESTUDANTE else "OUV"
    return AnonymousParticipant(
        user_id=raw_uuid,
        alias=f"{prefix}-{digest[:6].upper()}",
        role=resolved_role,
    )
