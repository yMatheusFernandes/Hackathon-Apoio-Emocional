"""Anonimato e identificação temporária (requisito 3.1).

Nenhum dado pessoal (nome, e-mail, matrícula, telefone, IP) é solicitado ou
armazenado. Cada participante recebe duas informações efêmeras e distintas:

* ``token``: segredo aleatório (``secrets.token_urlsafe``) que funciona como a
  "chave" do participante. Só ele o conhece e ele **nunca** é enviado ao parceiro.
* ``alias``: apelido público curto (ex.: ``EST-A1B2C3``), derivado de um UUID4
  passado por SHA-256. É o que aparece na tela do outro participante.

Separar o segredo do apelido impede que alguém se passe pelo parceiro.
"""

from __future__ import annotations

import hashlib
import secrets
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

DEFAULT_TOPIC = "nao_definido"


def normalize_topic(raw_topic: str | None) -> str:
    """Converte o tema recebido em uma categoria fixa (texto livre é descartado)."""
    if not raw_topic:
        return DEFAULT_TOPIC
    key = raw_topic.strip().lower()
    return key if key in SESSION_TOPICS else DEFAULT_TOPIC


def topic_label(topic: str) -> str:
    """Retorna o rótulo legível de um tema."""
    return SESSION_TOPICS.get(topic, SESSION_TOPICS[DEFAULT_TOPIC])


class UserRole(str, Enum):
    """Papéis possíveis na rede de apoio."""

    ESTUDANTE = "estudante"
    OUVINTE = "ouvinte"

    @property
    def label(self) -> str:
        return "Estudante" if self is UserRole.ESTUDANTE else "Ouvinte"

    @property
    def alias_prefix(self) -> str:
        return "EST" if self is UserRole.ESTUDANTE else "OUV"


@dataclass(frozen=True)
class AnonymousParticipant:
    """Participante temporário: apenas token secreto, apelido público e papel."""

    token: str
    alias: str
    role: UserRole


def parse_role(role: UserRole | str) -> UserRole:
    """Converte texto em ``UserRole``; lança ``ValueError`` se o papel for inválido."""
    if isinstance(role, UserRole):
        return role
    try:
        return UserRole(str(role).strip().lower())
    except ValueError:
        raise ValueError("Papel inválido. Escolha 'estudante' ou 'ouvinte'.") from None


def generate_anonymous_participant(
    role: UserRole | str, custom_alias: str | None = None
) -> AnonymousParticipant:
    """Cria um participante com token secreto e apelido (anônimo ou nome público autorizado).

    O apelido padrão usa ``uuid`` + ``hashlib``; o token usa ``secrets`` porque
    é uma credencial e precisa ser imprevisível.
    """
    resolved_role = parse_role(role)
    clean_custom = " ".join(str(custom_alias or "").strip().split())[:60]
    if clean_custom:
        alias = clean_custom
    else:
        public_digest = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        alias = f"{resolved_role.alias_prefix}-{public_digest[:6].upper()}"
    return AnonymousParticipant(
        token=secrets.token_urlsafe(32),
        alias=alias,
        role=resolved_role,
    )
