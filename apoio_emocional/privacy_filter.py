"""Filtro de dados pessoais digitados no chat (reforço do anonimato).

Mesmo sem o sistema pedir nenhum dado, um estudante pode digitar o próprio
telefone, @ de rede social, e-mail ou nome. Este módulo mascara esses trechos
antes da entrega, para que o anonimato não seja quebrado sem querer.

Limitação honesta: regex não reconhece todo nome próprio ou endereço. O filtro
reduz o risco, mas não garante anonimização perfeita.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CONTACT_PLACEHOLDER = "[contato removido]"
LINK_PLACEHOLDER = "[link removido]"
NAME_PLACEHOLDER = "[nome removido]"

PRIVACY_NOTICE = (
    "Para proteger seu anonimato, removemos dados pessoais da mensagem "
    "(telefone, e-mail, @ de rede social, link ou nome). Evite compartilhá-los aqui."
)
CONTACT_REQUEST_BLOCK_MESSAGE = (
    "Por segurança, ouvintes não podem pedir contatos pessoais nem levar a conversa "
    "para outras redes. O apoio acontece somente aqui, de forma anônima."
)

# Sites de ajuda que podem ser citados livremente (não são dados pessoais).
_ALLOWED_DOMAINS = ("cvv.org.br", "gov.br", "saude.gov.br")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)
_URL = re.compile(
    r"(?:https?://|www\.)\S+|\b[\w-]+\.(?:com|net|org|io|app|me|gg)(?:\.br)?(?:/\S*)?",
    re.IGNORECASE,
)
_SOCIAL_HANDLE = re.compile(r"(?<![\w@])@[A-Za-z0-9_.]{3,30}")
_CPF = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
_PHONE = re.compile(r"(?:\+?55[\s-]?)?(?:\(?\d{2}\)?[\s-]?)?9?\d{4}[\s.-]?\d{4}\b")
_LONG_NUMBER = re.compile(r"\b\d{7,}\b")  # matrícula, RG e afins
_SELF_NAME = re.compile(
    r"\b(meu nome (?:é|e|eh)|me chamo|pode me chamar de)\s+([A-ZÀ-Ý][\wÀ-ÿ]+)",
    re.IGNORECASE,
)
_CONTACT_REQUEST = re.compile(
    r"\b(?:me\s+(?:passa|passe|manda|mande|chama|chame|add|adiciona)|passa\s+(?:o\s+)?(?:teu|seu)"
    r"|qual\s+(?:é\s+|e\s+)?(?:o\s+|a\s+)?(?:teu|seu|tua|sua))\s+(?:no\s+|o\s+|a\s+|teu\s+|seu\s+)?"
    r"(?:zap|whats|wpp|whatsapp|insta|instagram|n[uú]mero|telefone|tel|cel|celular|discord|"
    r"tiktok|face|facebook|snap|e-?mail|twitter|x)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PrivacyScan:
    """Resultado da varredura de dados pessoais."""

    masked_text: str
    pii_found: bool
    contact_request: bool


def _mask_urls(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        url = match.group(0)
        if any(domain in url.lower() for domain in _ALLOWED_DOMAINS):
            return url
        return LINK_PLACEHOLDER

    return _URL.sub(replace, text)


def scan_personal_data(
    text: str,
    *,
    censor_phone: bool = True,
    censor_self_name: bool = True,
) -> PrivacyScan:
    """Mascara dados pessoais e indica se houve pedido de contato externo."""
    masked = _EMAIL.sub(CONTACT_PLACEHOLDER, text)
    masked = _mask_urls(masked)
    masked = _SOCIAL_HANDLE.sub(CONTACT_PLACEHOLDER, masked)
    masked = _CPF.sub(CONTACT_PLACEHOLDER, masked)
    if censor_phone:
        masked = _PHONE.sub(CONTACT_PLACEHOLDER, masked)
        masked = _LONG_NUMBER.sub(CONTACT_PLACEHOLDER, masked)
    if censor_self_name:
        masked = _SELF_NAME.sub(lambda m: f"{m.group(1)} {NAME_PLACEHOLDER}", masked)
    return PrivacyScan(
        masked_text=masked,
        pii_found=masked != text,
        contact_request=bool(_CONTACT_REQUEST.search(text)),
    )
