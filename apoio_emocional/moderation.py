"""Módulo de moderação automatizada e protocolo de segurança.

Implementa filtragem de texto em duas frentes obrigatórias:
1. Bloqueio de abuso: impede envio de ofensas, xingamentos e discurso de ódio.
2. Alerta de risco: identifica sinais de crise grave ou risco à integridade e
   apresenta imediatamente o contato obrigatório do CVV (telefone 188 / cvv.org.br).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

CVV_PHONE = "188"
CVV_URL = "cvv.org.br"
CVV_ALERT_MESSAGE = (
    "Você não está sozinho(a). Se estiver passando por uma crise ou pensando em se machucar, "
    "procure apoio profissional imediatamente: CVV (Centro de Valorização da Vida) — "
    "ligue 188 (ligação gratuita, 24 horas) ou acesse o chat em cvv.org.br."
)

ABUSE_BLOCK_MESSAGE = (
    "Mensagem bloqueada pela moderação: este espaço é para acolhimento seguro e respeitoso. "
    "Ofensas, xingamentos ou discurso de ódio não são permitidos."
)

# Mapeamento simples de leetspeak comum para dificultar evasão do filtro.
_LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "3": "e",
    "1": "i",
    "0": "o",
    "5": "s",
    "$": "s",
    "7": "t",
})

# Expressões associadas a crise grave, automutilação ou risco à vida.
_RISK_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bsuicid\w*\b",
        r"\bme\s+matar\b",
        r"\bquero\s+morrer\b",
        r"\bvou\s+morrer\b",
        r"\bdesejo\s+morrer\b",
        r"\btirar\s+(?:a\s+)?minha\s+vida\b",
        r"\bacabar\s+com\s+(?:a\s+minha\s+vida|tudo)\b",
        r"\bnao\s+quero\s+mais\s+viver\b",
        r"\bnao\s+agu[e]?nto\s+mais\s+viver\b",
        r"\bdesistir\s+de\s+viver\b",
        r"\bautomutil\w*\b",
        r"\bme\s+cortar\b",
        r"\bme\s+machucar\b",
        r"\bme\s+ferir\b",
        r"\bmorrer\s+logo\b",
        r"\bmelhor\s+estar\s+mort[oa]\b",
        r"\bsem\s+vontade\s+de\s+viver\b",
    )
)

# Expressões de ofensas, xingamentos, assédio e discurso de ódio.
_ABUSE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bidiota\w*\b",
        r"\bimbecil\w*\b",
        r"\bburr[oa]s?\b",
        r"\botari[oa]s?\b",
        r"\bbabaca\w*\b",
        r"\barrombad[oa]s?\b",
        r"\bfilh[oa]\s+da\s+puta\b",
        r"\bfdps?\b",
        r"\bputa\w*\b",
        r"\bvagabund[oa]s?\b",
        r"\bdesgracad[oa]s?\b",
        r"\bmerda\b",
        r"\bporra\b",
        r"\bcaralho\b",
        r"\bcuzao\b",
        r"\bviado\w*\b",
        r"\bbicha\w*\b",
        r"\bsapatao\b",
        r"\bpreto\s+imundo\b",
        r"\bmacaco\b",
        r"\bretardad[oa]s?\b",
        r"\baleijad[oa]s?\b",
        r"\bse\s+mata\b",
        r"\bvai\s+morrer\b",
        r"\bte\s+odeio\b",
        r"\binutil\b",
        r"\blixo\s+humano\b",
        r"\bvoce\s+e\s+um\s+lixo\b",
    )
)


@dataclass(frozen=True)
class ModerationResult:
    """Resultado da análise automatizada de uma mensagem."""

    allowed: bool
    abuse_detected: bool
    risk_detected: bool
    feedback_message: str | None = None
    risk_alert_message: str | None = None


def normalize_text(text: str) -> str:
    """Normaliza texto removendo acentos, pontuações excessivas e leetspeak básico."""
    lowered = text.lower()
    decomposed = unicodedata.normalize("NFD", lowered)
    without_accents = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    # Aplica leetspeak apenas quando dígitos/símbolos aparecem juntos de letras,
    # preservando números isolados como "188".
    tokens = []
    for raw_token in without_accents.split():
        if any("a" <= ch <= "z" for ch in raw_token):
            tokens.append(raw_token.translate(_LEET_MAP))
        else:
            tokens.append(raw_token)
    joined = " ".join(tokens)
    cleaned = re.sub(r"[^a-z0-9\s]", " ", joined)
    return re.sub(r"\s+", " ", cleaned).strip()


def moderate_message(text: str) -> ModerationResult:
    """Analisa uma mensagem contra os filtros de abuso e risco à integridade.

    Ordem ética de prioridade:
    - Mensagens com sinais de crise grave disparam imediatamente o Alerta de Risco
      (com contato obrigatório do CVV 188 / cvv.org.br) sem silenciar o pedido de ajuda,
      exceto se houver discurso de ódio/ofensa direcionada a terceiros (ex.: "se mata").
    - Mensagens com ofensas, xingamentos ou discurso de ódio são bloqueadas.
    """
    stripped = text.strip()
    if not stripped:
        return ModerationResult(
            allowed=False,
            abuse_detected=False,
            risk_detected=False,
            feedback_message="Digite uma mensagem antes de enviar.",
        )

    normalized = normalize_text(stripped)

    abuse_hit = any(pattern.search(normalized) for pattern in _ABUSE_PATTERNS)
    risk_hit = any(pattern.search(normalized) for pattern in _RISK_PATTERNS)

    if abuse_hit:
        return ModerationResult(
            allowed=False,
            abuse_detected=True,
            risk_detected=risk_hit,
            feedback_message=ABUSE_BLOCK_MESSAGE,
            risk_alert_message=CVV_ALERT_MESSAGE if risk_hit else None,
        )

    if risk_hit:
        return ModerationResult(
            allowed=True,
            abuse_detected=False,
            risk_detected=True,
            feedback_message=None,
            risk_alert_message=CVV_ALERT_MESSAGE,
        )

    return ModerationResult(
        allowed=True,
        abuse_detected=False,
        risk_detected=False,
    )
