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
        r"\bprefiro\s+morrer\b",
        r"\bvontade\s+de\s+morrer\b",
        r"\bpensando\s+em\s+(?:morrer|me\s+matar)\b",
        r"\btirar\s+(?:a\s+)?minha\s+vida\b",
        r"\bacabar\s+com\s+(?:a\s+minha\s+vida|tudo)\b",
        r"\bnao\s+quero\s+mais\s+viver\b",
        r"\bnao\s+agu[e]?nto\s+mais\s+viver\b",
        r"\bdesistir\s+de\s+viver\b",
        r"\bnao\s+faz\s+(?:mais\s+)?sentido\s+viver\b",
        r"\bnao\s+vale\s+a\s+pena\s+viver\b",
        r"\bsem\s+vontade\s+de\s+viver\b",
        r"\bsem\s+razao\s+(?:para|pra)\s+viver\b",
        r"\bdormir\s+e\s+nao\s+acordar\b",
        r"\bnao\s+quero\s+acordar\b",
        r"\bautomutil\w*\b",
        r"\bme\s+cortar\b",
        r"\bcortar\s+os\s+pulsos\b",
        r"\bme\s+machucar\b",
        r"\bme\s+ferir\b",
        r"\bme\s+enforcar\b",
        r"\bmorrer\s+logo\b",
        r"\bmelhor\s+estar\s+mort[oa]\b",
        r"\bquero\s+(?:sumir|desaparecer)\s+(?:para|pra)\s+sempre\b",
    )
)

# Expressões de palavrões, ofensas, xingamentos, assédio e discurso de ódio.
_ABUSE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        # Palavrões explícitos e variações mascaradas (com * ou abreviações)
        r"\b[ck]aralh[oa]s?\b",
        r"\bc\*+r[a\*]*lh[oa\*]*s?(?![a-z0-9])",
        r"\bkrl+\b",
        r"\bcrl+\b",
        r"\b[ck]arai\b",
        r"\bcacete+s?\b",
        r"\bkct\b",
        r"\bpor+a+s?\b",
        r"\bp\*r+a+s?\b",
        r"\bprr+\b",
        r"\bmerda+s?\b",
        r"\bm\*+rd[a\*]+s?(?![a-z0-9])",
        r"\bmrd\b",
        r"\bbosta+s?\b",
        r"\bb\*sta+s?\b",
        r"\bfoda+(?:\s*se)?\b",
        r"\bfodase\b",
        r"\bf\*+d[ae\*]+(?:\s*se)?(?![a-z0-9])",
        r"\bf[ou]d[ae]r\b",
        r"\bf[ou]did[oa]s?\b",
        r"\bvsf\b",
        r"\bvtnc\b",
        r"\bvtmnc\b",
        r"\btnc\b",
        r"\bpqp\b",
        r"\bpnc\b",
        r"\bfilh[oa]\s+da\s+puta\b",
        r"\bfdps?\b",
        r"\bput[oa]+s?\b",
        r"\bputinha+s?\b",
        r"\bp\*+t[ao\*]+s?(?![a-z0-9])",
        r"\bputaria\b",
        r"\bquenga+s?\b",
        r"\brapariga+s?\b",
        r"\bb[ou]ceta+s?\b",
        r"\bb\*+cet[a\*]*s?(?![a-z0-9])",
        r"\bbct\b",
        r"\bppk\b",
        r"\bxota+s?\b",
        r"\bxoxota+s?\b",
        r"\bxereca+s?\b",
        r"\bpiroca+s?\b",
        r"\bboquete+s?\b",
        r"\bpunheta+s?\b",
        r"\bpunheteir[oa]s?\b",
        r"\bcu+\b",
        r"\bku+\b",
        r"\bc\*+(?:u+\b|(?![a-z0-9]))",
        r"\bpau\s+no\s+cu+\b",
        r"\bcuz[a]?o+\b",
        r"\bcuzinh[oa]s?\b",
        r"\bchupa\s+(?:meu|minha|essa|um)\b",
        r"\bvai\s+(?:se\s+f[ou]d[ae]r|tomar\s+no\s+cu+|pro\s+inferno|a\s+merda)\b",
        # Xingamentos e ofensas pessoais
        r"\bidi[o]+ta\w*\b",
        r"\bimbecil\w*\b",
        r"\bbur+o+s?\b",
        r"\bbur+a+s?\b",
        r"\botari[oa]s?\b",
        r"\bbabaca\w*\b",
        r"\btrouxa\w*\b",
        r"\bpanaca\w*\b",
        r"\bescrot[oa]s?\b",
        r"\barrombad[oa]s?\b",
        r"\bcorn[oa]s?\b",
        r"\bchifrud[oa]s?\b",
        r"\bvagabund[oa]s?\b",
        r"\bvadia+s?\b",
        r"\bpiranha+s?\b",
        r"\bbiscate+s?\b",
        r"\bprostituta+s?\b",
        r"\bdesgracad[oa]s?\b",
        r"\bdesgraca\b",
        r"\bmaldit[oa]s?\b",
        r"\bcretin[oa]s?\b",
        r"\bcanalha+s?\b",
        r"\bpilantra+s?\b",
        r"\bverme+s?\b",
        r"\bescoria\b",
        r"\bnojent[oa]s?\b",
        r"\binutil\b",
        r"\blixo\s+humano\b",
        r"\bvoce\s+e\s+um\s+lixo\b",
        r"\bseu\s+lixo\b",
        r"\bsua\s+lixo\b",
        # Discurso de ódio, preconceito e assédio direcionado
        r"\bviad[oa]\w*\b",
        r"\bbicha\w*\b",
        r"\bsapatao\b",
        r"\btraveco+s?\b",
        r"\bboiola+s?\b",
        r"\bpreto\s+imundo\b",
        r"\bneguinho\s+imundo\b",
        r"\bmacaco\b",
        r"\bcrioulo\b",
        r"\bretardad[oa]s?\b",
        r"\baleijad[oa]s?\b",
        r"\bmongoloid[eo]s?\b",
        r"\bnazista+s?\b",
        r"\bse\s+mata\b",
        r"\bvai\s+se\s+matar\b",
        r"\bvai\s+morrer\b",
        r"\btomara\s+que\s+morra\b",
        r"\bte\s+odeio\b",
        r"\bninguem\s+gosta\s+de\s+voce\b",
    )
)


# Emojis explicitamente ofensivos/abusivos bloqueados e emojis críticos de risco.
_ABUSE_EMOJIS: tuple[str, ...] = ("🖕", "💩", "🤡", "🤬", "🤮", "🍆")
_RISK_EMOJIS: tuple[str, ...] = ("🔪", "🩸", "🔫", "⚰", "🪦")


@dataclass(frozen=True)
class ModerationResult:
    """Resultado da análise automatizada de uma mensagem."""

    allowed: bool
    abuse_detected: bool
    risk_detected: bool
    feedback_message: str | None = None
    risk_alert_message: str | None = None


def normalize_text(text: str) -> str:
    """Normaliza texto removendo acentos, invisíveis, separadores de evasão e leetspeak."""
    without_zero_width = re.sub(r"[\u200b-\u200f\u202a-\u202e\ufeff]", "", text)
    lowered = without_zero_width.lower()
    decomposed = unicodedata.normalize("NFD", lowered)
    without_accents = "".join(
        ch for ch in decomposed if unicodedata.category(ch) != "Mn"
    )
    tokens: list[str] = []
    for raw_token in without_accents.split():
        # Remove pontuação de borda e junta siglas separadas por ponto/hífen (ex: f.d.p -> fdp).
        trimmed = raw_token.strip(".,!?;:\"'()[]{}")
        if any("a" <= ch <= "z" for ch in trimmed):
            compact = re.sub(r"[.\-_/]+", "", trimmed)
            translated = compact.translate(_LEET_MAP)
            # Mantém '*' apenas no meio de palavras mascaradas (ex: p*rra), colapsa 3+ repetições.
            collapsed = re.sub(r"([a-z])\1{2,}", r"\1", translated)
            tokens.append(collapsed)
        else:
            tokens.append(trimmed)
    joined = " ".join(tokens)
    cleaned = re.sub(r"[^a-z0-9*\s]", " ", joined)
    collapsed_spaces = re.sub(r"\s+", " ", cleaned).strip()
    # Junta sequências de 3+ letras isoladas separadas por espaço (ex: "f d p" -> "fdp").
    return re.sub(
        r"\b(?:[a-z]\s+){2,}[a-z]\b",
        lambda m: m.group(0).replace(" ", ""),
        collapsed_spaces,
    )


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

    abuse_hit = any(emoji in stripped for emoji in _ABUSE_EMOJIS) or any(
        pattern.search(normalized) for pattern in _ABUSE_PATTERNS
    )
    risk_hit = any(emoji in stripped for emoji in _RISK_EMOJIS) or any(
        pattern.search(normalized) for pattern in _RISK_PATTERNS
    )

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
