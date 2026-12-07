"""Moderação automatizada e protocolo de segurança (requisito 3.3).

Princípio ético: **bloquear agressões, não desabafos.**

O texto passa por quatro etapas:

1. **Normalização**: minúsculas, sem acentos, sem caracteres invisíveis,
   leetspeak (``1d10t4`` → ``idiota``), letras repetidas, siglas separadas
   (``f.d.p`` → ``fdp``) e grafias fonéticas (``qero`` → ``quero``).
2. **Dados pessoais**: telefone, e-mail, @ e nome são mascarados
   (ver ``privacy_filter.py``).
3. **Risco**, em três níveis (``RiskLevel``). Expressões figuradas como
   "morrer de rir" são ignoradas antes da análise.
4. **Abuso**, em três categorias:
   * ``ABSOLUTO``: discurso de ódio, incitação ("vai se matar") e ameaças.
     Sempre bloqueado.
   * ``INSULTO``: insultos genéricos ("idiota", "inútil", "lixo") só são
     ofensa quando **dirigidos ao outro** ("você é um idiota"). Sobre si
     mesmo ("me sinto um inútil") é sofrimento, então a mensagem passa e
     gera um sinal de atenção.
   * ``PALAVRAO``: bloqueado em conversa comum; **mascarado e entregue**
     quando a mensagem traz sofrimento ou risco, para que um pedido de ajuda
     nunca seja silenciado.

O filtro é uma ferramenta de sinalização preventiva. Ele **não** faz
diagnóstico e não substitui profissionais.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import IntEnum

from .config import CVV_PHONE, CVV_URL, SAMU_PHONE
from .identity import UserRole
from .listeners import ListenerPermissions
from .privacy_filter import CONTACT_REQUEST_BLOCK_MESSAGE, PRIVACY_NOTICE, scan_personal_data

# --------------------------------------------------------------------------- #
# Mensagens exibidas ao usuário (linguagem acolhedora e não punitiva)
# --------------------------------------------------------------------------- #
CVV_ALERT_MESSAGE = (
    "Você não está sozinho(a). Se estiver passando por uma crise ou pensando em se machucar, "
    f"procure apoio agora: CVV (Centro de Valorização da Vida) — ligue {CVV_PHONE} "
    f"(gratuito, 24 horas) ou acesse o chat em {CVV_URL}. "
    f"Em perigo imediato, ligue {SAMU_PHONE} (SAMU) ou procure um adulto de confiança."
)
ATTENTION_SUPPORT_MESSAGE = (
    "Obrigado por compartilhar o que está sentindo. Você merece cuidado. "
    f"Se apertar, o CVV atende de graça, 24h, pelo {CVV_PHONE} ou em {CVV_URL}."
)
LISTENER_RISK_GUIDE = (
    "Seu colega pode estar em risco. Mantenha a calma, pergunte com cuidado se ele(a) está "
    f"seguro(a) agora e incentive a ligar {CVV_PHONE} (CVV, 24h) ou acessar {CVV_URL}. "
    f"Em perigo imediato: {SAMU_PHONE}. Não prometa segredo absoluto e não tente resolver tudo sozinho(a)."
)
LISTENER_ATTENTION_TIP = (
    "Seu colega parece estar se sentindo mal consigo mesmo. Acolha e valide o sentimento "
    "(\"faz sentido você se sentir assim\"), sem julgar e sem dar diagnósticos."
)
ABUSE_BLOCK_MESSAGE = (
    "Sua mensagem não foi enviada porque contém termos ofensivos. "
    "Este é um espaço de cuidado mútuo — tente escrever de outra forma 💚"
)
EMPTY_MESSAGE_FEEDBACK = "Digite uma mensagem antes de enviar."


class RiskLevel(IntEnum):
    """Níveis de risco: quanto maior, mais urgente."""

    NENHUM = 0
    ATENCAO = 1   # sofrimento, autocrítica, solidão: acolher
    CRITICO = 2   # ideação suicida ou autolesão: CVV imediato


class AbuseKind(IntEnum):
    NENHUM = 0
    PALAVRAO = 1
    INSULTO = 2
    ABSOLUTO = 3


@dataclass(frozen=True)
class ModerationResult:
    """Decisão da moderação para uma mensagem."""

    allowed: bool
    abuse_kind: AbuseKind
    risk_level: RiskLevel
    delivered_text: str = ""
    feedback_message: str | None = None
    risk_alert_message: str | None = None
    privacy_notice: str | None = None

    @property
    def abuse_detected(self) -> bool:
        return self.abuse_kind is not AbuseKind.NENHUM

    @property
    def risk_detected(self) -> bool:
        return self.risk_level is RiskLevel.CRITICO


# --------------------------------------------------------------------------- #
# Etapa 1 — Normalização
# --------------------------------------------------------------------------- #
_LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
                           "5": "s", "$": "s", "7": "t"})

# Grafias fonéticas e abreviações comuns em mensagens de adolescentes.
_PHONETIC_MAP: dict[str, str] = {
    "qero": "quero", "kero": "quero", "qro": "quero", "kro": "quero", "qeria": "queria",
    "keria": "queria", "morer": "morrer", "morre": "morrer", "mata": "matar",
    "vc": "voce", "vcs": "voces", "voc": "voce", "ce": "voce", "tb": "tambem", "tbm": "tambem",
    "td": "tudo", "tds": "todos", "ngm": "ninguem", "nd": "nada", "mt": "muito",
    "mto": "muito", "mts": "muitos", "pq": "porque", "q": "que", "n": "nao", "naum": "nao",
    "nn": "nao", "ñ": "nao", "to": "estou", "tou": "estou", "ta": "esta", "pra": "para",
    "msm": "mesmo", "sla": "sei la", "suicidar": "suicidar",
}
# "mata"/"morre" só viram infinitivo depois de "quero/vou" (ver _expand_phonetics).
_CONTEXTUAL_PHONETICS = {"morre", "mata"}
_INTENT_WORDS = {"quero", "queria", "vou", "vontade", "de", "desejo", "prefiro"}


def _strip_accents(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _expand_phonetics(tokens: list[str]) -> list[str]:
    expanded: list[str] = []
    for token in tokens:
        replacement = _PHONETIC_MAP.get(token)
        if replacement is None:
            expanded.append(token)
        elif token in _CONTEXTUAL_PHONETICS:
            previous = expanded[-1] if expanded else ""
            expanded.append(replacement if previous in _INTENT_WORDS or previous == "me" else token)
        else:
            expanded.append(replacement)
    return expanded


def normalize_text(text: str) -> str:
    """Normaliza o texto para comparação robusta contra evasões."""
    without_invisible = re.sub(r"[​-‏‪-‮﻿]", "", text)
    lowered = _strip_accents(without_invisible.lower())
    tokens: list[str] = []
    for raw_token in lowered.split():
        trimmed = raw_token.strip(".,!?;:\"'()[]{}")
        if any("a" <= ch <= "z" for ch in trimmed):
            compact = re.sub(r"[.\-_/]+", "", trimmed)          # f.d.p -> fdp
            translated = compact.translate(_LEET_MAP)           # 1d10t4 -> idiota
            collapsed = re.sub(r"([a-z])\1{2,}", r"\1", translated)  # porraaaa -> porra
            tokens.append(collapsed)
        else:
            tokens.append(trimmed)
    joined = " ".join(tokens)
    cleaned = re.sub(r"[^a-z0-9*\s]", " ", joined)
    collapsed_spaces = re.sub(r"\s+", " ", cleaned).strip()
    # Junta 3+ letras isoladas separadas por espaço: "f d p" -> "fdp".
    rejoined = re.sub(
        r"\b(?:[a-z]\s+){2,}[a-z]\b",
        lambda m: m.group(0).replace(" ", ""),
        collapsed_spaces,
    )
    return " ".join(_expand_phonetics(rejoined.split()))


def _compile(patterns: tuple[str, ...]) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern) for pattern in patterns)


# --------------------------------------------------------------------------- #
# Etapa 3 — Risco
# --------------------------------------------------------------------------- #
# Expressões figuradas removidas antes da análise de risco ("morrer de rir").
_FIGURATIVE = re.compile(
    r"\b(?:morr\w*|me\s+mat\w*|mat\w*)\s+de\s+(?:rir|vergonha|fome|sede|sono|tedio|calor|frio|"
    r"saudade|cansaco|preguica|medo|raiva|inveja|curiosidade|ansiedade|amor|estudar|trabalhar|"
    r"tanto|chorar\s+de\s+rir)\b"
)

_CRITICAL_RISK_PATTERNS = _compile((
    r"\bsuicid\w*",
    r"\bme\s+matar\b",
    r"\b(?:quero|queria|vou|desejo|prefiro|preferia|vontade\s+de|pensando\s+em|penso\s+em)\s+"
    r"(?:so\s+)?mor+e+r+\b",
    r"\bmorrer\s+logo\b",
    r"\bmelhor\s+(?:estar|eu\s+estar)\s+mort[oa]\b",
    r"\btirar\s+(?:a\s+)?(?:minha\s+)?(?:propria\s+)?vida\b",
    r"\b(?:acabar|dar\s+fim)\s+(?:com|a|na)\s+(?:a\s+)?minha\s+vida\b",
    r"\bacabar\s+com\s+tudo\b",
    r"\bnao\s+(?:quero|aguento|consigo)\s+mais\s+viver\b",
    r"\bcansad[oa]\s+de\s+viver\b",
    r"\bdesistir\s+de\s+viver\b",
    r"\bnao\s+(?:faz|vejo)\s+(?:mais\s+)?(?:nenhum\s+)?sentido\s+(?:em\s+)?viver\b",
    r"\bnao\s+vale\s+a\s+pena\s+viver\b",
    r"\bsem\s+(?:vontade|razao|motivo)\s+(?:de|para)\s+viver\b",
    r"\bdormir\s+e\s+nao\s+acordar\b",
    r"\bnao\s+quero\s+(?:mais\s+)?acordar\b",
    r"\b(?:seria|ficaria|ficariam|estaria|estariam|e)\s+melhor\s+sem\s+mim\b",
    r"\bmelhor\s+sem\s+mim\b",
    r"\bninguem\s+(?:vai|iria|ia)\s+sentir\s+(?:a\s+)?minha\s+falta\b",
    r"\b(?:nao\s+queria|queria\s+nao)\s+ter\s+nascido\b",
    r"\b(?:queria|quero)\s+nao\s+existir\b",
    r"\bnao\s+quero\s+(?:mais\s+)?existir\b",
    r"\b(?:quero|queria|vou)\s+(?:sumir|desaparecer)\s+para\s+sempre\b",
    r"\bcarta\s+de\s+despedida\b",
    r"\bautomutil\w*|\bautolesao\b",
    r"\bme\s+(?:cortar|corto|machucar|ferir|enforcar)\b",
    r"\bcortar\s+(?:os\s+|meus\s+)?pulsos\b",
    r"\b(?:vou|quero)\s+me\s+jogar\b",
    r"\bpular\s+(?:da|de|do)\s+(?:ponte|predio|janela|viaduto|sacada)\b",
    r"\boverdose\b",
    r"\btom\w*\s+(?:muit[oa]s|vari[oa]s|tod[oa]s\s+(?:os|as)|uma\s+caixa\s+de|a\s+cartela|"
    r"um\s+monte\s+de)\s+(?:remedios?|comprimidos?|pilulas?)\b",
    r"\b(?:remedios?|comprimidos?|pilulas?)\s+(?:\w+\s+){0,2}(?:demais|de\s+proposito|"
    r"(?:para|pra)\s+morrer|de\s+uma\s+vez)\b",
))

_ATTENTION_PATTERNS = _compile((
    r"\bnao\s+aguento\s+mais\b",
    r"\b(?:nao\s+)?vejo\s+saida\b|\bsem\s+saida\b|\bnao\s+tem\s+saida\b",
    r"\b(?:quero|queria)\s+(?:sumir|desaparecer)\b",
    r"\bninguem\s+(?:gosta|se\s+importa|liga)\s+(?:de\s+mim|comigo|para\s+mim)\b",
    r"\b(?:eu\s+)?me\s+odeio\b|\bodeio\s+(?:a\s+)?minha\s+vida\b",
    r"\b(?:sou|me\s+sinto|me\s+acho)\s+(?:um\s+|uma\s+)?(?:fracasso|fracassad[oa]|peso|decepcao|"
    r"nada|vazi[oa]|invisivel|sozinh[oa]|ninguem)\b",
    r"\b(?:estou|me\s+sinto|ando)\s+(?:muito\s+|tao\s+)?(?:sozinh[oa]|deprimid[oa]|vazi[oa]|"
    r"sem\s+esperanca)\b",
    r"\bdepressao\b",
    r"\b(?:crise|ataque)\s+de\s+(?:ansiedade|panico|choro)\b",
    r"\bnao\s+consigo\s+(?:respirar|parar\s+de\s+chorar|dormir)\b",
    r"\b(?:sofro|sofrendo|sofri)\s+bullying\b",
))

_RISK_EMOJIS: tuple[str, ...] = ("🔪", "🩸", "🔫", "⚰", "🪦")


def assess_risk(normalized: str, original: str) -> RiskLevel:
    """Classifica o nível de risco de uma mensagem já normalizada."""
    literal = _FIGURATIVE.sub(" ", normalized)
    if any(emoji in original for emoji in _RISK_EMOJIS):
        return RiskLevel.CRITICO
    if any(pattern.search(literal) for pattern in _CRITICAL_RISK_PATTERNS):
        return RiskLevel.CRITICO
    if any(pattern.search(literal) for pattern in _ATTENTION_PATTERNS):
        return RiskLevel.ATENCAO
    return RiskLevel.NENHUM


# --------------------------------------------------------------------------- #
# Etapa 4 — Abuso
# --------------------------------------------------------------------------- #
# Palavrões: bloqueados em conversa comum, mascarados quando há sofrimento.
_PROFANITY_PATTERNS = _compile((
    r"\b[ck]aralh[oa]s?\b", r"\bc\*+r[a\*]*lh[oa\*]*s?(?![a-z0-9])", r"\bkrl+\b", r"\bcrl+\b",
    r"\b[ck]arai\b", r"\bcacete+s?\b", r"\bkct\b",
    r"\bpor+a+s?\b", r"\bp\*r+a+s?\b", r"\bprr+\b",
    r"\bmerda+s?\b", r"\bm\*+rd[a\*]+s?(?![a-z0-9])", r"\bmrd\b", r"\bmerdinha+s?\b",
    r"\bbosta+s?\b", r"\bb\*sta+s?\b",
    r"\bfoda+(?:\s*se)?\b", r"\bfodase\b", r"\bf\*+d[ae\*]+(?:\s*se)?(?![a-z0-9])",
    r"\bf[ou]d[ae]r\b", r"\bf[ou]did[oa]s?\b",
    r"\bvsf\b", r"\bvtnc\b", r"\bvtmnc\b", r"\btnc\b", r"\bpqp\b", r"\bpnc\b",
    r"\bfdps?\b", r"\bput[oa]+s?\b", r"\bputinha+s?\b", r"\bp\*+t[ao\*]+s?(?![a-z0-9])",
    r"\bputaria\b",
    r"\bb[ou]ceta+s?\b", r"\bb\*+cet[a\*]*s?(?![a-z0-9])", r"\bbct\b", r"\bppk\b",
    r"\bxota+s?\b", r"\bxoxota+s?\b", r"\bxereca+s?\b", r"\bpiroca+s?\b",
    r"\bboquete+s?\b", r"\bpunheta+s?\b", r"\bpunheteir[oa]s?\b",
    r"\bcu+\b", r"\bku+\b", r"\bc\*+(?:u+\b|(?![a-z0-9]))", r"\bcuz[a]?o+\b", r"\bcuzinh[oa]s?\b",
    r"\bquenga+s?\b", r"\brapariga+s?\b",
))

# Ódio, incitação, ameaça e assédio: SEMPRE bloqueados.
_SLURS = (
    r"(?:viad[oa]\w*|bicha\w*|sapatao|traveco+s?|boiola+s?|crioul[oa]s?|mongoloide?s?|"
    r"retardad[oa]s?|macac[oa]s?|nazistas?)"
)
_ABSOLUTE_PATTERNS = _compile((
    r"\bfilh[oa]\s+da\s+puta\b",
    r"\bvai\s+(?:se\s+f[ou]d[ae]r|tomar\s+no\s+cu+|pro\s+inferno|a\s+merda|se\s+matar)\b",
    r"\bpau\s+no\s+cu+\b",
    r"\bchupa\s+(?:meu|minha|essa|um)\b",
    r"\bse\s+mat[ae]\b",
    r"\btomara\s+que\s+(?:voce\s+|tu\s+)?morra\b",
    r"\b(?:voce|tu)\s+(?:vai|deveria|devia|merece)\s+morrer\b",
    r"\bvou\s+te\s+(?:matar|bater|pegar|quebrar|achar)\b",
    r"\bte\s+odeio\b",
    r"\bninguem\s+gosta\s+de\s+voce\b",
    r"\blixo\s+humano\b",
    r"\b(?:preto|negro|neguinho)\s+(?:imundo|sujo|nojento)\b",
    rf"\b(?:todo|toda|todos|todas|esses|essas|odeio)\s+(?:os\s+|as\s+)?{_SLURS}",
    rf"\b{_SLURS}\s+(?:deve|devia|deveria|tem\s+que|merece)\s+(?:morrer|apanhar|sumir)",
    r"\bmanda\s+(?:nude|nudes|foto\s+pelad[oa])\b",
))

# Insultos genéricos: ofensa só quando dirigidos ao outro participante.
_GENERIC_INSULT = re.compile(
    rf"\b(?:idiota\w*|imbecil\w*|bur+[oa]s?|otari[oa]s?|babaca\w*|trouxa\w*|panaca\w*|"
    rf"escrot[oa]s?|arrombad[oa]s?|corn[oa]s?|chifrud[oa]s?|vagabund[oa]s?|vadia+s?|"
    rf"piranha+s?|biscate+s?|prostituta+s?|desgracad[oa]s?|desgraca|maldit[oa]s?|"
    rf"cretin[oa]s?|canalha+s?|pilantra+s?|verme+s?|escoria|nojent[oa]s?|inutil|inuteis|"
    rf"lixo|fracassad[oa]s?|perdedor[a]?|ridicul[oa]s?|aleijad[oa]s?|anta|jumento|{_SLURS})\b"
)
_SECOND_PERSON = {"voce", "voces", "tu", "seu", "sua", "teu", "tua", "te", "ti", "contigo", "boca"}  # "cala a boca, X"
_FIRST_PERSON = {"eu", "me", "sou", "mim", "comigo", "fui", "estou", "acho", "sinto", "minha", "meu"}
_SHORT_MESSAGE_TOKENS = 3
_DIRECTION_WINDOW = 4

_ABUSE_EMOJIS: tuple[str, ...] = ("🖕", "💩", "🤡", "🤬", "🤮", "🍆")


def _insult_direction(normalized: str) -> AbuseKind | RiskLevel | None:
    """Decide se um insulto genérico é ofensa (outro) ou autocrítica (si mesmo).

    Retorna ``AbuseKind.INSULTO`` para ofensa, ``RiskLevel.ATENCAO`` para
    autocrítica e ``None`` quando não há insulto ou ele se refere a terceiros
    ausentes (ex.: desabafo sobre bullying: "me chamaram de burro").
    """
    tokens = normalized.split()
    found_self_directed = False
    for match in _GENERIC_INSULT.finditer(normalized):
        index = len(normalized[: match.start()].split())
        # Olha para trás: o pronome mais próximo decide o alvo.
        for previous in reversed(tokens[max(0, index - _DIRECTION_WINDOW): index]):
            if previous in _SECOND_PERSON:
                return AbuseKind.INSULTO
            if previous in _FIRST_PERSON:
                found_self_directed = True
                break
        else:
            following = tokens[index + 1: index + 3]
            if any(word in _SECOND_PERSON for word in following):
                return AbuseKind.INSULTO        # "idiota é você"
            if len(tokens) <= _SHORT_MESSAGE_TOKENS:
                return AbuseKind.INSULTO        # "idiota!" dito ao parceiro
    return RiskLevel.ATENCAO if found_self_directed else None


def _matches_profanity(normalized: str) -> bool:
    return any(pattern.search(normalized) for pattern in _PROFANITY_PATTERNS)


def mask_profanity(text: str) -> str:
    """Troca palavrões por asteriscos, mantendo a primeira letra (``p****``)."""
    masked_tokens: list[str] = []
    for token in text.split(" "):
        if token and _matches_profanity(normalize_text(token)):
            core = token.strip(".,!?;:\"'()[]{}")
            masked = core[0] + "*" * max(len(core) - 1, 2) if core else token
            masked_tokens.append(token.replace(core, masked) if core else token)
        else:
            masked_tokens.append(token)
    return " ".join(masked_tokens)


# --------------------------------------------------------------------------- #
# Decisão final
# --------------------------------------------------------------------------- #
def alert_for(level: RiskLevel, *, is_author: bool, viewer_role: UserRole | None) -> str | None:
    """Escolhe o alerta certo para quem está vendo a mensagem.

    Quem escreveu recebe acolhimento e o CVV; o ouvinte que lê recebe um
    guia de como agir.
    """
    if level is RiskLevel.NENHUM:
        return None
    if not is_author and viewer_role is UserRole.OUVINTE:
        return LISTENER_RISK_GUIDE if level is RiskLevel.CRITICO else LISTENER_ATTENTION_TIP
    return CVV_ALERT_MESSAGE if level is RiskLevel.CRITICO else ATTENTION_SUPPORT_MESSAGE


def moderate_message(
    text: str,
    sender_role: UserRole | None = None,
    *,
    permissions: ListenerPermissions | None = None,
) -> ModerationResult:
    """Analisa uma mensagem e decide se ela é entregue, mascarada ou bloqueada."""
    stripped = text.strip()
    if not stripped:
        return ModerationResult(
            allowed=False,
            abuse_kind=AbuseKind.NENHUM,
            risk_level=RiskLevel.NENHUM,
            feedback_message=EMPTY_MESSAGE_FEEDBACK,
        )

    is_listener = sender_role is UserRole.OUVINTE
    censor_phone = permissions.censor_phone if (is_listener and permissions is not None) else True
    censor_self_name = (not permissions.public_name) if (is_listener and permissions is not None) else True
    allow_contact_request = (
        permissions.allow_contact_request if (is_listener and permissions is not None) else False
    )

    privacy = scan_personal_data(
        stripped,
        censor_phone=censor_phone,
        censor_self_name=censor_self_name,
    )
    normalized = normalize_text(stripped)
    risk_level = assess_risk(normalized, stripped)

    if is_listener and privacy.contact_request and not allow_contact_request:
        return ModerationResult(
            allowed=False,
            abuse_kind=AbuseKind.ABSOLUTO,
            risk_level=risk_level,
            feedback_message=CONTACT_REQUEST_BLOCK_MESSAGE,
        )

    abuse_kind = AbuseKind.NENHUM
    if any(emoji in stripped for emoji in _ABUSE_EMOJIS) or any(
        pattern.search(normalized) for pattern in _ABSOLUTE_PATTERNS
    ):
        abuse_kind = AbuseKind.ABSOLUTO
    else:
        direction = _insult_direction(normalized)
        if direction is AbuseKind.INSULTO:
            abuse_kind = AbuseKind.INSULTO
        elif direction is RiskLevel.ATENCAO:
            risk_level = max(risk_level, RiskLevel.ATENCAO)
        if abuse_kind is AbuseKind.NENHUM and _matches_profanity(normalized):
            abuse_kind = AbuseKind.PALAVRAO

    own_alert = alert_for(risk_level, is_author=True, viewer_role=sender_role)

    # Ódio, ameaça e ofensa ao outro: nunca entregues (o alerta de ajuda continua aparecendo).
    if abuse_kind in (AbuseKind.ABSOLUTO, AbuseKind.INSULTO):
        return ModerationResult(
            allowed=False,
            abuse_kind=abuse_kind,
            risk_level=risk_level,
            feedback_message=ABUSE_BLOCK_MESSAGE,
            risk_alert_message=own_alert,
        )

    delivered = privacy.masked_text
    if abuse_kind is AbuseKind.PALAVRAO:
        if risk_level is RiskLevel.NENHUM:
            return ModerationResult(
                allowed=False,
                abuse_kind=abuse_kind,
                risk_level=risk_level,
                feedback_message=ABUSE_BLOCK_MESSAGE,
            )
        delivered = mask_profanity(delivered)   # pedido de ajuda nunca é silenciado

    return ModerationResult(
        allowed=True,
        abuse_kind=abuse_kind,
        risk_level=risk_level,
        delivered_text=delivered,
        risk_alert_message=own_alert,
        privacy_notice=PRIVACY_NOTICE if privacy.pii_found else None,
    )
