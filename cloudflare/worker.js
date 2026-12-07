/**
 * Cloudflare Worker / Pages Function API + D1 (SQLite na borda) para o EntreNós (v2).
 *
 * Sincronizado com o núcleo Python v2:
 * - Token secreto no cabeçalho X-Apoio-Token (nunca exposto ao parceiro; apenas o hash SHA-256 vai ao D1)
 * - Código de acesso para ouvintes (env.APOIO_CODIGO_OUVINTE, padrão "ouvinte2026")
 * - Fila FIFO com prioridade declarada ("agora" vs "normal")
 * - Filtro de dados pessoais (telefone, e-mail, @, CPF, matrícula, links, nome)
 * - Moderação ética v2: níveis de risco (0/1/2), direção do insulto, expressões figuradas,
 *   anti-evasão (leetspeak, letras repetidas, siglas separadas, grafia fonética) e mascaramento de palavrões
 * - Cifra AES-256-GCM por sessão via Web Crypto API
 * - Encerramento por inatividade (30 min), heartbeat (120 s) ou saída de aba (sendBeacon)
 * - Avaliação anônima com token de uso único (sem vínculo com sessão ou pessoa)
 */

const DEFAULT_LISTENER_CODE = "ouvinte2026";
const DEFAULT_ADMIN_CODE = "psicologa2026";
const ADMIN_SESSION_TTL_SECONDS = 4 * 60 * 60;
const CIPHER_BACKEND = "webcrypto-aes-256-gcm";

const INACTIVITY_TIMEOUT_SECONDS = 30 * 60;
const HEARTBEAT_TIMEOUT_SECONDS = 120;
const TYPING_INDICATOR_SECONDS = 6;
const ENDED_META_RETENTION_SECONDS = 5 * 60;

const RATE_LIMIT_MAX_MESSAGES = 8;
const RATE_LIMIT_WINDOW_SECONDS = 10;
const MAX_QUEUE_SIZE = 200;
const MAX_MESSAGE_LENGTH = 1000;
const MAX_REQUEST_BODY_BYTES = 16_384;

const CVV_PHONE = "188";
const CVV_URL = "cvv.org.br";
const SAMU_PHONE = "192";

const CVV_ALERT_MESSAGE =
  "Você não está sozinho(a). Se estiver passando por uma crise ou pensando em se machucar, " +
  `procure apoio agora: CVV (Centro de Valorização da Vida) — ligue ${CVV_PHONE} ` +
  `(gratuito, 24 horas) ou acesse o chat em ${CVV_URL}. ` +
  `Em perigo imediato, ligue ${SAMU_PHONE} (SAMU) ou procure um adulto de confiança.`;

const ATTENTION_SUPPORT_MESSAGE =
  "Obrigado por compartilhar o que está sentindo. Você merece cuidado. " +
  `Se apertar, o CVV atende de graça, 24h, pelo ${CVV_PHONE} ou em ${CVV_URL}.`;

const LISTENER_RISK_GUIDE =
  "Seu colega pode estar em risco. Mantenha a calma, pergunte com cuidado se ele(a) está " +
  `seguro(a) agora e incentive a ligar ${CVV_PHONE} (CVV, 24h) ou acessar ${CVV_URL}. ` +
  `Em perigo imediato: ${SAMU_PHONE}. Não prometa segredo absoluto e não tente resolver tudo sozinho(a).`;

const LISTENER_ATTENTION_TIP =
  "Seu colega parece estar se sentindo mal consigo mesmo. Acolha e valide o sentimento " +
  '("faz sentido você se sentir assim"), sem julgar e sem dar diagnósticos.';

const ABUSE_BLOCK_MESSAGE =
  "Sua mensagem não foi enviada porque contém termos ofensivos. " +
  "Este é um espaço de cuidado mútuo — tente escrever de outra forma 💚";

const EMPTY_MESSAGE_FEEDBACK = "Digite uma mensagem antes de enviar.";

const CONTACT_PLACEHOLDER = "[contato removido]";
const LINK_PLACEHOLDER = "[link removido]";
const NAME_PLACEHOLDER = "[nome removido]";

const PRIVACY_NOTICE =
  "Para proteger seu anonimato, removemos dados pessoais da mensagem " +
  "(telefone, e-mail, @ de rede social, link ou nome). Evite compartilhá-los aqui.";

const CONTACT_REQUEST_BLOCK_MESSAGE =
  "Por segurança, ouvintes não podem pedir contatos pessoais nem levar a conversa " +
  "para outras redes. O apoio acontece somente aqui, de forma anônima.";

const RISK_LEVEL = {
  NENHUM: 0,
  ATENCAO: 1,
  CRITICO: 2,
};

const ABUSE_KIND = {
  NENHUM: 0,
  PALAVRAO: 1,
  INSULTO: 2,
  ABSOLUTO: 3,
};

const URGENCY = {
  AGORA: 0,
  NORMAL: 1,
};

const SESSION_TOPICS = {
  nao_definido: "Não definido",
  geral: "Desabafo Geral",
  estudos: "Provas e Estudos",
  ansiedade: "Ansiedade e Estresse",
  familia: "Pressão Familiar / Pessoal",
  solidao: "Solidão e Convivência",
  outro: "Outro assunto",
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-store",
};

// ---------------------------------------------------------------------------
// Filtro de dados pessoais (privacy_filter.py)
// ---------------------------------------------------------------------------
const ALLOWED_DOMAINS = ["cvv.org.br", "gov.br", "saude.gov.br"];

const RE_EMAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/gi;
const RE_URL =
  /(?:https?:\/\/|www\.)\S+|\b[\w-]+\.(?:com|net|org|io|app|me|gg)(?:\.br)?(?:\/\S*)?/gi;
const RE_SOCIAL_HANDLE = /(?<![A-Za-z0-9_@])@[A-Za-z0-9_.]{3,30}/g;
const RE_CPF = /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g;
const RE_PHONE = /(?:\+?55[\s-]?)?(?:\(?\d{2}\)?[\s-]?)?9?\d{4}[\s.-]?\d{4}\b/g;
const RE_LONG_NUMBER = /\b\d{7,}\b/g;
const RE_SELF_NAME =
  /\b(meu nome (?:é|e|eh)|me chamo|pode me chamar de)\s+([A-ZÀ-Ý][A-Za-zÀ-ÿ0-9_]+)/gi;
const RE_CONTACT_REQUEST =
  /\b(?:me\s+(?:passa|passe|manda|mande|chama|chame|add|adiciona)|passa\s+(?:o\s+)?(?:teu|seu)|qual\s+(?:é\s+|e\s+)?(?:o\s+|a\s+)?(?:teu|seu|tua|sua))\s+(?:no\s+|o\s+|a\s+|teu\s+|seu\s+)?(?:zap|whats|wpp|whatsapp|insta|instagram|n[uú]mero|telefone|tel|cel|celular|discord|tiktok|face|facebook|snap|e-?mail|twitter|x)\b/i;

function maskUrls(text) {
  return text.replace(RE_URL, (url) => {
    const lower = url.toLowerCase();
    if (ALLOWED_DOMAINS.some((domain) => lower.includes(domain))) {
      return url;
    }
    return LINK_PLACEHOLDER;
  });
}

function scanPersonalData(text, { censorPhone = true, censorSelfName = true } = {}) {
  let masked = text.replace(RE_EMAIL, CONTACT_PLACEHOLDER);
  masked = maskUrls(masked);
  masked = masked.replace(RE_SOCIAL_HANDLE, CONTACT_PLACEHOLDER);
  masked = masked.replace(RE_CPF, CONTACT_PLACEHOLDER);
  if (censorPhone) {
    masked = masked.replace(RE_PHONE, CONTACT_PLACEHOLDER);
    masked = masked.replace(RE_LONG_NUMBER, CONTACT_PLACEHOLDER);
  }
  if (censorSelfName) {
    masked = masked.replace(RE_SELF_NAME, (_, prefix) => `${prefix} ${NAME_PLACEHOLDER}`);
  }
  return {
    maskedText: masked,
    piiFound: masked !== text,
    contactRequest: RE_CONTACT_REQUEST.test(text),
  };
}

// ---------------------------------------------------------------------------
// Normalização, risco e abuso (moderation.py)
// ---------------------------------------------------------------------------
const LEET_MAP = {
  "@": "a",
  "4": "a",
  "3": "e",
  "1": "i",
  "!": "i",
  "0": "o",
  "5": "s",
  "$": "s",
  "7": "t",
};

const PHONETIC_MAP = {
  qero: "quero",
  kero: "quero",
  qro: "quero",
  kro: "quero",
  qeria: "queria",
  keria: "queria",
  morer: "morrer",
  morre: "morrer",
  mata: "matar",
  vc: "voce",
  vcs: "voces",
  voc: "voce",
  ce: "voce",
  tb: "tambem",
  tbm: "tambem",
  td: "tudo",
  tds: "todos",
  ngm: "ninguem",
  nd: "nada",
  mt: "muito",
  mto: "muito",
  mts: "muitos",
  pq: "porque",
  q: "que",
  n: "nao",
  naum: "nao",
  nn: "nao",
  ñ: "nao",
  to: "estou",
  tou: "estou",
  ta: "esta",
  pra: "para",
  msm: "mesmo",
  sla: "sei la",
  suicidar: "suicidar",
};

const CONTEXTUAL_PHONETICS = new Set(["morre", "mata"]);
const INTENT_WORDS = new Set(["quero", "queria", "vou", "vontade", "de", "desejo", "prefiro"]);

function expandPhonetics(tokens) {
  const expanded = [];
  for (const token of tokens) {
    const replacement = Object.prototype.hasOwnProperty.call(PHONETIC_MAP, token)
      ? PHONETIC_MAP[token]
      : null;
    if (replacement === null) {
      expanded.push(token);
    } else if (CONTEXTUAL_PHONETICS.has(token)) {
      const previous = expanded.length > 0 ? expanded[expanded.length - 1] : "";
      expanded.push(INTENT_WORDS.has(previous) || previous === "me" ? replacement : token);
    } else {
      expanded.push(replacement);
    }
  }
  return expanded;
}

function normalizeText(text) {
  const withoutInvisible = String(text || "").replace(/[\u200b-\u200f\u202a-\u202e\ufeff]/g, "");
  const lowered = withoutInvisible
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  const tokens = lowered
    .split(/\s+/)
    .filter(Boolean)
    .map((rawToken) => {
      const trimmed = rawToken.replace(/^[.,!?;:"'()[\]{}]+|[.,!?;:"'()[\]{}]+$/g, "");
      if (/[a-z]/.test(trimmed)) {
        const compact = trimmed.replace(/[.\-_/]+/g, "");
        const translated = compact
          .split("")
          .map((ch) => (Object.prototype.hasOwnProperty.call(LEET_MAP, ch) ? LEET_MAP[ch] : ch))
          .join("");
        return translated.replace(/([a-z])\1{2,}/g, "$1");
      }
      return trimmed;
    });

  const collapsedSpaces = tokens
    .join(" ")
    .replace(/[^a-z0-9*\s]/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  const rejoined = collapsedSpaces.replace(/\b(?:[a-z]\s+){2,}[a-z]\b/g, (match) =>
    match.replace(/\s+/g, "")
  );
  return expandPhonetics(rejoined ? rejoined.split(" ") : []).join(" ");
}

const RE_FIGURATIVE =
  /\b(?:morr\w*|me\s+mat\w*|mat\w*)\s+de\s+(?:rir|vergonha|fome|sede|sono|tedio|calor|frio|saudade|cansaco|preguica|medo|raiva|inveja|curiosidade|ansiedade|amor|estudar|trabalhar|tanto|chorar\s+de\s+rir)\b/g;

const CRITICAL_RISK_PATTERNS = [
  /\bsuicid\w*/,
  /\bme\s+matar\b/,
  /\b(?:quero|queria|vou|desejo|prefiro|preferia|vontade\s+de|pensando\s+em|penso\s+em)\s+(?:so\s+)?mor+e+r+\b/,
  /\bmorrer\s+logo\b/,
  /\bmelhor\s+(?:estar|eu\s+estar)\s+mort[oa]\b/,
  /\btirar\s+(?:a\s+)?(?:minha\s+)?(?:propria\s+)?vida\b/,
  /\b(?:acabar|dar\s+fim)\s+(?:com|a|na)\s+(?:a\s+)?minha\s+vida\b/,
  /\bacabar\s+com\s+tudo\b/,
  /\bnao\s+(?:quero|aguento|consigo)\s+mais\s+viver\b/,
  /\bcansad[oa]\s+de\s+viver\b/,
  /\bdesistir\s+de\s+viver\b/,
  /\bnao\s+(?:faz|vejo)\s+(?:mais\s+)?(?:nenhum\s+)?sentido\s+(?:em\s+)?viver\b/,
  /\bnao\s+vale\s+a\s+pena\s+viver\b/,
  /\bsem\s+(?:vontade|razao|motivo)\s+(?:de|para)\s+viver\b/,
  /\bdormir\s+e\s+nao\s+acordar\b/,
  /\bnao\s+quero\s+(?:mais\s+)?acordar\b/,
  /\b(?:seria|ficaria|ficariam|estaria|estariam|e)\s+melhor\s+sem\s+mim\b/,
  /\bmelhor\s+sem\s+mim\b/,
  /\bninguem\s+(?:vai|iria|ia)\s+sentir\s+(?:a\s+)?minha\s+falta\b/,
  /\b(?:nao\s+queria|queria\s+nao)\s+ter\s+nascido\b/,
  /\b(?:queria|quero)\s+nao\s+existir\b/,
  /\bnao\s+quero\s+(?:mais\s+)?existir\b/,
  /\b(?:quero|queria|vou)\s+(?:sumir|desaparecer)\s+para\s+sempre\b/,
  /\bcarta\s+de\s+despedida\b/,
  /\bautomutil\w*|\bautolesao\b/,
  /\bme\s+(?:cortar|corto|machucar|ferir|enforcar)\b/,
  /\bcortar\s+(?:os\s+|meus\s+)?pulsos\b/,
  /\b(?:vou|quero)\s+me\s+jogar\b/,
  /\bpular\s+(?:da|de|do)\s+(?:ponte|predio|janela|viaduto|sacada)\b/,
  /\boverdose\b/,
  /\btom\w*\s+(?:muit[oa]s|vari[oa]s|tod[oa]s\s+(?:os|as)|uma\s+caixa\s+de|a\s+cartela|um\s+monte\s+de)\s+(?:remedios?|comprimidos?|pilulas?)\b/,
  /\b(?:remedios?|comprimidos?|pilulas?)\s+(?:\w+\s+){0,2}(?:demais|de\s+proposito|(?:para|pra)\s+morrer|de\s+uma\s+vez)\b/,
];

const ATTENTION_PATTERNS = [
  /\bnao\s+aguento\s+mais\b/,
  /\b(?:nao\s+)?vejo\s+saida\b|\bsem\s+saida\b|\bnao\s+tem\s+saida\b/,
  /\b(?:quero|queria)\s+(?:sumir|desaparecer)\b/,
  /\bninguem\s+(?:gosta|se\s+importa|liga)\s+(?:de\s+mim|comigo|para\s+mim)\b/,
  /\b(?:eu\s+)?me\s+odeio\b|\bodeio\s+(?:a\s+)?minha\s+vida\b/,
  /\b(?:sou|me\s+sinto|me\s+acho)\s+(?:um\s+|uma\s+)?(?:fracasso|fracassad[oa]|peso|decepcao|nada|vazi[oa]|invisivel|sozinh[oa]|ninguem)\b/,
  /\b(?:estou|me\s+sinto|ando)\s+(?:muito\s+|tao\s+)?(?:sozinh[oa]|deprimid[oa]|vazi[oa]|sem\s+esperanca)\b/,
  /\bdepressao\b/,
  /\b(?:crise|ataque)\s+de\s+(?:ansiedade|panico|choro)\b/,
  /\bnao\s+consigo\s+(?:respirar|parar\s+de\s+chorar|dormir)\b/,
  /\b(?:sofro|sofrendo|sofri)\s+bullying\b/,
];

const RISK_EMOJIS = ["🔪", "🩸", "🔫", "⚰", "🪦"];

function assessRisk(normalized, original) {
  const literal = normalized.replace(RE_FIGURATIVE, " ");
  if (RISK_EMOJIS.some((emoji) => original.includes(emoji))) {
    return RISK_LEVEL.CRITICO;
  }
  if (CRITICAL_RISK_PATTERNS.some((pattern) => pattern.test(literal))) {
    return RISK_LEVEL.CRITICO;
  }
  if (ATTENTION_PATTERNS.some((pattern) => pattern.test(literal))) {
    return RISK_LEVEL.ATENCAO;
  }
  return RISK_LEVEL.NENHUM;
}

const PROFANITY_PATTERNS = [
  /\b[ck]aralh[oa]s?\b/,
  /\bc\*+r[a\*]*lh[oa\*]*s?(?![a-z0-9])/,
  /\bkrl+\b/,
  /\bcrl+\b/,
  /\b[ck]arai\b/,
  /\bcacete+s?\b/,
  /\bkct\b/,
  /\bpor+a+s?\b/,
  /\bp\*r+a+s?\b/,
  /\bprr+\b/,
  /\bmerda+s?\b/,
  /\bm\*+rd[a\*]+s?(?![a-z0-9])/,
  /\bmrd\b/,
  /\bmerdinha+s?\b/,
  /\bbosta+s?\b/,
  /\bb\*sta+s?\b/,
  /\bfoda+(?:\s*se)?\b/,
  /\bfodase\b/,
  /\bf\*+d[ae\*]+(?:\s*se)?(?![a-z0-9])/,
  /\bf[ou]d[ae]r\b/,
  /\bf[ou]did[oa]s?\b/,
  /\bvsf\b/,
  /\bvtnc\b/,
  /\bvtmnc\b/,
  /\btnc\b/,
  /\bpqp\b/,
  /\bpnc\b/,
  /\bfdps?\b/,
  /\bput[oa]+s?\b/,
  /\bputinha+s?\b/,
  /\bp\*+t[ao\*]+s?(?![a-z0-9])/,
  /\bputaria\b/,
  /\bb[ou]ceta+s?\b/,
  /\bb\*+cet[a\*]*s?(?![a-z0-9])/,
  /\bbct\b/,
  /\bppk\b/,
  /\bxota+s?\b/,
  /\bxoxota+s?\b/,
  /\bxereca+s?\b/,
  /\bpiroca+s?\b/,
  /\bboquete+s?\b/,
  /\bpunheta+s?\b/,
  /\bpunheteir[oa]s?\b/,
  /\bcu+\b/,
  /\bku+\b/,
  /\bc\*+(?:u+\b|(?![a-z0-9]))/,
  /\bcuz[a]?o+\b/,
  /\bcuzinh[oa]s?\b/,
  /\bquenga+s?\b/,
  /\brapariga+s?\b/,
];

const SLURS_SRC =
  "(?:viad[oa]\\w*|bicha\\w*|sapatao|traveco+s?|boiola+s?|crioul[oa]s?|mongoloide?s?|retardad[oa]s?|macac[oa]s?|nazistas?)";

const ABSOLUTE_PATTERNS = [
  /\bfilh[oa]\s+da\s+puta\b/,
  /\bvai\s+(?:se\s+f[ou]d[ae]r|tomar\s+no\s+cu+|pro\s+inferno|a\s+merda|se\s+matar)\b/,
  /\bpau\s+no\s+cu+\b/,
  /\bchupa\s+(?:meu|minha|essa|um)\b/,
  /\bse\s+mat[ae]\b/,
  /\btomara\s+que\s+(?:voce\s+|tu\s+)?morra\b/,
  /\b(?:voce|tu)\s+(?:vai|deveria|devia|merece)\s+morrer\b/,
  /\bvou\s+te\s+(?:matar|bater|pegar|quebrar|achar)\b/,
  /\bte\s+odeio\b/,
  /\bninguem\s+gosta\s+de\s+voce\b/,
  /\blixo\s+humano\b/,
  /\b(?:preto|negro|neguinho)\s+(?:imundo|sujo|nojento)\b/,
  new RegExp(`\\b(?:todo|toda|todos|todas|esses|essas|odeio)\\s+(?:os\\s+|as\\s+)?${SLURS_SRC}`),
  new RegExp(`\\b${SLURS_SRC}\\s+(?:deve|devia|deveria|tem\\s+que|merece)\\s+(?:morrer|apanhar|sumir)`),
  /\bmanda\s+(?:nude|nudes|foto\s+pelad[oa])\b/,
];

const RE_GENERIC_INSULT_GLOBAL = new RegExp(
  "\\b(?:idiota\\w*|imbecil\\w*|bur+[oa]s?|otari[oa]s?|babaca\\w*|trouxa\\w*|panaca\\w*|" +
    "escrot[oa]s?|arrombad[oa]s?|corn[oa]s?|chifrud[oa]s?|vagabund[oa]s?|vadia+s?|" +
    "piranha+s?|biscate+s?|prostituta+s?|desgracad[oa]s?|desgraca|maldit[oa]s?|" +
    "cretin[oa]s?|canalha+s?|pilantra+s?|verme+s?|escoria|nojent[oa]s?|inutil|inuteis|" +
    `lixo|fracassad[oa]s?|perdedor[a]?|ridicul[oa]s?|aleijad[oa]s?|anta|jumento|${SLURS_SRC})\\b`,
  "g"
);

const SECOND_PERSON = new Set([
  "voce", "voces", "tu", "seu", "sua", "teu", "tua", "te", "ti", "contigo", "boca",
]);
const FIRST_PERSON = new Set([
  "eu", "me", "sou", "mim", "comigo", "fui", "estou", "acho", "sinto", "minha", "meu",
]);
const SHORT_MESSAGE_TOKENS = 3;
const DIRECTION_WINDOW = 4;
const ABUSE_EMOJIS = ["🖕", "💩", "🤡", "🤬", "🤮", "🍆"];

function insultDirection(normalized) {
  if (!normalized) return null;
  const tokens = normalized.split(" ");
  let foundSelfDirected = false;
  RE_GENERIC_INSULT_GLOBAL.lastIndex = 0;

  for (const match of normalized.matchAll(RE_GENERIC_INSULT_GLOBAL)) {
    const prefix = normalized.slice(0, match.index);
    const index = prefix.trim() ? prefix.trim().split(" ").length : 0;
    const lookbackStart = Math.max(0, index - DIRECTION_WINDOW);
    let decided = false;

    for (let i = index - 1; i >= lookbackStart; i -= 1) {
      const previous = tokens[i];
      if (SECOND_PERSON.has(previous)) {
        return { kind: "insulto" };
      }
      if (FIRST_PERSON.has(previous)) {
        foundSelfDirected = true;
        decided = true;
        break;
      }
    }

    if (!decided) {
      const following = tokens.slice(index + 1, index + 3);
      if (following.some((word) => SECOND_PERSON.has(word))) {
        return { kind: "insulto" };
      }
      if (tokens.length <= SHORT_MESSAGE_TOKENS) {
        return { kind: "insulto" };
      }
    }
  }

  return foundSelfDirected ? { kind: "atencao" } : null;
}

function matchesProfanity(normalized) {
  return PROFANITY_PATTERNS.some((pattern) => pattern.test(normalized));
}

function maskProfanity(text) {
  return text
    .split(" ")
    .map((token) => {
      if (token && matchesProfanity(normalizeText(token))) {
        const core = token.replace(/^[.,!?;:"'()[\]{}]+|[.,!?;:"'()[\]{}]+$/g, "");
        if (!core) return token;
        const masked = core[0] + "*".repeat(Math.max(core.length - 1, 2));
        return token.replace(core, masked);
      }
      return token;
    })
    .join(" ");
}

function alertFor(level, { isAuthor, viewerRole }) {
  if (level === RISK_LEVEL.NENHUM) return null;
  if (!isAuthor && viewerRole === "ouvinte") {
    return level === RISK_LEVEL.CRITICO ? LISTENER_RISK_GUIDE : LISTENER_ATTENTION_TIP;
  }
  return level === RISK_LEVEL.CRITICO ? CVV_ALERT_MESSAGE : ATTENTION_SUPPORT_MESSAGE;
}

function moderateMessage(text, senderRole = null, permissions = null) {
  const stripped = String(text || "").trim();
  if (!stripped) {
    return {
      allowed: false,
      abuseKind: ABUSE_KIND.NENHUM,
      abuseDetected: false,
      riskLevel: RISK_LEVEL.NENHUM,
      deliveredText: "",
      feedbackMessage: EMPTY_MESSAGE_FEEDBACK,
      riskAlertMessage: null,
      privacyNotice: null,
    };
  }

  const isListener = senderRole === "ouvinte";
  const censorPhone = isListener && permissions ? Boolean(permissions.censor_phone) : true;
  const censorSelfName = isListener && permissions ? !permissions.public_name : true;
  const allowContactRequest =
    isListener && permissions ? Boolean(permissions.allow_contact_request) : false;

  const privacy = scanPersonalData(stripped, { censorPhone, censorSelfName });
  const normalized = normalizeText(stripped);
  let riskLevel = assessRisk(normalized, stripped);

  if (isListener && privacy.contactRequest && !allowContactRequest) {
    return {
      allowed: false,
      abuseKind: ABUSE_KIND.ABSOLUTO,
      abuseDetected: true,
      riskLevel,
      deliveredText: "",
      feedbackMessage: CONTACT_REQUEST_BLOCK_MESSAGE,
      riskAlertMessage: null,
      privacyNotice: null,
    };
  }

  let abuseKind = ABUSE_KIND.NENHUM;
  if (
    ABUSE_EMOJIS.some((emoji) => stripped.includes(emoji)) ||
    ABSOLUTE_PATTERNS.some((pattern) => pattern.test(normalized))
  ) {
    abuseKind = ABUSE_KIND.ABSOLUTO;
  } else {
    const direction = insultDirection(normalized);
    if (direction?.kind === "insulto") {
      abuseKind = ABUSE_KIND.INSULTO;
    } else if (direction?.kind === "atencao") {
      riskLevel = Math.max(riskLevel, RISK_LEVEL.ATENCAO);
    }
    if (abuseKind === ABUSE_KIND.NENHUM && matchesProfanity(normalized)) {
      abuseKind = ABUSE_KIND.PALAVRAO;
    }
  }

  const ownAlert = alertFor(riskLevel, { isAuthor: true, viewerRole: senderRole });

  if (abuseKind === ABUSE_KIND.ABSOLUTO || abuseKind === ABUSE_KIND.INSULTO) {
    return {
      allowed: false,
      abuseKind,
      abuseDetected: true,
      riskLevel,
      deliveredText: "",
      feedbackMessage: ABUSE_BLOCK_MESSAGE,
      riskAlertMessage: ownAlert,
      privacyNotice: null,
    };
  }

  let delivered = privacy.maskedText;
  if (abuseKind === ABUSE_KIND.PALAVRAO) {
    if (riskLevel === RISK_LEVEL.NENHUM) {
      return {
        allowed: false,
        abuseKind,
        abuseDetected: true,
        riskLevel,
        deliveredText: "",
        feedbackMessage: ABUSE_BLOCK_MESSAGE,
        riskAlertMessage: null,
        privacyNotice: null,
      };
    }
    delivered = maskProfanity(delivered);
  }

  return {
    allowed: true,
    abuseKind,
    abuseDetected: abuseKind !== ABUSE_KIND.NENHUM,
    riskLevel,
    deliveredText: delivered,
    feedbackMessage: null,
    riskAlertMessage: ownAlert,
    privacyNotice: privacy.piiFound ? PRIVACY_NOTICE : null,
  };
}

// ---------------------------------------------------------------------------
// Identidade, helpers e Web Crypto
// ---------------------------------------------------------------------------
function normalizeTopic(rawTopic) {
  if (!rawTopic) return "nao_definido";
  const key = String(rawTopic).trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(SESSION_TOPICS, key) ? key : "nao_definido";
}

function topicLabel(topic) {
  return SESSION_TOPICS[topic] || SESSION_TOPICS.nao_definido;
}

function parseUrgency(rawUrgency) {
  const value = String(rawUrgency || "").trim().toLowerCase();
  return value === "agora" || value === "urgente" ? URGENCY.AGORA : URGENCY.NORMAL;
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function hourBucket(epochSeconds) {
  const date = new Date(epochSeconds * 1000);
  date.setUTCMinutes(0, 0, 0);
  return date.toISOString().replace(/\.\d{3}Z$/, "Z").replace(/:\d{2}:\d{2}Z$/, ":00Z");
}

function isoUtcNow() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64ToBytes(encoded) {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function generateUrlSafeToken(numBytes = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(numBytes));
  return bytesToBase64Url(bytes);
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ba = enc.encode(String(a || ""));
  const bb = enc.encode(String(b || ""));
  const maxLen = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (ba[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

async function generateParticipant(rawRole, customAlias = null) {
  const role = String(rawRole || "").trim().toLowerCase();
  if (role !== "estudante" && role !== "ouvinte") {
    throw new Error("INVALID_ROLE");
  }
  const token = generateUrlSafeToken(32);
  const tokenHash = await sha256Hex(token);
  const cleanCustom = String(customAlias || "").trim().replace(/\s+/g, " ").slice(0, 60);
  let alias = cleanCustom;
  if (!alias) {
    const aliasDigest = await sha256Hex(crypto.randomUUID());
    const prefix = role === "estudante" ? "EST" : "OUV";
    alias = `${prefix}-${aliasDigest.slice(0, 6).toUpperCase()}`;
  }
  return {
    token,
    user_id: tokenHash,
    alias,
    role,
  };
}

function generateSessionKeyB64() {
  return bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
}

async function importAesKey(keyB64) {
  return crypto.subtle.importKey("raw", base64ToBytes(keyB64), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptText(keyB64, plaintext) {
  const key = await importAesKey(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return `v1:${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(encrypted))}`;
}

async function decryptText(keyB64, token) {
  if (!token.startsWith("v1:") || !token.includes(".")) {
    throw new Error("Token criptográfico inválido.");
  }
  const [ivB64, cipherB64] = token.slice(3).split(".", 2);
  const key = await importAesKey(keyB64);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(ivB64) },
    key,
    base64ToBytes(cipherB64)
  );
  return new TextDecoder().decode(decrypted);
}

// ---------------------------------------------------------------------------
// Parsing de requisição e token
// ---------------------------------------------------------------------------
async function readJsonBody(request, required = true) {
  const raw = await request.text();
  if (raw.length > MAX_REQUEST_BODY_BYTES) {
    throw new Error("Requisição grande demais.");
  }
  if (!raw.trim()) {
    if (required) return {};
    return {};
  }
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("O corpo JSON deve ser um objeto.");
  }
  return parsed;
}

function extractRawToken(request, body = null) {
  const headerToken = request.headers.get("X-Apoio-Token");
  const candidate = headerToken || (body && body.token) || "";
  return String(candidate).trim().slice(0, 128);
}

function extractAdminToken(request, body = null) {
  const headerToken = request.headers.get("X-Admin-Token");
  const candidate = headerToken || (body && body.admin_token) || "";
  return String(candidate).trim().slice(0, 128);
}

function normalizePermissions(raw) {
  const obj = raw && typeof raw === "object" ? raw : {};
  return {
    public_name: Boolean(obj.public_name ?? false),
    censor_phone: obj.censor_phone === undefined ? true : Boolean(obj.censor_phone),
    allow_contact_request: Boolean(obj.allow_contact_request ?? false),
  };
}

function mapListenerRow(row) {
  return {
    id: String(row.listener_id),
    name: String(row.name),
    access_code: String(row.access_code),
    active: Boolean(row.active),
    permissions: {
      public_name: Boolean(row.public_name),
      censor_phone: Boolean(row.censor_phone),
      allow_contact_request: Boolean(row.allow_contact_request),
    },
    created_at: Number(row.created_at),
    updated_at: Number(row.updated_at),
  };
}

function parseListenerPermissionsJson(raw) {
  if (!raw) return normalizePermissions(null);
  try {
    return normalizePermissions(JSON.parse(raw));
  } catch (_) {
    return normalizePermissions(null);
  }
}

// ---------------------------------------------------------------------------
// Estatísticas, auditoria e ciclo de vida no D1
// ---------------------------------------------------------------------------
async function getQueueStats(db) {
  const rows = await db
    .prepare(
      `SELECT role, COUNT(*) AS total
       FROM participants
       WHERE status = 'waiting'
       GROUP BY role`
    )
    .all();

  let waitingStudents = 0;
  let waitingListeners = 0;
  for (const row of rows.results || []) {
    if (row.role === "estudante") waitingStudents = Number(row.total || 0);
    if (row.role === "ouvinte") waitingListeners = Number(row.total || 0);
  }
  return {
    waiting_students: waitingStudents,
    waiting_listeners: waitingListeners,
  };
}

async function getFeedbackSummary(db) {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS total, COALESCE(SUM(helped), 0) AS helped_yes
       FROM anonymous_feedback`
    )
    .first();
  const total = Number(row?.total || 0);
  const yes = Number(row?.helped_yes || 0);
  return {
    total,
    helped_yes: yes,
    helped_no: total - yes,
  };
}

async function getArchiveStats(db) {
  const [row, topicRows] = await Promise.all([
    db
      .prepare(
        `SELECT
           COUNT(*) AS total_sessions,
           COALESCE(SUM(purged_messages), 0) AS total_messages_purged,
           COALESCE(SUM(risk_alert_triggered), 0) AS total_risk_alerts,
           COALESCE(SUM(attention_signal), 0) AS total_attention,
           COALESCE(SUM(CASE WHEN ended_reason = 'reported' THEN 1 ELSE 0 END), 0) AS total_reports,
           COALESCE(SUM(CASE WHEN ended_reason = 'expired_inactivity' THEN 1 ELSE 0 END), 0) AS total_expired,
           COALESCE(AVG(
             CASE
               WHEN duration_minutes > 0 THEN duration_minutes
               WHEN duration_seconds > 0 THEN duration_seconds / 60.0
               ELSE 0
             END
           ), 0.0) AS avg_duration_minutes
         FROM session_summaries`
      )
      .first(),
    db
      .prepare(
        `SELECT topic, COUNT(*) AS total
         FROM session_summaries
         GROUP BY topic`
      )
      .all(),
  ]);

  const counts = {};
  for (const key of Object.keys(SESSION_TOPICS)) {
    counts[key] = 0;
  }
  for (const tRow of topicRows.results || []) {
    const key = normalizeTopic(tRow.topic);
    counts[key] = (counts[key] || 0) + Number(tRow.total || 0);
  }

  return {
    total_sessions: Number(row?.total_sessions || 0),
    total_messages_purged: Number(row?.total_messages_purged || 0),
    total_risk_alerts: Number(row?.total_risk_alerts || 0),
    total_attention_signals: Number(row?.total_attention || 0),
    total_reports: Number(row?.total_reports || 0),
    total_expired: Number(row?.total_expired || 0),
    avg_duration_minutes: Math.round(Number(row?.avg_duration_minutes || 0) * 10) / 10,
    topics_breakdown: Object.keys(SESSION_TOPICS).map((key) => ({
      topic: key,
      label: topicLabel(key),
      count: counts[key] || 0,
    })),
  };
}

async function getAuditStats(db) {
  const [sessRow, msgRow, partRow, queue] = await Promise.all([
    db.prepare(`SELECT COUNT(*) AS total FROM sessions`).first(),
    db.prepare(`SELECT COUNT(*) AS total FROM messages`).first(),
    db.prepare(`SELECT COUNT(*) AS total FROM participants`).first(),
    getQueueStats(db),
  ]);
  const activeSessions = Number(sessRow?.total || 0);
  return {
    active_sessions: activeSessions,
    stored_messages: Number(msgRow?.total || 0),
    active_cipher_keys: activeSessions,
    participants_in_memory: Number(partRow?.total || 0),
    ...queue,
  };
}

function mapSummaryRow(row) {
  const topic = normalizeTopic(row.topic);
  const startedHour = row.started_hour || hourBucket(Number(row.started_at || 0));
  const durationMinutes =
    Number(row.duration_minutes || 0) ||
    (Number(row.duration_seconds || 0) > 0 ? Math.ceil(Number(row.duration_seconds) / 60) : 0);
  return {
    summary_id: row.summary_id,
    started_hour: startedHour,
    duration_minutes: durationMinutes,
    message_count: Number(row.message_count || 0),
    risk_alert_triggered: Boolean(row.risk_alert_triggered),
    attention_signal: Boolean(row.attention_signal),
    cipher_backend: row.cipher_backend,
    topic,
    topic_label: topicLabel(topic),
    ended_reason: row.ended_reason || "normal",
  };
}

async function checkRateLimit(db, actorKey) {
  const now = Date.now() / 1000;
  const existing = await db
    .prepare(`SELECT window_start, request_count FROM rate_limits WHERE actor_key = ?`)
    .bind(actorKey)
    .first();

  if (!existing || now - Number(existing.window_start) >= RATE_LIMIT_WINDOW_SECONDS) {
    await db
      .prepare(
        `INSERT OR REPLACE INTO rate_limits (actor_key, window_start, request_count)
         VALUES (?, ?, 1)`
      )
      .bind(actorKey, now)
      .run();
    return true;
  }

  const count = Number(existing.request_count || 0);
  if (count >= RATE_LIMIT_MAX_MESSAGES) {
    return false;
  }

  await db
    .prepare(`UPDATE rate_limits SET request_count = ? WHERE actor_key = ?`)
    .bind(count + 1, actorKey)
    .run();
  return true;
}

async function finalizeSessionEnd(env, session, reason = "normal", actorRole = "sistema") {
  const safeReason = ["normal", "reported", "expired_inactivity", "partner_left"].includes(reason)
    ? reason
    : "normal";
  const safeActorRole =
    safeReason === "expired_inactivity"
      ? "sistema"
      : ["estudante", "ouvinte", "sistema"].includes(actorRole)
        ? actorRole
        : "sistema";

  const msgStats = await env.DB.prepare(
    `SELECT COUNT(*) AS msg_count,
            COALESCE(MAX(CASE WHEN risk_level > 0 THEN risk_level ELSE risk_alert * 2 END), 0) AS max_risk
     FROM messages
     WHERE session_id = ?`
  )
    .bind(session.session_id)
    .first();

  const endedAt = Date.now() / 1000;
  const startedAt = Number(session.created_at);
  const elapsed = Math.max(0, endedAt - startedAt);
  const durationMinutes = elapsed > 0 ? Math.ceil(elapsed / 60) : 0;
  const durationSeconds = Math.round(elapsed * 1000) / 1000;
  const msgCount = Number(msgStats?.msg_count || 0);
  const maxRisk = Number(msgStats?.max_risk || 0);
  const riskAlertTriggered = maxRisk >= RISK_LEVEL.CRITICO;
  const attentionSignal = maxRisk >= RISK_LEVEL.ATENCAO;
  const summaryId = (await sha256Hex(`${session.session_id}:${endedAt}`)).slice(0, 16);
  const sessionTopic = normalizeTopic(session.topic);
  const startedHour = hourBucket(startedAt);

  const feedbackToken = generateUrlSafeToken(16);
  const feedbackTokenHash = await sha256Hex(feedbackToken);
  const forgetAt = endedAt + ENDED_META_RETENTION_SECONDS;

  const summary = {
    summary_id: summaryId,
    started_hour: startedHour,
    duration_minutes: durationMinutes,
    message_count: msgCount,
    risk_alert_triggered: riskAlertTriggered,
    attention_signal: attentionSignal,
    cipher_backend: session.cipher_backend,
    topic: sessionTopic,
    topic_label: topicLabel(sessionTopic),
    ended_reason: safeReason,
  };

  await env.DB.batch([
    env.DB.prepare(`DELETE FROM messages WHERE session_id = ?`).bind(session.session_id),
    env.DB.prepare(`DELETE FROM sessions WHERE session_id = ?`).bind(session.session_id),
    env.DB.prepare(
      `INSERT INTO feedback_tokens (token_hash, expires_at) VALUES (?, ?)`
    ).bind(feedbackTokenHash, forgetAt),
    env.DB.prepare(
      `UPDATE participants
       SET status = 'ended', session_id = NULL, ended_by_role = ?, ended_reason = ?,
           feedback_token = CASE WHEN role = 'estudante' THEN ? ELSE NULL END,
           forget_at = ?
       WHERE user_id IN (?, ?)`
    ).bind(
      safeActorRole,
      safeReason,
      feedbackToken,
      forgetAt,
      session.student_id,
      session.listener_id
    ),
    env.DB.prepare(
      `INSERT OR REPLACE INTO session_summaries (
         summary_id, started_at, ended_at, duration_seconds, duration_minutes, started_hour,
         message_count, purged_messages, risk_alert_triggered, attention_signal,
         cipher_backend, topic, ended_reason
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      summary.summary_id,
      startedAt,
      endedAt,
      durationSeconds,
      summary.duration_minutes,
      summary.started_hour,
      summary.message_count,
      summary.message_count,
      summary.risk_alert_triggered ? 1 : 0,
      summary.attention_signal ? 1 : 0,
      summary.cipher_backend,
      summary.topic,
      summary.ended_reason
    ),
  ]);

  if (env.ARCHIVE_BUCKET) {
    const compactStamp = isoUtcNow().replace(/[-:]/g, "");
    const objectKey = `sessions/session_${compactStamp}_${summary.summary_id}.json`;
    await env.ARCHIVE_BUCKET.put(
      objectKey,
      JSON.stringify(
        {
          schema_version: 2,
          privacy_note: "Resumo anonimo: sem dados pessoais, sem identificadores e sem mensagens.",
          session: summary,
        },
        null,
        2
      ),
      { httpMetadata: { contentType: "application/json; charset=utf-8" } }
    );
  }

  return {
    purged_messages: msgCount,
    remaining_messages: 0,
    ended_by_role: safeActorRole,
    ended_reason: safeReason,
    feedback_token: feedbackToken,
    summary,
  };
}

async function cleanupExpired(env) {
  const now = Date.now() / 1000;
  const inactivityCutoff = now - INACTIVITY_TIMEOUT_SECONDS;
  const heartbeatCutoff = now - HEARTBEAT_TIMEOUT_SECONDS;

  const expiredSessions = await env.DB.prepare(
    `SELECT session_id, student_id, listener_id, created_at, cipher_backend, topic
     FROM sessions
     WHERE (CASE WHEN last_activity_at > 0 THEN last_activity_at ELSE created_at END) < ?
     LIMIT 20`
  )
    .bind(inactivityCutoff)
    .all();

  for (const session of expiredSessions.results || []) {
    await finalizeSessionEnd(env, session, "expired_inactivity", "sistema");
  }

  const silentPaired = await env.DB.prepare(
    `SELECT user_id, role, session_id
     FROM participants
     WHERE status = 'paired'
       AND session_id IS NOT NULL
       AND (CASE WHEN last_seen > 0 THEN last_seen ELSE created_at END) < ?
     LIMIT 20`
  )
    .bind(heartbeatCutoff)
    .all();

  const handledSessions = new Set();
  for (const actor of silentPaired.results || []) {
    if (handledSessions.has(actor.session_id)) continue;
    handledSessions.add(actor.session_id);
    const session = await env.DB.prepare(
      `SELECT session_id, student_id, listener_id, created_at, cipher_backend, topic
       FROM sessions
       WHERE session_id = ?`
    )
      .bind(actor.session_id)
      .first();
    if (session) {
      await finalizeSessionEnd(env, session, "partner_left", actor.role);
    }
  }

  await env.DB.batch([
    env.DB.prepare(
      `DELETE FROM participants
       WHERE status = 'waiting'
         AND (CASE WHEN last_seen > 0 THEN last_seen ELSE created_at END) < ?`
    ).bind(heartbeatCutoff),
    env.DB.prepare(
      `DELETE FROM participants
       WHERE status = 'ended' AND forget_at IS NOT NULL AND forget_at <= ?`
    ).bind(now),
    env.DB.prepare(`DELETE FROM feedback_tokens WHERE expires_at <= ?`).bind(now),
    env.DB.prepare(`DELETE FROM admin_sessions WHERE expires_at <= ?`).bind(now),
    env.DB.prepare(`DELETE FROM rate_limits WHERE window_start < ?`).bind(now - 60),
  ]);
}

// ---------------------------------------------------------------------------
// Handlers das rotas /api/*
// ---------------------------------------------------------------------------
async function handleJoin(request, env) {
  const data = await readJsonBody(request);
  const rawRole = String(data.role || "").trim().toLowerCase();
  if (rawRole !== "estudante" && rawRole !== "ouvinte") {
    return jsonResponse({ error: "Papel inválido. Escolha 'estudante' ou 'ouvinte'." }, 400);
  }

  let listenerPermissions = normalizePermissions(null);
  let customAlias = null;

  if (rawRole === "ouvinte") {
    const providedCode = String(data.listener_code || "").trim();
    const rowsRes = await env.DB.prepare(`SELECT * FROM listeners`).all();
    let matchedProfile = null;
    for (const row of rowsRes.results || []) {
      if (timingSafeEqualStr(providedCode, String(row.access_code || ""))) {
        matchedProfile = mapListenerRow(row);
      }
    }

    if (matchedProfile) {
      if (!matchedProfile.active) {
        return jsonResponse(
          { error: "Seu código de ouvinte está desativado. Procure a psicóloga responsável." },
          403
        );
      }
      listenerPermissions = matchedProfile.permissions;
      if (listenerPermissions.public_name) {
        customAlias = matchedProfile.name;
      }
    } else {
      const expectedCode = String(env.APOIO_CODIGO_OUVINTE ?? DEFAULT_LISTENER_CODE).trim();
      if (expectedCode && !timingSafeEqualStr(providedCode, expectedCode)) {
        return jsonResponse(
          { error: "Código de ouvinte inválido. Peça o código à coordenação do projeto." },
          403
        );
      }
    }
  }

  await cleanupExpired(env);

  const queueCounts = await getQueueStats(env.DB);
  const currentQueueSize =
    rawRole === "estudante" ? queueCounts.waiting_students : queueCounts.waiting_listeners;
  if (currentQueueSize >= MAX_QUEUE_SIZE) {
    return jsonResponse(
      { error: "A fila está cheia no momento. Tente novamente em instantes." },
      503
    );
  }

  const participant = await generateParticipant(rawRole, customAlias);
  const participantTopic = normalizeTopic(data.topic);
  const urgency = rawRole === "estudante" ? parseUrgency(data.urgency) : URGENCY.NORMAL;
  const now = Date.now() / 1000;
  const partnerRole = rawRole === "estudante" ? "ouvinte" : "estudante";
  const permissionsJson = rawRole === "ouvinte" ? JSON.stringify(listenerPermissions) : null;

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const partner = await env.DB.prepare(
      `SELECT user_id, alias, role, topic
       FROM participants
       WHERE role = ? AND status = 'waiting'
       ORDER BY urgency ASC, created_at ASC, rowid ASC
       LIMIT 1`
    )
      .bind(partnerRole)
      .first();

    if (!partner) break;

    const sessionId = crypto.randomUUID().replaceAll("-", "");
    const claim = await env.DB.prepare(
      `UPDATE participants
       SET status = 'paired', session_id = ?
       WHERE user_id = ? AND status = 'waiting'`
    )
      .bind(sessionId, partner.user_id)
      .run();

    if ((claim.meta?.changes || 0) !== 1) continue;

    const student = rawRole === "estudante" ? participant : partner;
    const listener = rawRole === "ouvinte" ? participant : partner;
    const studentTopic = rawRole === "estudante" ? participantTopic : normalizeTopic(partner.topic);
    const listenerTopic = rawRole === "ouvinte" ? participantTopic : normalizeTopic(partner.topic);
    const chosenTopic = studentTopic !== "nao_definido" ? studentTopic : listenerTopic;
    const sessionKey = generateSessionKeyB64();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO sessions (
           session_id, student_id, student_alias,
           listener_id, listener_alias, session_key, cipher_backend,
           created_at, topic, last_activity_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        sessionId,
        student.user_id,
        student.alias,
        listener.user_id,
        listener.alias,
        sessionKey,
        CIPHER_BACKEND,
        now,
        chosenTopic,
        now
      ),
      env.DB.prepare(
        `INSERT INTO participants (
           user_id, alias, role, status, session_id, created_at, topic, urgency, last_seen, listener_permissions
         ) VALUES (?, ?, ?, 'paired', ?, ?, ?, ?, ?, ?)`
      ).bind(
        participant.user_id,
        participant.alias,
        participant.role,
        sessionId,
        now,
        participantTopic,
        urgency,
        now,
        permissionsJson
      ),
    ]);

    return jsonResponse({
      token: participant.token,
      alias: participant.alias,
      role: participant.role,
      status: "paired",
      queue_position: null,
      partner_alias: partner.alias,
      cipher_backend: CIPHER_BACKEND,
      topic: chosenTopic,
      topic_label: topicLabel(chosenTopic),
      ...(rawRole === "ouvinte" ? { permissions: listenerPermissions } : {}),
    });
  }

  await env.DB.prepare(
    `INSERT INTO participants (
       user_id, alias, role, status, session_id, created_at, topic, urgency, last_seen, listener_permissions
     ) VALUES (?, ?, ?, 'waiting', NULL, ?, ?, ?, ?, ?)`
  )
    .bind(
      participant.user_id,
      participant.alias,
      participant.role,
      now,
      participantTopic,
      urgency,
      now,
      permissionsJson
    )
    .run();

  const posRow = await env.DB.prepare(
    `SELECT COUNT(*) AS pos
     FROM participants
     WHERE role = ? AND status = 'waiting'
       AND (urgency < ? OR (urgency = ? AND created_at <= ?))`
  )
    .bind(participant.role, urgency, urgency, now)
    .first();

  return jsonResponse({
    token: participant.token,
    alias: participant.alias,
    role: participant.role,
    status: "waiting",
    queue_position: Number(posRow?.pos || 1),
    topic: participantTopic,
    topic_label: topicLabel(participantTopic),
    ...(rawRole === "ouvinte" ? { permissions: listenerPermissions } : {}),
  });
}

async function handleStatus(request, env) {
  await cleanupExpired(env);
  const rawToken = extractRawToken(request);
  if (!rawToken) return jsonResponse({ status: "unknown" });

  const tokenHash = await sha256Hex(rawToken);
  const participant = await env.DB.prepare(
    `SELECT user_id, alias, role, status, session_id, created_at, topic, urgency,
            ended_by_role, ended_reason, feedback_token, listener_permissions
     FROM participants
     WHERE user_id = ?`
  )
    .bind(tokenHash)
    .first();

  if (!participant) return jsonResponse({ status: "unknown" });

  const now = Date.now() / 1000;
  await env.DB.prepare(`UPDATE participants SET last_seen = ? WHERE user_id = ?`)
    .bind(now, tokenHash)
    .run();

  const base = {
    alias: participant.alias,
    role: participant.role,
    ...(participant.role === "ouvinte"
      ? { permissions: parseListenerPermissionsJson(participant.listener_permissions) }
      : {}),
  };

  if (participant.status === "ended") {
    return jsonResponse({
      ...base,
      status: "ended",
      ended_by_role: participant.ended_by_role || null,
      ended_reason: participant.ended_reason || "normal",
      feedback_token: participant.role === "estudante" ? participant.feedback_token || null : null,
    });
  }

  if (participant.status === "paired" && participant.session_id) {
    const session = await env.DB.prepare(
      `SELECT session_id, student_alias, listener_alias, cipher_backend, topic
       FROM sessions
       WHERE session_id = ?`
    )
      .bind(participant.session_id)
      .first();

    if (session) {
      const partnerAlias =
        participant.role === "estudante" ? session.listener_alias : session.student_alias;
      const sTopic = normalizeTopic(session.topic);
      return jsonResponse({
        ...base,
        status: "paired",
        partner_alias: partnerAlias,
        cipher_backend: session.cipher_backend,
        topic: sTopic,
        topic_label: topicLabel(sTopic),
      });
    }
  }

  if (participant.status === "waiting") {
    const posRow = await env.DB.prepare(
      `SELECT COUNT(*) AS pos
       FROM participants
       WHERE role = ? AND status = 'waiting'
         AND (urgency < ? OR (urgency = ? AND created_at <= ?))`
    )
      .bind(participant.role, participant.urgency, participant.urgency, participant.created_at)
      .first();
    const queue = await getQueueStats(env.DB);
    const pTopic = normalizeTopic(participant.topic);
    return jsonResponse({
      ...base,
      status: "waiting",
      queue_position: Number(posRow?.pos || 1),
      topic: pTopic,
      topic_label: topicLabel(pTopic),
      ...queue,
    });
  }

  return jsonResponse({ status: "unknown" });
}

async function handleLeave(request, env) {
  const body = await readJsonBody(request, false);
  const rawToken = extractRawToken(request, body);
  if (!rawToken) return jsonResponse({ removed: false });

  const tokenHash = await sha256Hex(rawToken);
  const participant = await env.DB.prepare(
    `SELECT user_id, role, status, session_id FROM participants WHERE user_id = ?`
  )
    .bind(tokenHash)
    .first();

  if (!participant) return jsonResponse({ removed: false });

  if (participant.status === "paired" && participant.session_id) {
    const session = await env.DB.prepare(
      `SELECT session_id, student_id, listener_id, created_at, cipher_backend, topic
       FROM sessions
       WHERE session_id = ?`
    )
      .bind(participant.session_id)
      .first();
    if (session) {
      await finalizeSessionEnd(env, session, "partner_left", participant.role);
      return jsonResponse({ removed: true });
    }
  }

  const res = await env.DB.prepare(
    `DELETE FROM participants WHERE user_id = ? AND status = 'waiting'`
  )
    .bind(tokenHash)
    .run();
  return jsonResponse({ removed: (res.meta?.changes || 0) > 0 });
}

async function loadActiveParticipantAndSession(env, rawToken) {
  if (!rawToken) {
    return { error: jsonResponse({ error: "Participante desconhecido ou sessão já apagada." }, 404) };
  }
  const tokenHash = await sha256Hex(rawToken);
  const participant = await env.DB.prepare(
    `SELECT user_id, alias, role, status, session_id, ended_by_role, ended_reason,
            feedback_token, listener_permissions
     FROM participants
     WHERE user_id = ?`
  )
    .bind(tokenHash)
    .first();

  if (!participant) {
    return { error: jsonResponse({ error: "Participante desconhecido ou sessão já apagada." }, 404) };
  }

  const now = Date.now() / 1000;
  await env.DB.prepare(`UPDATE participants SET last_seen = ? WHERE user_id = ?`)
    .bind(now, tokenHash)
    .run();

  if (participant.status !== "paired" || !participant.session_id) {
    return { participant, session: null };
  }

  const session = await env.DB.prepare(
    `SELECT session_id, student_id, student_alias, listener_id, listener_alias,
            session_key, cipher_backend, created_at, topic,
            student_typing_until, listener_typing_until
     FROM sessions
     WHERE session_id = ?`
  )
    .bind(participant.session_id)
    .first();

  return { participant, session: session || null };
}

async function handleTyping(request, env) {
  const data = await readJsonBody(request, false);
  const rawToken = extractRawToken(request, data);
  const { error, participant, session } = await loadActiveParticipantAndSession(env, rawToken);
  if (error) return error;
  if (!session) {
    return jsonResponse({ error: "Você não está em uma conversa ativa." }, 409);
  }

  const isTyping = data.typing !== false;
  const now = Date.now() / 1000;
  const until = isTyping ? now + TYPING_INDICATOR_SECONDS : 0;
  const column =
    participant.user_id === session.student_id ? "student_typing_until" : "listener_typing_until";

  await env.DB.prepare(
    `UPDATE sessions SET ${column} = ?, last_activity_at = ? WHERE session_id = ?`
  )
    .bind(until, now, session.session_id)
    .run();

  return jsonResponse({ ok: true });
}

async function handlePostMessage(request, env) {
  const data = await readJsonBody(request);
  const rawToken = extractRawToken(request, data);
  const text = String(data.text ?? "");
  if (text.length > MAX_MESSAGE_LENGTH) {
    return jsonResponse(
      { error: `A mensagem pode ter no máximo ${MAX_MESSAGE_LENGTH} caracteres.` },
      400
    );
  }

  const { error, participant, session } = await loadActiveParticipantAndSession(env, rawToken);
  if (error) return error;
  if (!session) {
    return jsonResponse({ error: "Você não está em uma conversa ativa." }, 409);
  }

  const allowedByRate = await checkRateLimit(env.DB, participant.user_id);
  if (!allowedByRate) {
    return jsonResponse(
      { error: "Muitas mensagens em pouco tempo. Aguarde alguns segundos." },
      429
    );
  }

  const typingColumn =
    participant.role === "estudante" ? "student_typing_until" : "listener_typing_until";
  const createdAt = Date.now() / 1000;

  await env.DB.prepare(`UPDATE sessions SET ${typingColumn} = 0 WHERE session_id = ?`)
    .bind(session.session_id)
    .run();

  const listenerPermissions =
    participant.role === "ouvinte"
      ? parseListenerPermissionsJson(participant.listener_permissions)
      : null;
  const moderation = moderateMessage(text, participant.role, listenerPermissions);
  if (!moderation.allowed) {
    return jsonResponse({
      allowed: false,
      abuse_detected: moderation.abuseDetected,
      risk_level: moderation.riskLevel,
      feedback_message: moderation.feedbackMessage,
      risk_alert_message: moderation.riskAlertMessage,
      privacy_notice: null,
      message: null,
    });
  }

  const ciphertext = await encryptText(session.session_key, moderation.deliveredText);
  const [insertRes] = await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO messages (
         session_id, sender_id, sender_alias, sender_role,
         ciphertext, risk_alert, risk_level, e2ee, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).bind(
      session.session_id,
      participant.user_id,
      participant.alias,
      participant.role,
      ciphertext,
      moderation.riskLevel >= RISK_LEVEL.CRITICO ? 1 : 0,
      moderation.riskLevel,
      createdAt
    ),
    env.DB.prepare(`UPDATE sessions SET last_activity_at = ? WHERE session_id = ?`).bind(
      createdAt,
      session.session_id
    ),
  ]);

  return jsonResponse({
    allowed: true,
    abuse_detected: false,
    risk_level: moderation.riskLevel,
    feedback_message: null,
    risk_alert_message: moderation.riskAlertMessage,
    privacy_notice: moderation.privacyNotice,
    message: {
      id: Number(insertRes.meta?.last_row_id || 0),
      is_mine: true,
      sender_alias: participant.alias,
      sender_role: participant.role,
      content: moderation.deliveredText,
      risk_level: moderation.riskLevel,
      created_at: createdAt,
    },
  });
}

async function handleGetMessages(request, url, env) {
  await cleanupExpired(env);
  const rawToken = extractRawToken(request);
  const afterRaw = url.searchParams.get("after_id") || "0";
  const parsedAfter = Number.parseInt(afterRaw, 10);
  const afterId = Number.isNaN(parsedAfter) ? 0 : parsedAfter;

  const { error, participant, session } = await loadActiveParticipantAndSession(env, rawToken);
  if (error) return error;

  if (participant.status === "ended" || !session) {
    return jsonResponse({
      active: false,
      messages: [],
      ended_by_role: participant.ended_by_role || null,
      ended_reason: participant.ended_reason || "normal",
      feedback_token: participant.role === "estudante" ? participant.feedback_token || null : null,
    });
  }

  const now = Date.now() / 1000;
  const partnerTypingUntil =
    participant.user_id === session.student_id
      ? Number(session.listener_typing_until || 0)
      : Number(session.student_typing_until || 0);
  const partnerTyping = partnerTypingUntil > now;

  const rows = await env.DB.prepare(
    `SELECT id, sender_id, sender_alias, sender_role, ciphertext, risk_alert, risk_level, created_at
     FROM messages
     WHERE session_id = ? AND id > ?
     ORDER BY id ASC`
  )
    .bind(session.session_id, afterId)
    .all();

  const messages = [];
  let worstLevel = RISK_LEVEL.NENHUM;
  let worstSenderId = null;

  for (const row of rows.results || []) {
    const content = await decryptText(session.session_key, row.ciphertext);
    const level = Number(row.risk_level || (row.risk_alert ? RISK_LEVEL.CRITICO : 0));
    if (level > worstLevel) {
      worstLevel = level;
      worstSenderId = row.sender_id;
    }
    messages.push({
      id: Number(row.id),
      is_mine: row.sender_id === participant.user_id,
      sender_alias: row.sender_alias,
      sender_role: row.sender_role,
      content,
      risk_level: level,
      created_at: Number(row.created_at),
    });
  }

  const alertMessage =
    worstLevel > RISK_LEVEL.NENHUM
      ? alertFor(worstLevel, {
          isAuthor: worstSenderId === participant.user_id,
          viewerRole: participant.role,
        })
      : null;

  return jsonResponse({
    active: true,
    partner_typing: partnerTyping,
    risk_alert_level: worstLevel,
    risk_alert_message: alertMessage,
    messages,
  });
}

async function handleEndOrReport(request, env, reason = "normal") {
  const data = await readJsonBody(request, false);
  const rawToken = extractRawToken(request, data);
  const { error, participant, session } = await loadActiveParticipantAndSession(env, rawToken);
  if (error) return error;
  if (!session) {
    return jsonResponse({ error: "Você não está em uma conversa ativa." }, 409);
  }

  const result = await finalizeSessionEnd(env, session, reason, participant.role);
  const payload = {
    purged_messages: result.purged_messages,
    remaining_messages: result.remaining_messages,
    ended_by_role: result.ended_by_role,
    ended_reason: result.ended_reason,
    feedback_token: participant.role === "estudante" ? result.feedback_token : null,
    summary: result.summary,
  };
  if (reason === "reported") {
    payload.reported = true;
  }
  return jsonResponse(payload);
}

async function handleFeedback(request, env) {
  const data = await readJsonBody(request);
  const feedbackToken = String(data.feedback_token || "").trim();
  if (!feedbackToken) {
    return jsonResponse({ error: "Avaliação já enviada ou expirada." }, 409);
  }

  const now = Date.now() / 1000;
  const tokenHash = await sha256Hex(feedbackToken);
  const consumed = await env.DB.prepare(
    `DELETE FROM feedback_tokens WHERE token_hash = ? AND expires_at >= ?`
  )
    .bind(tokenHash, now)
    .run();

  if ((consumed.meta?.changes || 0) !== 1) {
    return jsonResponse({ error: "Avaliação já enviada ou expirada." }, 409);
  }

  const helped = Boolean(data.helped) ? 1 : 0;
  await env.DB.batch([
    env.DB.prepare(`UPDATE participants SET feedback_token = NULL WHERE feedback_token = ?`).bind(
      feedbackToken
    ),
    env.DB.prepare(`INSERT INTO anonymous_feedback (helped, created_at) VALUES (?, ?)`).bind(
      helped,
      now
    ),
  ]);

  const summary = await getFeedbackSummary(env.DB);
  return jsonResponse({ summary });
}

async function handleExport(url, env) {
  const rawLimit = Number.parseInt(url.searchParams.get("limit") || "200", 10);
  const limit = Number.isNaN(rawLimit) ? 200 : Math.max(1, Math.min(rawLimit, 1000));

  const rows = await env.DB.prepare(
    `SELECT * FROM session_summaries ORDER BY id DESC LIMIT ?`
  )
    .bind(limit)
    .all();

  const payload = {
    exported_at: isoUtcNow(),
    privacy_note: "Exportacao anonima: nenhum dado pessoal, identificador ou mensagem.",
    stats: await getArchiveStats(env.DB),
    feedback: await getFeedbackSummary(env.DB),
    sessions: (rows.results || []).map(mapSummaryRow),
  };

  return jsonResponse(payload, 200, {
    "Content-Disposition": 'attachment; filename="apoio-emocional-sessions.json"',
  });
}

// ---------------------------------------------------------------------------
// Painel administrativo da psicóloga (/api/admin/*)
// ---------------------------------------------------------------------------
async function requireAdminSession(request, env, body = null) {
  const rawToken = extractAdminToken(request, body);
  if (!rawToken) {
    return jsonResponse({ error: "Sessão administrativa expirada ou não autenticada." }, 403);
  }
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now() / 1000;
  const row = await env.DB.prepare(`SELECT expires_at FROM admin_sessions WHERE token_hash = ?`)
    .bind(tokenHash)
    .first();
  if (!row || Number(row.expires_at) <= now) {
    await env.DB.prepare(`DELETE FROM admin_sessions WHERE token_hash = ?`).bind(tokenHash).run();
    return jsonResponse({ error: "Sessão administrativa expirada ou não autenticada." }, 403);
  }
  await env.DB.prepare(`UPDATE admin_sessions SET expires_at = ? WHERE token_hash = ?`)
    .bind(now + ADMIN_SESSION_TTL_SECONDS, tokenHash)
    .run();
  return null;
}

function validateListenerName(raw) {
  const name = String(raw || "").trim().replace(/\s+/g, " ");
  if (name.length < 2 || name.length > 60) {
    return { error: "O nome do ouvinte deve ter entre 2 e 60 caracteres." };
  }
  return { value: name };
}

function validateListenerCode(raw) {
  const code = String(raw || "").trim();
  if (code.length < 3 || code.length > 64) {
    return { error: "O código de acesso deve ter entre 3 e 64 caracteres." };
  }
  return { value: code };
}

async function handleAdminLogin(request, env) {
  const data = await readJsonBody(request);
  const expected = String(env.APOIO_CODIGO_PSICOLOGA ?? DEFAULT_ADMIN_CODE).trim();
  const provided = String(data.admin_code || "").trim();
  if (!expected || !timingSafeEqualStr(provided, expected)) {
    return jsonResponse({ error: "Código administrativo inválido." }, 403);
  }
  const token = generateUrlSafeToken(32);
  const tokenHash = await sha256Hex(token);
  const expiresAt = Date.now() / 1000 + ADMIN_SESSION_TTL_SECONDS;
  await env.DB.prepare(`INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)`)
    .bind(tokenHash, expiresAt)
    .run();
  return jsonResponse({ admin_token: token });
}

async function handleAdminLogout(request, env) {
  const data = await readJsonBody(request, false);
  const rawToken = extractAdminToken(request, data);
  if (rawToken) {
    const tokenHash = await sha256Hex(rawToken);
    await env.DB.prepare(`DELETE FROM admin_sessions WHERE token_hash = ?`).bind(tokenHash).run();
  }
  return jsonResponse({ ok: true });
}

async function handleAdminListListeners(request, env) {
  const authErr = await requireAdminSession(request, env);
  if (authErr) return authErr;
  const rows = await env.DB.prepare(
    `SELECT * FROM listeners ORDER BY created_at DESC, name ASC`
  ).all();
  return jsonResponse({ listeners: (rows.results || []).map(mapListenerRow) });
}

async function handleAdminCreateListener(request, env) {
  const data = await readJsonBody(request);
  const authErr = await requireAdminSession(request, env, data);
  if (authErr) return authErr;

  const nameRes = validateListenerName(data.name);
  if (nameRes.error) return jsonResponse({ error: nameRes.error }, 400);
  const codeRes = validateListenerCode(data.access_code);
  if (codeRes.error) return jsonResponse({ error: codeRes.error }, 400);

  const perms = normalizePermissions(data.permissions);
  const active = data.active === undefined ? true : Boolean(data.active);
  const listenerId = crypto.randomUUID().replaceAll("-", "").slice(0, 12);
  const now = Date.now() / 1000;

  try {
    await env.DB.prepare(
      `INSERT INTO listeners (
         listener_id, name, access_code,
         public_name, censor_phone, allow_contact_request,
         active, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
      .bind(
        listenerId,
        nameRes.value,
        codeRes.value,
        perms.public_name ? 1 : 0,
        perms.censor_phone ? 1 : 0,
        perms.allow_contact_request ? 1 : 0,
        active ? 1 : 0,
        now,
        now
      )
      .run();
  } catch (err) {
    if (String(err?.message || "").toLowerCase().includes("unique")) {
      return jsonResponse({ error: "Já existe um ouvinte cadastrado com este código de acesso." }, 400);
    }
    throw err;
  }

  const created = await env.DB.prepare(`SELECT * FROM listeners WHERE listener_id = ?`)
    .bind(listenerId)
    .first();
  return jsonResponse({ listener: mapListenerRow(created) });
}

async function handleAdminUpdateListener(request, env) {
  const data = await readJsonBody(request);
  const authErr = await requireAdminSession(request, env, data);
  if (authErr) return authErr;

  const listenerId = String(data.id || "").trim();
  const current = await env.DB.prepare(`SELECT * FROM listeners WHERE listener_id = ?`)
    .bind(listenerId)
    .first();
  if (!current) return jsonResponse({ error: "Ouvinte não encontrado." }, 404);

  let nextName = String(current.name);
  if ("name" in data) {
    const nameRes = validateListenerName(data.name);
    if (nameRes.error) return jsonResponse({ error: nameRes.error }, 400);
    nextName = nameRes.value;
  }

  let nextCode = String(current.access_code);
  if ("access_code" in data) {
    const codeRes = validateListenerCode(data.access_code);
    if (codeRes.error) return jsonResponse({ error: codeRes.error }, 400);
    nextCode = codeRes.value;
  }

  const nextPerms =
    data.permissions && typeof data.permissions === "object"
      ? normalizePermissions(data.permissions)
      : mapListenerRow(current).permissions;
  const nextActive = "active" in data ? Boolean(data.active) : Boolean(current.active);
  const now = Date.now() / 1000;

  try {
    await env.DB.prepare(
      `UPDATE listeners
       SET name = ?, access_code = ?,
           public_name = ?, censor_phone = ?, allow_contact_request = ?,
           active = ?, updated_at = ?
       WHERE listener_id = ?`
    )
      .bind(
        nextName,
        nextCode,
        nextPerms.public_name ? 1 : 0,
        nextPerms.censor_phone ? 1 : 0,
        nextPerms.allow_contact_request ? 1 : 0,
        nextActive ? 1 : 0,
        now,
        listenerId
      )
      .run();
  } catch (err) {
    if (String(err?.message || "").toLowerCase().includes("unique")) {
      return jsonResponse({ error: "Já existe outro ouvinte cadastrado com este código de acesso." }, 400);
    }
    throw err;
  }

  const updated = await env.DB.prepare(`SELECT * FROM listeners WHERE listener_id = ?`)
    .bind(listenerId)
    .first();
  return jsonResponse({ listener: mapListenerRow(updated) });
}

async function handleAdminDeleteListener(request, env) {
  const data = await readJsonBody(request);
  const authErr = await requireAdminSession(request, env, data);
  if (authErr) return authErr;

  const listenerId = String(data.id || "").trim();
  const res = await env.DB.prepare(`DELETE FROM listeners WHERE listener_id = ?`)
    .bind(listenerId)
    .run();
  if ((res.meta?.changes || 0) === 0) {
    return jsonResponse({ error: "Ouvinte não encontrado." }, 404);
  }
  return jsonResponse({ deleted: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (request.method === "GET" && (pathname === "/api/health" || pathname === "/api/stats")) {
        await cleanupExpired(env);
        const [queue, feedback, stats] = await Promise.all([
          getQueueStats(env.DB),
          getFeedbackSummary(env.DB),
          getArchiveStats(env.DB),
        ]);
        return jsonResponse({ status: "ok", queue, feedback, stats });
      }

      if (request.method === "GET" && pathname === "/api/audit") {
        await cleanupExpired(env);
        return jsonResponse({ audit: await getAuditStats(env.DB) });
      }

      if (request.method === "GET" && pathname === "/api/sessions/export") {
        return await handleExport(url, env);
      }

      if (request.method === "GET" && pathname === "/api/status") {
        return await handleStatus(request, env);
      }

      if (request.method === "GET" && pathname === "/api/messages") {
        return await handleGetMessages(request, url, env);
      }

      if (request.method === "POST" && pathname === "/api/join") {
        return await handleJoin(request, env);
      }

      if (request.method === "POST" && pathname === "/api/leave") {
        return await handleLeave(request, env);
      }

      if (request.method === "POST" && pathname === "/api/typing") {
        return await handleTyping(request, env);
      }

      if (request.method === "POST" && pathname === "/api/messages") {
        return await handlePostMessage(request, env);
      }

      if (request.method === "POST" && pathname === "/api/end") {
        return await handleEndOrReport(request, env, "normal");
      }

      if (request.method === "POST" && pathname === "/api/report") {
        return await handleEndOrReport(request, env, "reported");
      }

      if (request.method === "POST" && pathname === "/api/feedback") {
        return await handleFeedback(request, env);
      }

      if (request.method === "POST" && pathname === "/api/admin/login") {
        return await handleAdminLogin(request, env);
      }

      if (request.method === "POST" && pathname === "/api/admin/logout") {
        return await handleAdminLogout(request, env);
      }

      if (request.method === "GET" && pathname === "/api/admin/listeners") {
        return await handleAdminListListeners(request, env);
      }

      if (request.method === "POST" && pathname === "/api/admin/listeners") {
        return await handleAdminCreateListener(request, env);
      }

      if (request.method === "POST" && pathname === "/api/admin/listeners/update") {
        return await handleAdminUpdateListener(request, env);
      }

      if (request.method === "POST" && pathname === "/api/admin/listeners/delete") {
        return await handleAdminDeleteListener(request, env);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse({ error: "Rota não encontrada." }, 404);
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return jsonResponse({ error: "Recurso não encontrado." }, 404);
    } catch (err) {
      if (err instanceof SyntaxError) {
        return jsonResponse({ error: "JSON inválido." }, 400);
      }
      if (String(err?.message || "").includes("JSON") || String(err?.message || "").includes("Requisição")) {
        return jsonResponse({ error: err.message }, 400);
      }
      return jsonResponse({ error: "Erro interno. Tente novamente em instantes." }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(cleanupExpired(env));
  },
};
