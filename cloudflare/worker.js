/**
 * Cloudflare Worker + D1 (SQLite na borda) para a Rede Anônima de Apoio Emocional.
 *
 * Implementa a mesma API HTTP JSON do servidor Python local:
 * - Fila FIFO e pareamento anônimo entre Estudante e Ouvinte no D1
 * - Criptografia AES-256-GCM por sessão via Web Crypto API
 * - Moderação automatizada (bloqueio de abuso e alerta CVV 188 / cvv.org.br)
 * - Descarte completo das mensagens e chave ao encerrar, gravando apenas
 *   um resumo anônimo no D1 (e snapshot JSON opcional em R2 + /api/sessions/export)
 */

const CVV_ALERT_MESSAGE =
  "Você não está sozinho(a). Se estiver passando por uma crise ou pensando em se machucar, " +
  "procure apoio profissional imediatamente: CVV (Centro de Valorização da Vida) — " +
  "ligue 188 (ligação gratuita, 24 horas) ou acesse o chat em cvv.org.br.";

const ABUSE_BLOCK_MESSAGE =
  "Mensagem bloqueada pela moderação: este espaço é para acolhimento seguro e respeitoso. " +
  "Ofensas, xingamentos ou discurso de ódio não são permitidos.";

const LEET_MAP = {
  "@": "a",
  "4": "a",
  "3": "e",
  "1": "i",
  "0": "o",
  "5": "s",
  "$": "s",
  "7": "t",
};

const RISK_PATTERNS = [
  /\bsuicid\w*\b/,
  /\bme\s+matar\b/,
  /\bquero\s+morrer\b/,
  /\bvou\s+morrer\b/,
  /\bdesejo\s+morrer\b/,
  /\bprefiro\s+morrer\b/,
  /\bvontade\s+de\s+morrer\b/,
  /\bpensando\s+em\s+(?:morrer|me\s+matar)\b/,
  /\btirar\s+(?:a\s+)?minha\s+vida\b/,
  /\bacabar\s+com\s+(?:a\s+minha\s+vida|tudo)\b/,
  /\bnao\s+quero\s+mais\s+viver\b/,
  /\bnao\s+agu[e]?nto\s+mais\s+viver\b/,
  /\bdesistir\s+de\s+viver\b/,
  /\bnao\s+faz\s+(?:mais\s+)?sentido\s+viver\b/,
  /\bnao\s+vale\s+a\s+pena\s+viver\b/,
  /\bsem\s+vontade\s+de\s+viver\b/,
  /\bsem\s+razao\s+(?:para|pra)\s+viver\b/,
  /\bdormir\s+e\s+nao\s+acordar\b/,
  /\bnao\s+quero\s+acordar\b/,
  /\bautomutil\w*\b/,
  /\bme\s+cortar\b/,
  /\bcortar\s+os\s+pulsos\b/,
  /\bme\s+machucar\b/,
  /\bme\s+ferir\b/,
  /\bme\s+enforcar\b/,
  /\bmorrer\s+logo\b/,
  /\bmelhor\s+estar\s+mort[oa]\b/,
  /\bquero\s+(?:sumir|desaparecer)\s+(?:para|pra)\s+sempre\b/,
];

const ABUSE_PATTERNS = [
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
  /\bfilh[oa]\s+da\s+puta\b/,
  /\bfdps?\b/,
  /\bput[oa]+s?\b/,
  /\bputinha+s?\b/,
  /\bp\*+t[ao\*]+s?(?![a-z0-9])/,
  /\bputaria\b/,
  /\bquenga+s?\b/,
  /\brapariga+s?\b/,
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
  /\bpau\s+no\s+cu+\b/,
  /\bcuz[a]?o+\b/,
  /\bcuzinh[oa]s?\b/,
  /\bchupa\s+(?:meu|minha|essa|um)\b/,
  /\bvai\s+(?:se\s+f[ou]d[ae]r|tomar\s+no\s+cu+|pro\s+inferno|a\s+merda)\b/,
  /\bidi[o]+ta\w*\b/,
  /\bimbecil\w*\b/,
  /\bbur+o+s?\b/,
  /\bbur+a+s?\b/,
  /\botari[oa]s?\b/,
  /\bbabaca\w*\b/,
  /\btrouxa\w*\b/,
  /\bpanaca\w*\b/,
  /\bescrot[oa]s?\b/,
  /\barrombad[oa]s?\b/,
  /\bcorn[oa]s?\b/,
  /\bchifrud[oa]s?\b/,
  /\bvagabund[oa]s?\b/,
  /\bvadia+s?\b/,
  /\bpiranha+s?\b/,
  /\bbiscate+s?\b/,
  /\bprostituta+s?\b/,
  /\bdesgracad[oa]s?\b/,
  /\bdesgraca\b/,
  /\bmaldit[oa]s?\b/,
  /\bcretin[oa]s?\b/,
  /\bcanalha+s?\b/,
  /\bpilantra+s?\b/,
  /\bverme+s?\b/,
  /\bescoria\b/,
  /\bnojent[oa]s?\b/,
  /\binutil\b/,
  /\blixo\s+humano\b/,
  /\bvoce\s+e\s+um\s+lixo\b/,
  /\bseu\s+lixo\b/,
  /\bsua\s+lixo\b/,
  /\bviad[oa]\w*\b/,
  /\bbicha\w*\b/,
  /\bsapatao\b/,
  /\btraveco+s?\b/,
  /\bboiola+s?\b/,
  /\bpreto\s+imundo\b/,
  /\bneguinho\s+imundo\b/,
  /\bmacaco\b/,
  /\bcrioulo\b/,
  /\bretardad[oa]s?\b/,
  /\baleijad[oa]s?\b/,
  /\bmongoloid[eo]s?\b/,
  /\bnazista+s?\b/,
  /\bse\s+mata\b/,
  /\bvai\s+se\s+matar\b/,
  /\bvai\s+morrer\b/,
  /\btomara\s+que\s+morra\b/,
  /\bte\s+odeio\b/,
  /\bninguem\s+gosta\s+de\s+voce\b/,
];

const CIPHER_BACKEND = "webcrypto-aes-256-gcm";
const E2EE_CIPHER_BACKEND = "e2ee-ecdh-p256-aes-gcm";
const STALE_WAITING_SECONDS = 2 * 60 * 60;
const SESSION_INACTIVITY_SECONDS = 30 * 60;
const RATE_LIMIT_MAX_MESSAGES = 8;
const RATE_LIMIT_WINDOW_SECONDS = 10;

const SESSION_TOPICS = {
  nao_definido: "Não definido",
  geral: "Desabafo Geral",
  estudos: "Provas e Estudos",
  ansiedade: "Ansiedade e Estresse",
  familia: "Pressão Familiar / Pessoal",
  solidao: "Solidão e Convivência",
  outro: "Outro assunto",
};

function normalizeTopic(rawTopic) {
  if (!rawTopic) return "nao_definido";
  const key = String(rawTopic).trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(SESSION_TOPICS, key) ? key : "nao_definido";
}

function topicLabel(topic) {
  return SESSION_TOPICS[topic] || SESSION_TOPICS.nao_definido;
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function isoUtc(epochSeconds) {
  return new Date(epochSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(encoded) {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function generateParticipant(rawRole) {
  const role = String(rawRole || "").trim().toLowerCase();
  if (role !== "estudante" && role !== "ouvinte") {
    throw new Error("INVALID_ROLE");
  }
  const userId = crypto.randomUUID().replaceAll("-", "");
  const digest = await sha256Hex(userId);
  const prefix = role === "estudante" ? "EST" : "OUV";
  return {
    user_id: userId,
    alias: `${prefix}-${digest.slice(0, 6).toUpperCase()}`,
    role,
  };
}

function generateSessionKeyB64() {
  const keyBytes = crypto.getRandomValues(new Uint8Array(32));
  return bytesToBase64(keyBytes);
}

async function importAesKey(keyB64) {
  const raw = base64ToBytes(keyB64);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function encryptText(keyB64, plaintext) {
  const key = await importAesKey(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  );
  return `v1:${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(encrypted))}`;
}

async function decryptText(keyB64, token) {
  if (!token.startsWith("v1:") || !token.includes(".")) {
    throw new Error("Token criptográfico inválido.");
  }
  const body = token.slice(3);
  const [ivB64, cipherB64] = body.split(".", 2);
  const key = await importAesKey(keyB64);
  const iv = base64ToBytes(ivB64);
  const ciphertext = base64ToBytes(cipherB64);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );
  return new TextDecoder().decode(decrypted);
}

function normalizeText(text) {
  const withoutAccents = text
    .replace(/[\u200b-\u200f\u202a-\u202e\ufeff]/g, "")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");

  const tokens = withoutAccents.split(/\s+/).filter(Boolean).map((rawToken) => {
    const trimmed = rawToken.replace(/^[.,!?;:"'()[\]{}]+|[.,!?;:"'()[\]{}]+$/g, "");
    if (/[a-z]/.test(trimmed)) {
      const compact = trimmed.replace(/[.\-_/]+/g, "");
      const translated = compact
        .split("")
        .map((ch) => LEET_MAP[ch] ?? ch)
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

  return collapsedSpaces.replace(/\b(?:[a-z]\s+){2,}[a-z]\b/g, (match) =>
    match.replace(/\s+/g, "")
  );
}

const ABUSE_EMOJIS = ["🖕", "💩", "🤡", "🤬", "🤮", "🍆"];
const RISK_EMOJIS = ["🔪", "🩸", "🔫", "⚰", "🪦"];

function moderateMessage(text) {
  const stripped = String(text || "").trim();
  if (!stripped) {
    return {
      allowed: false,
      abuse_detected: false,
      risk_detected: false,
      feedback_message: "Digite uma mensagem antes de enviar.",
      risk_alert_message: null,
    };
  }

  const normalized = normalizeText(stripped);
  const abuseHit =
    ABUSE_EMOJIS.some((emoji) => stripped.includes(emoji)) ||
    ABUSE_PATTERNS.some((pattern) => pattern.test(normalized));
  const riskHit =
    RISK_EMOJIS.some((emoji) => stripped.includes(emoji)) ||
    RISK_PATTERNS.some((pattern) => pattern.test(normalized));

  if (abuseHit) {
    return {
      allowed: false,
      abuse_detected: true,
      risk_detected: riskHit,
      feedback_message: ABUSE_BLOCK_MESSAGE,
      risk_alert_message: riskHit ? CVV_ALERT_MESSAGE : null,
    };
  }

  if (riskHit) {
    return {
      allowed: true,
      abuse_detected: false,
      risk_detected: true,
      feedback_message: null,
      risk_alert_message: CVV_ALERT_MESSAGE,
    };
  }

  return {
    allowed: true,
    abuse_detected: false,
    risk_detected: false,
    feedback_message: null,
    risk_alert_message: null,
  };
}

async function readJsonBody(request) {
  const raw = await request.text();
  if (!raw || raw.length > 65_536) {
    throw new Error("Corpo da requisição vazio ou acima do limite permitido.");
  }
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JSON deve ser um objeto.");
  }
  return parsed;
}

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
           COALESCE(SUM(message_count), 0) AS total_messages_exchanged,
           COALESCE(SUM(purged_messages), 0) AS total_messages_purged,
           COALESCE(SUM(risk_alert_triggered), 0) AS total_risk_alerts,
           COALESCE(SUM(CASE WHEN ended_reason = 'reported' THEN 1 ELSE 0 END), 0) AS total_reports,
           COALESCE(SUM(CASE WHEN ended_reason = 'expired_inactivity' THEN 1 ELSE 0 END), 0) AS total_expired,
           COALESCE(AVG(duration_seconds), 0.0) AS avg_duration_seconds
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
    total_messages_exchanged: Number(row?.total_messages_exchanged || 0),
    total_messages_purged: Number(row?.total_messages_purged || 0),
    total_risk_alerts: Number(row?.total_risk_alerts || 0),
    total_reports: Number(row?.total_reports || 0),
    total_expired: Number(row?.total_expired || 0),
    avg_duration_seconds: Math.round(Number(row?.avg_duration_seconds || 0) * 100) / 100,
    topics_breakdown: Object.keys(SESSION_TOPICS).map((key) => ({
      topic: key,
      label: topicLabel(key),
      count: counts[key] || 0,
    })),
  };
}

function mapSummaryRow(row) {
  const topic = normalizeTopic(row.topic);
  return {
    summary_id: row.summary_id,
    started_at: Number(row.started_at),
    started_at_iso: isoUtc(Number(row.started_at)),
    ended_at: Number(row.ended_at),
    ended_at_iso: isoUtc(Number(row.ended_at)),
    duration_seconds: Number(row.duration_seconds),
    message_count: Number(row.message_count),
    purged_messages: Number(row.purged_messages),
    risk_alert_triggered: Boolean(row.risk_alert_triggered),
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
  const safeReason = ["normal", "reported", "expired_inactivity"].includes(reason)
    ? reason
    : "normal";
  const safeActorRole = ["estudante", "ouvinte", "sistema"].includes(actorRole)
    ? actorRole
    : "sistema";
  const msgStats = await env.DB.prepare(
    `SELECT COUNT(*) AS msg_count, COALESCE(MAX(risk_alert), 0) AS had_risk
     FROM messages
     WHERE session_id = ?`
  )
    .bind(session.session_id)
    .first();

  const endedAt = Date.now() / 1000;
  const startedAt = Number(session.created_at);
  const msgCount = Number(msgStats?.msg_count || 0);
  const hadRisk = Boolean(msgStats?.had_risk);
  const summaryId = (await sha256Hex(session.session_id)).slice(0, 16);
  const durationSeconds = Math.round(Math.max(0, endedAt - startedAt) * 1000) / 1000;
  const sessionTopic = normalizeTopic(session.topic);

  const summary = {
    summary_id: summaryId,
    started_at: startedAt,
    started_at_iso: isoUtc(startedAt),
    ended_at: endedAt,
    ended_at_iso: isoUtc(endedAt),
    duration_seconds: durationSeconds,
    message_count: msgCount,
    purged_messages: msgCount,
    risk_alert_triggered: hadRisk,
    cipher_backend: session.cipher_backend,
    topic: sessionTopic,
    topic_label: topicLabel(sessionTopic),
    ended_reason: safeReason,
  };

  await env.DB.batch([
    env.DB.prepare(`DELETE FROM messages WHERE session_id = ?`).bind(session.session_id),
    env.DB.prepare(`DELETE FROM sessions WHERE session_id = ?`).bind(session.session_id),
    env.DB.prepare(
      `UPDATE participants
       SET status = 'ended', ended_by_role = ?, ended_reason = ?
       WHERE session_id = ?`
    ).bind(safeActorRole, safeReason, session.session_id),
    env.DB.prepare(
      `INSERT OR REPLACE INTO session_summaries (
         summary_id, started_at, ended_at, duration_seconds,
         message_count, purged_messages, risk_alert_triggered,
         cipher_backend, topic, ended_reason
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      summary.summary_id,
      summary.started_at,
      summary.ended_at,
      summary.duration_seconds,
      summary.message_count,
      summary.purged_messages,
      summary.risk_alert_triggered ? 1 : 0,
      summary.cipher_backend,
      summary.topic,
      summary.ended_reason
    ),
  ]);

  if (env.ARCHIVE_BUCKET) {
    const compactStamp = summary.ended_at_iso.replace(/[-:]/g, "");
    const objectKey = `sessions/session_${compactStamp}_${summary.summary_id}.json`;
    await env.ARCHIVE_BUCKET.put(
      objectKey,
      JSON.stringify(
        {
          schema_version: 1,
          privacy_note:
            "Resumo estritamente anonimo; sem PII e sem conteudo de mensagens.",
          session: summary,
        },
        null,
        2
      ),
      { httpMetadata: { contentType: "application/json; charset=utf-8" } }
    );
  }

  return summary;
}

async function purgeExpiredSessions(env) {
  const now = Date.now() / 1000;
  const cutoff = now - SESSION_INACTIVITY_SECONDS;
  const expiredRows = await env.DB.prepare(
    `SELECT session_id, student_id, listener_id, created_at, cipher_backend, topic
     FROM sessions
     WHERE (CASE WHEN last_activity_at > 0 THEN last_activity_at ELSE created_at END) < ?
     LIMIT 20`
  )
    .bind(cutoff)
    .all();

  for (const session of expiredRows.results || []) {
    await finalizeSessionEnd(env, session, "expired_inactivity", "sistema");
  }

  await env.DB.prepare(
    `DELETE FROM rate_limits WHERE window_start < ?`
  )
    .bind(now - 60)
    .run();
}

async function handleJoin(request, env) {
  const data = await readJsonBody(request);
  let participant;
  try {
    participant = await generateParticipant(data.role);
  } catch (_) {
    return jsonResponse(
      { error: "Papel inválido. Escolha 'estudante' ou 'ouvinte'." },
      400
    );
  }
  const participantTopic = normalizeTopic(data.topic);
  const publicKey =
    typeof data.public_key === "string" &&
    data.public_key.trim().length >= 20 &&
    data.public_key.trim().length <= 2048
      ? data.public_key.trim()
      : null;

  const now = Date.now() / 1000;
  await Promise.all([
    env.DB.prepare(
      `DELETE FROM participants WHERE status = 'waiting' AND created_at < ?`
    )
      .bind(now - STALE_WAITING_SECONDS)
      .run(),
    purgeExpiredSessions(env),
  ]);

  const partnerRole = participant.role === "estudante" ? "ouvinte" : "estudante";

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const partner = await env.DB.prepare(
      `SELECT user_id, alias, role, topic, public_key
       FROM participants
       WHERE role = ? AND status = 'waiting'
       ORDER BY created_at ASC, rowid ASC
       LIMIT 1`
    )
      .bind(partnerRole)
      .first();

    if (!partner) {
      break;
    }

    const sessionId = crypto.randomUUID().replaceAll("-", "");
    const claim = await env.DB.prepare(
      `UPDATE participants
       SET status = 'paired', session_id = ?
       WHERE user_id = ? AND status = 'waiting'`
    )
      .bind(sessionId, partner.user_id)
      .run();

    if ((claim.meta?.changes || 0) !== 1) {
      continue;
    }

    const student = participant.role === "estudante" ? participant : partner;
    const listener = participant.role === "ouvinte" ? participant : partner;
    const studentTopic =
      participant.role === "estudante" ? participantTopic : normalizeTopic(partner.topic);
    const listenerTopic =
      participant.role === "ouvinte" ? participantTopic : normalizeTopic(partner.topic);
    const chosenTopic = studentTopic !== "nao_definido" ? studentTopic : listenerTopic;

    const studentPk =
      participant.role === "estudante" ? publicKey : partner.public_key || null;
    const listenerPk =
      participant.role === "ouvinte" ? publicKey : partner.public_key || null;
    const useE2EE = Boolean(studentPk && listenerPk);
    const cipherBackend = useE2EE ? E2EE_CIPHER_BACKEND : CIPHER_BACKEND;
    const sessionKey = useE2EE ? "e2ee-client-managed" : generateSessionKeyB64();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO sessions (
           session_id, student_id, student_alias,
           listener_id, listener_alias, session_key, cipher_backend,
           created_at, topic, student_public_key, listener_public_key, last_activity_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        sessionId,
        student.user_id,
        student.alias,
        listener.user_id,
        listener.alias,
        sessionKey,
        cipherBackend,
        now,
        chosenTopic,
        studentPk,
        listenerPk,
        now
      ),
      env.DB.prepare(
        `INSERT INTO participants (
           user_id, alias, role, status, session_id, created_at, topic, public_key
         ) VALUES (?, ?, ?, 'paired', ?, ?, ?, ?)`
      ).bind(
        participant.user_id,
        participant.alias,
        participant.role,
        sessionId,
        now,
        participantTopic,
        publicKey
      ),
    ]);

    return jsonResponse({
      user_id: participant.user_id,
      alias: participant.alias,
      role: participant.role,
      status: "paired",
      queue_position: null,
      session_id: sessionId,
      partner_alias: partner.alias,
      cipher_backend: cipherBackend,
      e2ee: useE2EE,
      partner_public_key: useE2EE ? partner.public_key : null,
      topic: chosenTopic,
      topic_label: topicLabel(chosenTopic),
    });
  }

  await env.DB.prepare(
    `INSERT INTO participants (
       user_id, alias, role, status, session_id, created_at, topic, public_key
     ) VALUES (?, ?, ?, 'waiting', NULL, ?, ?, ?)`
  )
    .bind(
      participant.user_id,
      participant.alias,
      participant.role,
      now,
      participantTopic,
      publicKey
    )
    .run();

  const posRow = await env.DB.prepare(
    `SELECT COUNT(*) AS pos
     FROM participants
     WHERE role = ? AND status = 'waiting' AND created_at <= ?`
  )
    .bind(participant.role, now)
    .first();

  return jsonResponse({
    user_id: participant.user_id,
    alias: participant.alias,
    role: participant.role,
    status: "waiting",
    queue_position: Number(posRow?.pos || 1),
    topic: participantTopic,
    topic_label: topicLabel(participantTopic),
  });
}

async function handleStatus(url, env) {
  const userId = url.searchParams.get("user_id") || "";
  if (!userId) {
    return jsonResponse({ error: "Parâmetro user_id é obrigatório." }, 400);
  }

  await purgeExpiredSessions(env);

  const participant = await env.DB.prepare(
    `SELECT user_id, alias, role, status, session_id, created_at, topic
     FROM participants
     WHERE user_id = ?`
  )
    .bind(userId)
    .first();

  if (!participant) {
    return jsonResponse({ status: "unknown" });
  }

  if (participant.status === "paired" && participant.session_id) {
    const session = await env.DB.prepare(
      `SELECT session_id, student_alias, listener_alias, cipher_backend, topic,
              student_public_key, listener_public_key
       FROM sessions
       WHERE session_id = ?`
    )
      .bind(participant.session_id)
      .first();

    if (session) {
      const isStudent = participant.role === "estudante";
      const partnerAlias = isStudent ? session.listener_alias : session.student_alias;
      const partnerPublicKey = isStudent
        ? session.listener_public_key
        : session.student_public_key;
      const isE2EE = session.cipher_backend === E2EE_CIPHER_BACKEND;
      const sTopic = normalizeTopic(session.topic);
      return jsonResponse({
        status: "paired",
        user_id: participant.user_id,
        alias: participant.alias,
        role: participant.role,
        session_id: session.session_id,
        partner_alias: partnerAlias,
        cipher_backend: session.cipher_backend,
        e2ee: isE2EE,
        partner_public_key: isE2EE ? partnerPublicKey : null,
        topic: sTopic,
        topic_label: topicLabel(sTopic),
      });
    }
  }

  if (participant.status === "ended") {
    return jsonResponse({
      status: "ended",
      user_id: participant.user_id,
      alias: participant.alias,
      role: participant.role,
      session_id: participant.session_id,
    });
  }

  if (participant.status === "waiting") {
    const posRow = await env.DB.prepare(
      `SELECT COUNT(*) AS pos
       FROM participants
       WHERE role = ? AND status = 'waiting' AND created_at <= ?`
    )
      .bind(participant.role, participant.created_at)
      .first();
    const queue = await getQueueStats(env.DB);
    const pTopic = normalizeTopic(participant.topic);
    return jsonResponse({
      status: "waiting",
      user_id: participant.user_id,
      alias: participant.alias,
      role: participant.role,
      queue_position: Number(posRow?.pos || 1),
      topic: pTopic,
      topic_label: topicLabel(pTopic),
      ...queue,
    });
  }

  return jsonResponse({ status: "unknown" });
}

async function handleLeave(request, env) {
  const data = await readJsonBody(request);
  const userId = String(data.user_id || "").trim();
  const res = await env.DB.prepare(
    `DELETE FROM participants WHERE user_id = ? AND status = 'waiting'`
  )
    .bind(userId)
    .run();
  return jsonResponse({ removed: (res.meta?.changes || 0) > 0 });
}

async function handleTyping(request, env) {
  const data = await readJsonBody(request);
  const sessionId = String(data.session_id || "").trim();
  const userId = String(data.user_id || "").trim();
  const isTyping = data.typing !== false;

  if (!sessionId || !userId) {
    return jsonResponse({ error: "session_id e user_id são obrigatórios." }, 400);
  }

  const session = await env.DB.prepare(
    `SELECT session_id, student_id, listener_id
     FROM sessions
     WHERE session_id = ?`
  )
    .bind(sessionId)
    .first();

  if (!session) {
    return jsonResponse({ error: "Sessão inexistente ou já encerrada." }, 404);
  }
  if (userId !== session.student_id && userId !== session.listener_id) {
    return jsonResponse({ error: "Participante não pertence a esta sessão." }, 403);
  }

  const now = Date.now() / 1000;
  const until = isTyping ? now + 6.0 : 0;
  const column =
    userId === session.student_id ? "student_typing_until" : "listener_typing_until";

  await env.DB.prepare(
    `UPDATE sessions SET ${column} = ?, last_activity_at = ? WHERE session_id = ?`
  )
    .bind(until, now, sessionId)
    .run();

  return jsonResponse({ ok: true });
}

async function handlePostMessage(request, env) {
  const data = await readJsonBody(request);
  const sessionId = String(data.session_id || "").trim();
  const senderId = String(data.sender_id || "").trim();
  const text = String(data.text || "");
  const isE2EE = Boolean(data.e2ee);
  const clientRiskAlert = Boolean(data.risk_alert);

  if (!sessionId || !senderId) {
    return jsonResponse({ error: "session_id e sender_id são obrigatórios." }, 400);
  }

  const session = await env.DB.prepare(
    `SELECT session_id, student_id, student_alias, listener_id, listener_alias,
            session_key, cipher_backend
     FROM sessions
     WHERE session_id = ?`
  )
    .bind(sessionId)
    .first();

  if (!session) {
    return jsonResponse({ error: "Sessão inexistente ou já encerrada." }, 404);
  }
  if (senderId !== session.student_id && senderId !== session.listener_id) {
    return jsonResponse({ error: "Participante não pertence a esta sessão." }, 403);
  }

  const allowedByRate = await checkRateLimit(env.DB, senderId);
  if (!allowedByRate) {
    return jsonResponse(
      { error: "Muitas mensagens em pouco tempo. Aguarde alguns segundos." },
      429
    );
  }

  const senderRole = senderId === session.student_id ? "estudante" : "ouvinte";
  const senderAlias =
    senderRole === "estudante" ? session.student_alias : session.listener_alias;
  const typingColumn =
    senderRole === "estudante" ? "student_typing_until" : "listener_typing_until";
  const createdAt = Date.now() / 1000;

  if (isE2EE) {
    if (session.cipher_backend !== E2EE_CIPHER_BACKEND) {
      return jsonResponse(
        { error: "Sessão atual não utiliza criptografia ponta a ponta." },
        400
      );
    }
    const cleanPayload = text.trim();
    if (!cleanPayload || cleanPayload.length > 8192) {
      return jsonResponse({ error: "Carga cifrada E2EE inválida." }, 400);
    }

    const [insertRes] = await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO messages (
           session_id, sender_id, sender_alias, sender_role,
           ciphertext, risk_alert, e2ee, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`
      ).bind(
        sessionId,
        senderId,
        senderAlias,
        senderRole,
        cleanPayload,
        clientRiskAlert ? 1 : 0,
        createdAt
      ),
      env.DB.prepare(
        `UPDATE sessions SET last_activity_at = ?, ${typingColumn} = 0 WHERE session_id = ?`
      ).bind(createdAt, sessionId),
    ]);

    return jsonResponse({
      allowed: true,
      abuse_detected: false,
      risk_detected: clientRiskAlert,
      feedback_message: null,
      risk_alert_message: clientRiskAlert ? CVV_ALERT_MESSAGE : null,
      message: {
        id: Number(insertRes.meta?.last_row_id || 0),
        sender_id: senderId,
        sender_alias: senderAlias,
        sender_role: senderRole,
        content: cleanPayload,
        risk_alert: clientRiskAlert,
        e2ee: true,
        created_at: createdAt,
      },
    });
  }

  const moderation = moderateMessage(text);
  if (!moderation.allowed) {
    return jsonResponse({
      allowed: false,
      abuse_detected: moderation.abuse_detected,
      risk_detected: moderation.risk_detected,
      feedback_message: moderation.feedback_message,
      risk_alert_message: moderation.risk_alert_message,
      message: null,
    });
  }

  const cleanText = text.trim();
  const ciphertext = await encryptText(session.session_key, cleanText);

  const [insertRes] = await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO messages (
         session_id, sender_id, sender_alias, sender_role,
         ciphertext, risk_alert, e2ee, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
    ).bind(
      sessionId,
      senderId,
      senderAlias,
      senderRole,
      ciphertext,
      moderation.risk_detected ? 1 : 0,
      createdAt
    ),
    env.DB.prepare(
      `UPDATE sessions SET last_activity_at = ?, ${typingColumn} = 0 WHERE session_id = ?`
    ).bind(createdAt, sessionId),
  ]);

  return jsonResponse({
    allowed: true,
    abuse_detected: false,
    risk_detected: moderation.risk_detected,
    feedback_message: null,
    risk_alert_message: moderation.risk_alert_message,
    message: {
      id: Number(insertRes.meta?.last_row_id || 0),
      sender_id: senderId,
      sender_alias: senderAlias,
      sender_role: senderRole,
      content: cleanText,
      risk_alert: moderation.risk_detected,
      e2ee: false,
      created_at: createdAt,
    },
  });
}

async function handleGetMessages(url, env) {
  const sessionId = url.searchParams.get("session_id") || "";
  const userId = url.searchParams.get("user_id") || "";
  const afterRaw = url.searchParams.get("after_id") || "0";
  const parsedAfter = Number.parseInt(afterRaw, 10);
  const afterId = Number.isNaN(parsedAfter) ? 0 : parsedAfter;

  if (!sessionId || !userId) {
    return jsonResponse(
      { error: "Parâmetros session_id e user_id são obrigatórios." },
      400
    );
  }

  await purgeExpiredSessions(env);

  const session = await env.DB.prepare(
    `SELECT session_id, student_id, listener_id, session_key, cipher_backend,
            student_typing_until, listener_typing_until
     FROM sessions
     WHERE session_id = ?`
  )
    .bind(sessionId)
    .first();

  if (!session) {
    const endedRow = await env.DB.prepare(
      `SELECT ended_by_role, ended_reason
       FROM participants
       WHERE user_id = ? AND session_id = ?`
    )
      .bind(userId, sessionId)
      .first();
    return jsonResponse({
      active: false,
      partner_typing: false,
      messages: [],
      risk_alert_message: null,
      ended_by_role: endedRow?.ended_by_role || null,
      ended_reason: endedRow?.ended_reason || "normal",
    });
  }

  if (userId !== session.student_id && userId !== session.listener_id) {
    return jsonResponse(
      { error: "Participante não autorizado para esta sessão." },
      403
    );
  }

  const now = Date.now() / 1000;
  const partnerTypingUntil =
    userId === session.student_id
      ? Number(session.listener_typing_until || 0)
      : Number(session.student_typing_until || 0);
  const partnerTyping = partnerTypingUntil > now;

  const rows = await env.DB.prepare(
    `SELECT id, sender_id, sender_alias, sender_role, ciphertext, risk_alert, e2ee, created_at
     FROM messages
     WHERE session_id = ? AND id > ?
     ORDER BY id ASC`
  )
    .bind(sessionId, afterId)
    .all();

  const messages = [];
  let hasRisk = false;
  for (const row of rows.results || []) {
    const msgE2EE = Boolean(row.e2ee);
    const content = msgE2EE
      ? String(row.ciphertext)
      : await decryptText(session.session_key, row.ciphertext);
    const riskAlert = Boolean(row.risk_alert);
    if (riskAlert) hasRisk = true;
    messages.push({
      id: Number(row.id),
      sender_id: row.sender_id,
      sender_alias: row.sender_alias,
      sender_role: row.sender_role,
      content,
      risk_alert: riskAlert,
      e2ee: msgE2EE,
      created_at: Number(row.created_at),
    });
  }

  return jsonResponse({
    active: true,
    partner_typing: partnerTyping,
    risk_alert_message: hasRisk ? CVV_ALERT_MESSAGE : null,
    messages,
  });
}

async function handleEndOrReportSession(request, env, reason = "normal") {
  const data = await readJsonBody(request);
  const sessionId = String(data.session_id || "").trim();
  const userId = String(data.user_id || "").trim();

  const session = await env.DB.prepare(
    `SELECT session_id, student_id, listener_id, created_at, cipher_backend, topic
     FROM sessions
     WHERE session_id = ?`
  )
    .bind(sessionId)
    .first();

  if (!session) {
    return jsonResponse({ error: "Sessão inexistente ou já encerrada." }, 404);
  }
  if (userId !== session.student_id && userId !== session.listener_id) {
    return jsonResponse(
      { error: "Apenas participantes da sessão podem encerrá-la." },
      403
    );
  }

  const actorRole = userId === session.student_id ? "estudante" : "ouvinte";
  const summary = await finalizeSessionEnd(env, session, reason, actorRole);
  return jsonResponse({
    reported: reason === "reported",
    session_id: sessionId,
    purged_messages: summary.purged_messages,
    remaining_messages: 0,
    ended_by_role: actorRole,
    ended_reason: summary.ended_reason,
    summary,
  });
}

async function handleFeedback(request, env) {
  const data = await readJsonBody(request);
  const helped = Boolean(data.helped) ? 1 : 0;
  const now = Date.now() / 1000;
  await env.DB.prepare(
    `INSERT INTO anonymous_feedback (helped, created_at) VALUES (?, ?)`
  )
    .bind(helped, now)
    .run();

  const summary = await getFeedbackSummary(env.DB);
  return jsonResponse({ summary });
}

async function handleExport(url, env) {
  const rawLimit = Number.parseInt(url.searchParams.get("limit") || "200", 10);
  const limit = Number.isNaN(rawLimit) ? 200 : Math.max(1, Math.min(rawLimit, 1000));

  const rows = await env.DB.prepare(
    `SELECT * FROM session_summaries ORDER BY ended_at DESC, id DESC LIMIT ?`
  )
    .bind(limit)
    .all();

  const payload = {
    exported_at: isoUtc(Date.now() / 1000),
    privacy_note: "Exportacao anonima: nenhum dado pessoal ou mensagem e armazenado.",
    stats: await getArchiveStats(env.DB),
    feedback: await getFeedbackSummary(env.DB),
    sessions: (rows.results || []).map(mapSummaryRow),
  };

  return jsonResponse(payload, 200, {
    "Content-Disposition": 'attachment; filename="apoio-emocional-sessions.json"',
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (request.method === "GET" && pathname === "/api/health") {
        await purgeExpiredSessions(env);
        const [queue, feedback, stats] = await Promise.all([
          getQueueStats(env.DB),
          getFeedbackSummary(env.DB),
          getArchiveStats(env.DB),
        ]);
        return jsonResponse({ status: "ok", queue, feedback, stats });
      }

      if (request.method === "GET" && pathname === "/api/stats") {
        await purgeExpiredSessions(env);
        const [queue, feedback, sessions] = await Promise.all([
          getQueueStats(env.DB),
          getFeedbackSummary(env.DB),
          getArchiveStats(env.DB),
        ]);
        return jsonResponse({ queue, feedback, sessions });
      }

      if (request.method === "GET" && pathname === "/api/sessions/export") {
        return await handleExport(url, env);
      }

      if (request.method === "GET" && pathname === "/api/status") {
        return await handleStatus(url, env);
      }

      if (request.method === "GET" && pathname === "/api/messages") {
        return await handleGetMessages(url, env);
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
        return await handleEndOrReportSession(request, env, "normal");
      }

      if (request.method === "POST" && pathname === "/api/report") {
        return await handleEndOrReportSession(request, env, "reported");
      }

      if (request.method === "POST" && pathname === "/api/feedback") {
        return await handleFeedback(request, env);
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse({ error: "Rota não encontrada." }, 404);
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return jsonResponse({ error: "Recurso não encontrado." }, 404);
    } catch (err) {
      if (err instanceof SyntaxError || String(err?.message || "").includes("JSON")) {
        return jsonResponse({ error: err.message }, 400);
      }
      if (String(err?.message || "").includes("Corpo da requisição")) {
        return jsonResponse({ error: err.message }, 400);
      }
      return jsonResponse({ error: "Erro interno no servidor." }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(purgeExpiredSessions(env));
  },
};
