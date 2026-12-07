/*
 * EntreNós — interface web.
 *
 * Toda a moderação e a criptografia acontecem no servidor Python.
 * Este arquivo apenas mostra telas, envia o texto digitado e exibe as
 * respostas. O token secreto fica só na memória desta aba (nunca em URL,
 * cookie ou localStorage) e viaja no cabeçalho X-Apoio-Token.
 */
"use strict";

const state = {
  token: null,
  alias: null,
  role: null,
  topic: "nao_definido",
  urgency: "normal",
  inSession: false,
  partnerAlias: null,
  lastMessageId: 0,
  pollTimer: null,
  feedbackToken: null,
  breathingRaf: null,
  breathingStartTs: 0,
  breathingPausedAtMs: 0,
  breathingPaused: false,
  lastTypingSentAt: 0,
  typingStopTimer: null,
  ambientAudioEnabled: false,
  ambientAudioCtx: null,
  ambientMasterGain: null,
  isSendingMessage: false,
  isFetchingMessages: false,
  renderedMessageIds: new Set(),
  lastEscapeAt: 0,
  adminToken: null,
  adminListeners: [],
  adminEditingId: null,
  pendingDeleteListener: null,
  toastTimer: null,
};

const QUICK_EXIT_URL = "https://www.google.com/";
const RISK_CRITICAL = 2;

const $ = (id) => document.getElementById(id);

/* ---------------------------------------------------------------- API --- */
async function api(path, { method = "GET", body = null, admin = false } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (admin && state.adminToken) headers["X-Admin-Token"] = state.adminToken;
  else if (!admin && state.token) headers["X-Apoio-Token"] = state.token;
  const res = await fetch(path, {
    method,
    headers,
    body: body ? JSON.stringify(body) : null,
    cache: "no-store",
  });
  let data = {};
  try {
    data = await res.json();
  } catch (_) {
    data = { error: "Resposta inválida do servidor." };
  }
  return { ok: res.ok, status: res.status, data };
}

function sendBeaconLeave() {
  if (!state.token || !navigator.sendBeacon) return;
  const blob = new Blob([JSON.stringify({ token: state.token })], { type: "application/json" });
  navigator.sendBeacon("/api/leave", blob);
}

/* ------------------------------------------------------- UI auxiliar --- */
function selectTopic(topic) {
  state.topic = topic;
  for (const chip of document.querySelectorAll("#topic-chips .topic-chip")) {
    chip.setAttribute("aria-pressed", chip.dataset.topic === topic ? "true" : "false");
  }
}

let lastFocusedBeforeModal = null;

function openModal(id, focusSelector) {
  lastFocusedBeforeModal = document.activeElement;
  const modal = $(id);
  modal.classList.remove("hidden");
  const target = modal.querySelector(focusSelector || "button, input");
  if (target) target.focus();
}

function closeModals() {
  for (const id of ["help-modal", "report-modal", "listener-modal", "admin-login-modal", "admin-delete-modal"]) {
    $(id).classList.add("hidden");
  }
  state.pendingDeleteListener = null;
  if (lastFocusedBeforeModal && document.body.contains(lastFocusedBeforeModal)) {
    lastFocusedBeforeModal.focus();
  }
  lastFocusedBeforeModal = null;
}

function showToast(message, isError = false) {
  const toast = $("ui-toast");
  if (!toast) return;
  if (state.toastTimer !== null) {
    clearTimeout(state.toastTimer);
    state.toastTimer = null;
  }
  if (!message) {
    toast.classList.add("hidden");
    toast.textContent = "";
    return;
  }
  toast.textContent = message;
  toast.className = `ui-toast ${isError ? "ui-toast-error" : "ui-toast-success"}`;
  state.toastTimer = setTimeout(() => {
    toast.classList.add("hidden");
    state.toastTimer = null;
  }, 3800);
}

function toggleListenerGuide(forceExpanded) {
  const list = $("listener-guide-list");
  const btn = $("listener-guide-toggle");
  const shouldHide = typeof forceExpanded === "boolean" ? !forceExpanded : !list.classList.contains("hidden");
  list.classList.toggle("hidden", shouldHide);
  btn.textContent = shouldHide ? "Mostrar" : "Ocultar";
  btn.setAttribute("aria-expanded", shouldHide ? "false" : "true");
}

function toggleEmoteBar(forceOpen) {
  const bar = $("emote-bar");
  const shouldOpen = typeof forceOpen === "boolean" ? forceOpen : bar.classList.contains("hidden");
  bar.classList.toggle("hidden", !shouldOpen);
  $("emote-toggle-btn").setAttribute("aria-expanded", shouldOpen ? "true" : "false");
}

function insertEmote(emoji) {
  const input = $("msg-input");
  const start = input.selectionStart ?? input.value.length;
  const end = input.selectionEnd ?? input.value.length;
  const prefix = start > 0 && !/\s$/.test(input.value.slice(0, start)) ? " " : "";
  const insertText = `${prefix}${emoji} `;
  input.value = input.value.slice(0, start) + insertText + input.value.slice(end);
  const cursor = start + insertText.length;
  input.focus();
  input.setSelectionRange(cursor, cursor);
  toggleEmoteBar(false);
  notifyTyping();
}

async function toggleStatsPanel(button) {
  const panel = $("stats-panel");
  panel.classList.toggle("hidden");
  const open = !panel.classList.contains("hidden");
  if (button) button.setAttribute("aria-expanded", open ? "true" : "false");
  if (open) await loadStatsPanel();
}

async function loadStatsPanel() {
  const [health, audit] = await Promise.all([api("/api/stats"), api("/api/audit")]);
  if (!health.ok) return;
  const sessions = health.data.stats || {};
  const feedback = health.data.feedback || {};
  $("kpi-sessions").textContent = sessions.total_sessions || 0;
  $("kpi-helped").textContent = feedback.total > 0
    ? `${Math.round((feedback.helped_yes / feedback.total) * 100)}% (${feedback.helped_yes}/${feedback.total})`
    : "—";
  $("kpi-duration").textContent = `${Number(sessions.avg_duration_minutes || 0).toFixed(1)} min`;
  $("kpi-risk").textContent = sessions.total_risk_alerts || 0;
  if (audit.ok) {
    $("kpi-live").textContent = audit.data.audit.active_sessions;
    $("kpi-stored").textContent = audit.data.audit.stored_messages;
  }

  const container = $("stats-topics");
  container.textContent = "";
  const breakdown = sessions.topics_breakdown || [];
  const maxCount = Math.max(1, ...breakdown.map((item) => item.count || 0));
  for (const item of breakdown) {
    const row = document.createElement("div");
    row.className = "topic-bar-row";
    const label = document.createElement("span");
    label.textContent = item.label;
    const track = document.createElement("div");
    track.className = "topic-bar-track";
    const fill = document.createElement("div");
    fill.className = "topic-bar-fill";
    fill.style.width = `${Math.round(((item.count || 0) / maxCount) * 100)}%`;
    track.appendChild(fill);
    const count = document.createElement("strong");
    count.textContent = String(item.count || 0);
    row.append(label, track, count);
    container.appendChild(row);
  }
}

/* ----------------------------------------- Respiração guiada e som --- */
const BREATHING_PHASES = [
  { key: "inhale", circle: "Inspire", text: "Inspire devagar por 4 segundos", ms: 4000 },
  { key: "hold", circle: "Segure", text: "Segure o ar por 4 segundos", ms: 4000 },
  { key: "exhale", circle: "Expire", text: "Solte o ar devagar por 6 segundos", ms: 6000 },
];
const BREATHING_CYCLE_MS = BREATHING_PHASES.reduce((acc, p) => acc + p.ms, 0);

function easeInOutSine(t) {
  return 0.5 - Math.cos(Math.PI * t) / 2;
}

function renderBreathingFrame(elapsedMs) {
  const cyclePos = ((elapsedMs % BREATHING_CYCLE_MS) + BREATHING_CYCLE_MS) % BREATHING_CYCLE_MS;
  let offset = cyclePos;
  let phase = BREATHING_PHASES[0];
  for (const candidate of BREATHING_PHASES) {
    if (offset < candidate.ms) {
      phase = candidate;
      break;
    }
    offset -= candidate.ms;
  }

  const progress = offset / phase.ms;
  const remainingSec = Math.max(1, Math.ceil((phase.ms - offset) / 1000));

  let scale = 1;
  let auraScale = 1.05;
  let auraOpacity = 0.35;

  if (phase.key === "inhale") {
    const eased = easeInOutSine(progress);
    scale = 1 + 0.5 * eased;
    auraScale = 1.05 + 0.72 * eased;
    auraOpacity = 0.28 + 0.32 * eased;
  } else if (phase.key === "hold") {
    const pulse = Math.sin(progress * Math.PI * 2);
    scale = 1.5 + 0.03 * pulse;
    auraScale = 1.77 + 0.1 * pulse;
    auraOpacity = 0.52 + 0.12 * pulse;
  } else {
    const eased = easeInOutSine(progress);
    scale = 1.5 - 0.5 * eased;
    auraScale = 1.77 - 0.72 * eased;
    auraOpacity = 0.6 - 0.32 * eased;
  }

  const circle = document.getElementById("breathing-circle");
  const aura = document.getElementById("breathing-aura");
  const labelEl = document.getElementById("breathing-circle-label");
  const countEl = document.getElementById("breathing-circle-count");
  const stepEl = document.getElementById("breathing-step-text");

  const reduceMotion = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduceMotion) {
    circle.style.transform = `scale(${scale.toFixed(4)})`;
    aura.style.transform = `scale(${auraScale.toFixed(4)})`;
    aura.style.opacity = auraOpacity.toFixed(3);
  }

  if (labelEl.textContent !== phase.circle) {
    labelEl.textContent = phase.circle;
  }
  const nextCount = `${remainingSec}s`;
  if (countEl.textContent !== nextCount) {
    countEl.textContent = nextCount;
  }
  if (stepEl.textContent !== phase.text) {
    stepEl.textContent = phase.text;
  }
}

function startBreathing(resetCycle = true) {
  stopBreathing();
  state.breathingPaused = false;
  document.getElementById("breathing-toggle").textContent = "Pausar exercício";
  if (resetCycle) {
    state.breathingPausedAtMs = 0;
  }
  state.breathingStartTs = performance.now() - state.breathingPausedAtMs;

  const tick = (now) => {
    if (state.breathingPaused) return;
    const elapsed = now - state.breathingStartTs;
    state.breathingPausedAtMs = elapsed % BREATHING_CYCLE_MS;
    renderBreathingFrame(elapsed);
    state.breathingRaf = requestAnimationFrame(tick);
  };

  renderBreathingFrame(state.breathingPausedAtMs);
  state.breathingRaf = requestAnimationFrame(tick);
}

function stopBreathing() {
  if (state.breathingRaf !== null) {
    cancelAnimationFrame(state.breathingRaf);
    state.breathingRaf = null;
  }
}

function toggleBreathing() {
  state.breathingPaused = !state.breathingPaused;
  const btn = document.getElementById("breathing-toggle");
  if (state.breathingPaused) {
    stopBreathing();
    btn.textContent = "Retomar exercício";
  } else {
    startBreathing(false);
  }
}

function updateBreathingCopyForRole() {
  const titleEl = document.getElementById("breathing-title");
  const subEl = document.getElementById("breathing-subtitle");
  if (state.role === "ouvinte") {
    titleEl.textContent = "Preparação para Escuta Empática (4-4-6)";
    subEl.textContent =
      "Respire fundo antes de começar para acolher com calma, presença e sem pressa.";
  } else {
    titleEl.textContent = "Respiração Guiada enquanto aguarda (4-4-6)";
    subEl.textContent =
      "Acompanhe o círculo no seu ritmo para desacelerar os batimentos.";
  }
}

function updateAmbientButtonUI() {
  const btn = document.getElementById("ambient-audio-toggle");
  if (!btn) return;
  btn.setAttribute("aria-pressed", state.ambientAudioEnabled ? "true" : "false");
  btn.textContent = state.ambientAudioEnabled
    ? "Som relaxante: Ligado"
    : "Som relaxante: Desligado";
  btn.style.background = state.ambientAudioEnabled ? "var(--primary-soft)" : "";
  btn.style.color = state.ambientAudioEnabled ? "var(--primary-dark)" : "";
}

function startAmbientAudio() {
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return false;
  stopAmbientAudio(false);

  const ctx = new AudioCtx();
  const master = ctx.createGain();
  master.gain.setValueAtTime(0.0001, ctx.currentTime);
  master.gain.exponentialRampToValueAtTime(0.055, ctx.currentTime + 1.8);

  const filter = ctx.createBiquadFilter();
  filter.type = "lowpass";
  filter.frequency.setValueAtTime(480, ctx.currentTime);

  // Acorde suave em Lá maior / Lá sus2 com batimento lento para relaxamento
  const freqs = [220.0, 277.18, 329.63];
  const oscs = freqs.map((freq) => {
    const osc = ctx.createOscillator();
    osc.type = "sine";
    osc.frequency.setValueAtTime(freq, ctx.currentTime);
    const voiceGain = ctx.createGain();
    voiceGain.gain.setValueAtTime(0.32, ctx.currentTime);
    osc.connect(voiceGain);
    voiceGain.connect(filter);
    osc.start();
    return osc;
  });

  // Modulação bem lenta (~0.08 Hz) acompanhando o ritmo respiratório
  const lfo = ctx.createOscillator();
  const lfoGain = ctx.createGain();
  lfo.type = "sine";
  lfo.frequency.setValueAtTime(0.08, ctx.currentTime);
  lfoGain.gain.setValueAtTime(140, ctx.currentTime);
  lfo.connect(lfoGain);
  lfoGain.connect(filter.frequency);
  lfo.start();

  filter.connect(master);
  master.connect(ctx.destination);

  state.ambientAudioCtx = { ctx, oscs: [...oscs, lfo] };
  state.ambientMasterGain = master;
  state.ambientAudioEnabled = true;
  updateAmbientButtonUI();
  return true;
}

function stopAmbientAudio(playPairingChime = false) {
  const active = state.ambientAudioCtx;
  const master = state.ambientMasterGain;
  const wasEnabled = state.ambientAudioEnabled;
  state.ambientAudioEnabled = false;
  state.ambientAudioCtx = null;
  state.ambientMasterGain = null;
  updateAmbientButtonUI();

  if (!active) return;
  const { ctx, oscs } = active;
  try {
    const now = ctx.currentTime;
    if (master) {
      master.gain.cancelScheduledValues(now);
      master.gain.setValueAtTime(Math.max(master.gain.value, 0.0001), now);
      master.gain.exponentialRampToValueAtTime(0.0001, now + 0.45);
    }
    if (playPairingChime && wasEnabled) {
      [523.25, 659.25].forEach((freq, i) => {
        const chime = ctx.createOscillator();
        const cGain = ctx.createGain();
        chime.type = "sine";
        chime.frequency.setValueAtTime(freq, now + i * 0.14);
        cGain.gain.setValueAtTime(0.0001, now + i * 0.14);
        cGain.gain.exponentialRampToValueAtTime(0.05, now + i * 0.14 + 0.04);
        cGain.gain.exponentialRampToValueAtTime(0.0001, now + i * 0.14 + 0.55);
        chime.connect(cGain);
        cGain.connect(ctx.destination);
        chime.start(now + i * 0.14);
        chime.stop(now + i * 0.14 + 0.6);
      });
    }
    setTimeout(() => {
      for (const osc of oscs) {
        try { osc.stop(); } catch (_) {}
      }
      ctx.close().catch(() => {});
    }, playPairingChime && wasEnabled ? 800 : 500);
  } catch (_) {}
}

function toggleAmbientAudio() {
  if (state.ambientAudioEnabled) {
    stopAmbientAudio(false);
  } else {
    startAmbientAudio();
  }
}

/* ------------------------------------------------------------ Telas --- */
function showScreen(screenId) {
  for (const id of ["screen-home", "screen-queue", "screen-chat", "screen-ended", "screen-admin"]) {
    $(id).classList.toggle("hidden", id !== screenId);
  }
  if (screenId === "screen-queue") {
    updateBreathingCopyForRole();
    updateAmbientButtonUI();
    startBreathing();
  } else {
    stopBreathing();
    stopAmbientAudio(screenId === "screen-chat");
  }
}

async function loadHealth() {
  const { ok, data } = await api("/api/health").catch(() => ({ ok: false }));
  if (!ok) return;
  const total = data.stats ? data.stats.total_sessions : 0;
  $("home-stats").textContent =
    `Esperando agora — Estudantes: ${data.queue.waiting_students} | Ouvintes: ${data.queue.waiting_listeners} • Conversas já encerradas: ${total}`;
  if (!$("stats-panel").classList.contains("hidden")) loadStatsPanel();
}

/* ----------------------------------------------------- Entrar na fila --- */
async function joinNetwork(role, { urgency = "normal", listenerCode = "" } = {}) {
  const { ok, data } = await api("/api/join", {
    method: "POST",
    body: { role, topic: state.topic, urgency, listener_code: listenerCode },
  });
  if (!ok) return data.error || "Não foi possível entrar agora. Tente novamente.";

  state.token = data.token;
  state.alias = data.alias;
  state.role = data.role;
  state.urgency = urgency;
  state.listenerCode = role === "ouvinte" ? listenerCode : "";
  state.lastMessageId = 0;

  if (data.status === "paired") {
    enterChat(data);
  } else {
    $("queue-alias").textContent = state.alias;
    renderQueueInfo(data.queue_position, data.topic_label);
    const urgentBanner = $("urgent-banner");
    urgentBanner.classList.toggle("hidden", urgency !== "agora");
    if (urgency === "agora") {
      renderHelpText(
        urgentBanner,
        "Você terá prioridade na fila. Enquanto espera, se estiver em perigo ou pensando em se machucar, " +
          "ligue agora para o CVV — 188 (gratuito, 24h) ou acesse cvv.org.br. Emergência: 192.",
        "Você não está sozinho(a): "
      );
    }
    showScreen("screen-queue");
    startPollingQueue();
  }
  return null;
}

function renderQueueInfo(position, topicLabel) {
  const who = state.role === "ouvinte" ? "um estudante" : "um ouvinte";
  const ahead = position && position > 1 ? `Há ${position - 1} pessoa(s) na sua frente. ` : "Você é o(a) próximo(a). ";
  $("queue-info").textContent = `${ahead}Tema: ${topicLabel || "Não definido"}. Aguardando ${who}…`;
}

function startPollingQueue() {
  stopPolling();
  state.pollTimer = setInterval(async () => {
    if (!state.token) return;
    const { ok, data } = await api("/api/status").catch(() => ({ ok: false }));
    if (!ok) return;
    if (data.status === "paired") {
      enterChat(data);
    } else if (data.status === "waiting") {
      renderQueueInfo(data.queue_position, data.topic_label);
    } else if (data.status === "unknown") {
      resetToHome();
    }
  }, 1200);
}

async function leaveQueue() {
  stopPolling();
  if (state.token) await api("/api/leave", { method: "POST", body: {} }).catch(() => {});
  resetToHome();
}

/* --------------------------------------------------------------- Chat --- */
function enterChat(data) {
  stopPolling();
  state.inSession = true;
  state.partnerAlias = data.partner_alias;
  state.lastMessageId = 0;
  state.isSendingMessage = false;
  state.isFetchingMessages = false;
  state.renderedMessageIds = new Set();

  $("chat-self-badge").textContent = `Você: ${state.alias}`;
  $("chat-partner-badge").textContent = `Par: ${data.partner_alias}`;
  $("chat-topic-badge").textContent = `Tema: ${data.topic_label || "Não definido"}`;
  $("chat-crypto-badge").textContent = "🔒 Cifrada e temporária";
  $("chat-box").textContent = "";
  renderTypingIndicator(false);
  toggleEmoteBar(false);
  for (const id of ["risk-banner", "abuse-banner", "privacy-banner"]) $(id).classList.add("hidden");
  $("listener-guide").classList.toggle("hidden", state.role !== "ouvinte");
  const permsNote = $("listener-perms-note");
  if (state.role === "ouvinte") {
    toggleListenerGuide(true);
    if (data.permissions) {
      const nameTxt = data.permissions.public_name ? "Nome público visível" : "Apelido anônimo";
      const phoneTxt = data.permissions.censor_phone ? "Telefones censurados" : "Envio de número liberado";
      const contactTxt = data.permissions.allow_contact_request ? "Contato externo liberado" : "Contato externo bloqueado";
      permsNote.textContent = `Suas permissões: ${nameTxt} • ${phoneTxt} • ${contactTxt}`;
      permsNote.classList.remove("hidden");
    } else {
      permsNote.classList.add("hidden");
    }
  } else {
    permsNote.classList.add("hidden");
  }
  if (state.urgency === "agora") {
    showRiskAlert(
      "Você pediu para conversar com urgência. Se estiver em perigo, ligue 188 (CVV, 24h) ou 192.",
      RISK_CRITICAL
    );
  }

  showScreen("screen-chat");
  $("msg-input").focus();
  fetchMessages();
  state.pollTimer = setInterval(fetchMessages, 900);
}

function formatMessageTime(epochSeconds) {
  const ms = Number(epochSeconds) ? Number(epochSeconds) * 1000 : Date.now();
  return new Date(ms).toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
}

function appendMessage(msg) {
  if (msg.id && state.renderedMessageIds.has(msg.id)) return;
  if (msg.id) state.renderedMessageIds.add(msg.id);
  const wrapper = document.createElement("div");
  wrapper.className = `msg ${msg.is_mine ? "msg-self" : "msg-peer"}`;
  const meta = document.createElement("div");
  meta.className = "msg-meta";
  meta.textContent = msg.is_mine ? `${msg.sender_alias} (Você)` : msg.sender_alias;
  const body = document.createElement("div");
  body.className = "msg-body";
  const timeEl = document.createElement("span");
  timeEl.className = "msg-time";
  timeEl.textContent = formatMessageTime(msg.created_at);
  // textContent (e nunca innerHTML): impede injeção de HTML/JS pelas mensagens.
  body.append(document.createTextNode(msg.content), timeEl);
  wrapper.append(meta, body);
  const box = $("chat-box");
  box.appendChild(wrapper);
  box.scrollTop = box.scrollHeight;
}

/** Escreve um texto de ajuda transformando 188, 192 e cvv.org.br em links. */
function renderHelpText(container, text, titleText) {
  container.textContent = "";
  if (titleText) {
    const title = document.createElement("strong");
    title.textContent = titleText;
    container.appendChild(title);
  }
  const parts = text.split(/(188|192|cvv\.org\.br)/g);
  for (const part of parts) {
    if (part === "188" || part === "192") {
      const link = document.createElement("a");
      link.href = `tel:${part}`;
      link.textContent = part;
      link.className = "help-link";
      container.appendChild(link);
    } else if (part === "cvv.org.br") {
      const link = document.createElement("a");
      link.href = "https://www.cvv.org.br";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = part;
      link.className = "help-link";
      container.appendChild(link);
    } else if (part) {
      container.appendChild(document.createTextNode(part));
    }
  }
}

function showRiskAlert(text, level) {
  if (!text) return;
  const banner = $("risk-banner");
  const critical = Number(level) >= RISK_CRITICAL;
  banner.className = `alert-banner ${critical ? "alert-risk" : "alert-attention"}`;
  const title = state.role === "ouvinte" && !text.includes("Você não está sozinho")
    ? (critical ? "⚠ Como agir agora: " : "💡 Dica de escuta: ")
    : (critical ? "Você merece ajuda agora. " : "💚 ");
  renderHelpText(banner, text, title);
}

function showBanner(id, text) {
  const banner = $(id);
  banner.textContent = text || "";
  banner.classList.toggle("hidden", !text);
}

function renderTypingIndicator(isTyping) {
  const pill = $("typing-pill");
  if (!isTyping) {
    pill.classList.add("hidden");
    $("typing-text").textContent = "";
    return;
  }
  const partnerRole = state.role === "estudante" ? "Ouvinte" : "Estudante";
  $("typing-text").textContent = `${partnerRole} (${state.partnerAlias || "par"}) está digitando...`;
  pill.classList.remove("hidden");
}

function sendTypingState(isTyping) {
  if (!state.inSession) return;
  api("/api/typing", { method: "POST", body: { typing: isTyping } }).catch(() => {});
}

function stopTypingNotice() {
  if (state.typingStopTimer !== null) {
    clearTimeout(state.typingStopTimer);
    state.typingStopTimer = null;
  }
  if (state.lastTypingSentAt > 0) {
    state.lastTypingSentAt = 0;
    sendTypingState(false);
  }
}

function notifyTyping() {
  if (!state.inSession) return;
  if (!$("msg-input").value.trim()) {
    stopTypingNotice();
    return;
  }
  const now = Date.now();
  if (now - state.lastTypingSentAt >= 1200) {
    state.lastTypingSentAt = now;
    sendTypingState(true);
  }
  if (state.typingStopTimer !== null) clearTimeout(state.typingStopTimer);
  state.typingStopTimer = setTimeout(stopTypingNotice, 3000);
}

async function fetchMessages() {
  if (!state.inSession || state.isFetchingMessages) return;
  state.isFetchingMessages = true;
  try {
    const { ok, status, data } = await api(`/api/messages?after_id=${state.lastMessageId}`);
    if (status === 404) {
      finishEndedScreen("A conversa foi encerrada e todo o histórico foi apagado.");
      return;
    }
    if (!ok) return;
    if (!data.active) {
      finishEndedScreen(
        buildPeerEndedSummary(data.ended_by_role, data.ended_reason),
        data.ended_by_role,
        data.ended_reason,
        data.feedback_token
      );
      return;
    }
    renderTypingIndicator(Boolean(data.partner_typing));
    if (data.risk_alert_message) showRiskAlert(data.risk_alert_message, data.risk_alert_level);
    for (const msg of data.messages) {
      state.lastMessageId = Math.max(state.lastMessageId, msg.id);
      appendMessage(msg);
    }
  } catch (_) {
    /* rede instável: tenta de novo no próximo ciclo */
  } finally {
    state.isFetchingMessages = false;
  }
}

async function sendMessage(event) {
  event.preventDefault();
  if (state.isSendingMessage || !state.inSession) return;
  const input = $("msg-input");
  const sendBtn = $("send-btn");
  const text = input.value;
  if (!text.trim()) return;

  state.isSendingMessage = true;
  sendBtn.disabled = true;
  sendBtn.textContent = "Enviando...";
  showBanner("abuse-banner", "");
  showBanner("privacy-banner", "");
  input.value = ""; // limpa antes da requisição para evitar reenvio com Enter repetido
  stopTypingNotice();

  try {
    const { ok, status, data } = await api("/api/messages", { method: "POST", body: { text } });
    if (status === 429 || status === 400) {
      input.value = text;
      showBanner("abuse-banner", data.error || "Aguarde alguns segundos antes de enviar novamente.");
      return;
    }
    if (!ok) {
      finishEndedScreen(data.error || "A conversa foi encerrada.");
      return;
    }
    if (data.risk_alert_message) showRiskAlert(data.risk_alert_message, data.risk_level);
    if (!data.allowed) {
      input.value = text;
      showBanner("abuse-banner", data.feedback_message || "Mensagem não enviada.");
      return;
    }
    if (data.privacy_notice) showBanner("privacy-banner", data.privacy_notice);
    if (data.message) {
      state.lastMessageId = Math.max(state.lastMessageId, data.message.id);
      appendMessage(data.message);
    }
  } catch (_) {
    input.value = text;
    showBanner("abuse-banner", "Falha de conexão. Sua mensagem não foi enviada; tente de novo.");
  } finally {
    state.isSendingMessage = false;
    sendBtn.disabled = false;
    sendBtn.textContent = "Enviar";
    if (!$("screen-chat").classList.contains("hidden")) input.focus();
  }
}

/* ------------------------------------------------------- Encerramento --- */
async function confirmReport() {
  const btn = $("confirm-report-btn");
  btn.disabled = true;
  btn.textContent = "Encerrando com segurança...";
  stopPolling();
  const { ok, data } = await api("/api/report", { method: "POST", body: {} }).catch(() => ({ ok: false, data: {} }));
  btn.disabled = false;
  btn.textContent = "Confirmar e encerrar agora";
  closeModals();
  finishEndedScreen(
    ok
      ? `Você encerrou a conversa por segurança. ${data.purged_messages} mensagem(ns) apagada(s); ` +
        `restam ${data.remaining_messages} no servidor. Um alerta anônimo foi contado, sem identificar ninguém.`
      : "A conversa foi encerrada e apagada.",
    ok ? data.ended_by_role : state.role,
    "reported",
    ok ? data.feedback_token : null
  );
}

async function endSession() {
  stopPolling();
  const { ok, data } = await api("/api/end", { method: "POST", body: {} }).catch(() => ({ ok: false, data: {} }));
  finishEndedScreen(
    ok
      ? `Você encerrou a conversa. ✅ ${data.purged_messages} mensagem(ns) apagada(s) — ` +
        `restam ${data.remaining_messages} no servidor e a chave de cifra foi destruída.`
      : "A conversa foi encerrada e apagada.",
    ok ? data.ended_by_role : state.role,
    "normal",
    ok ? data.feedback_token : null
  );
}

function buildPeerEndedSummary(endedByRole, endedReason) {
  const erased = "Todo o histórico foi apagado e a chave de cifra foi destruída.";
  if (endedReason === "expired_inactivity") {
    return `A conversa foi encerrada automaticamente após 30 minutos sem mensagens. ${erased}`;
  }
  if (endedByRole === "estudante" || endedByRole === "ouvinte") {
    const actor = endedByRole === "estudante" ? "O estudante" : "O ouvinte";
    const alias = state.partnerAlias ? ` (${state.partnerAlias})` : "";
    if (endedReason === "partner_left") return `${actor}${alias} saiu ou perdeu a conexão. ${erased}`;
    if (endedReason === "reported") return `${actor}${alias} encerrou a conversa por segurança. ${erased}`;
    return `${actor}${alias} encerrou a conversa. ${erased}`;
  }
  return `A conversa foi encerrada. ${erased}`;
}

function finishEndedScreen(summaryText, endedByRole = null, endedReason = "normal", feedbackToken = null) {
  stopPolling();
  closeModals();
  state.inSession = false;
  state.feedbackToken = feedbackToken || null;
  if (state.typingStopTimer !== null) {
    clearTimeout(state.typingStopTimer);
    state.typingStopTimer = null;
  }
  state.lastTypingSentAt = 0;
  renderTypingIndicator(false);
  $("chat-box").textContent = ""; // nada da conversa fica na tela

  const title = $("ended-title");
  if (endedReason === "expired_inactivity") title.textContent = "Conversa encerrada por inatividade";
  else if (endedByRole && endedByRole === state.role) title.textContent = "Você encerrou a conversa";
  else if (endedReason === "partner_left") title.textContent = "A outra pessoa saiu da conversa";
  else title.textContent = "Conversa encerrada";
  $("ended-summary").textContent = summaryText;

  const isStudent = state.role === "estudante";
  $("ended-feedback-section").classList.toggle("hidden", !isStudent || !state.feedbackToken);
  $("ended-listener-section").classList.toggle("hidden", isStudent);
  $("listener-next-btn").classList.toggle("hidden", isStudent);
  $("feedback-controls").classList.remove("hidden");
  $("feedback-thanks").classList.add("hidden");
  showScreen("screen-ended");
  title.focus();
}

async function sendFeedback(helped) {
  const { ok, data } = await api("/api/feedback", {
    method: "POST",
    body: { feedback_token: state.feedbackToken, helped },
  }).catch(() => ({ ok: false, data: {} }));
  state.feedbackToken = null;
  $("feedback-controls").classList.add("hidden");
  const thanks = $("feedback-thanks");
  thanks.textContent = ok
    ? `Obrigado pela avaliação anônima! (${data.summary.helped_yes} de ${data.summary.total} disseram que ajudou)`
    : "Sua avaliação já tinha sido registrada. Obrigado!";
  thanks.classList.remove("hidden");
}

async function listenerNext() {
  const code = state.listenerCode || "";
  const savedTopic = state.topic;
  clearSessionState();
  state.topic = savedTopic;
  const error = await joinNetwork("ouvinte", { listenerCode: code });
  if (error) {
    resetToHome();
    showToast(error, true);
  }
}

function stopPolling() {
  if (state.pollTimer !== null) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function clearSessionState() {
  stopPolling();
  Object.assign(state, {
    token: null,
    alias: null,
    role: null,
    inSession: false,
    partnerAlias: null,
    lastMessageId: 0,
    feedbackToken: null,
    isSendingMessage: false,
    isFetchingMessages: false,
    renderedMessageIds: new Set(),
    lastTypingSentAt: 0,
    urgency: "normal",
  });
}

function resetToHome() {
  closeModals();
  clearSessionState();
  state.listenerCode = "";
  $("chat-box").textContent = "";
  showScreen("screen-home");
  loadHealth();
}

/** Saída rápida: encerra tudo, limpa a tela e abre uma página neutra. */
function quickExit() {
  sendBeaconLeave();
  clearSessionState();
  state.adminToken = null;
  document.body.textContent = "";
  window.location.replace(QUICK_EXIT_URL);
}

/* ------------------------------------------- Painel Administrativo (Psicóloga) */
function openAdminPanel() {
  if (state.adminToken) {
    showScreen("screen-admin");
    $("admin-title").focus();
    loadAdminListeners();
    return;
  }
  $("admin-login-error").classList.add("hidden");
  openModal("admin-login-modal", "#admin-login-code");
}

function showAdminFeedback(message, isError = false, withToast = false) {
  const el = $("admin-form-feedback");
  el.textContent = message || "";
  el.className = message
    ? `alert-banner ${isError ? "alert-abuse" : "alert-attention"}`
    : "hidden";
  if (withToast && message) showToast(message, isError);
}

function generateListenerCode() {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const bytes = new Uint8Array(6);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  let suffix = "";
  for (const b of bytes) suffix += alphabet[b % alphabet.length];
  $("admin-listener-code").value = `ouv-${suffix}`;
}

function resetAdminForm() {
  state.adminEditingId = null;
  $("admin-form-title").textContent = "Cadastrar novo ouvinte";
  $("admin-submit-btn").textContent = "Cadastrar ouvinte";
  $("admin-cancel-edit-btn").classList.add("hidden");
  $("admin-listener-name").value = "";
  $("admin-listener-code").value = "";
  $("perm-public-name").checked = false;
  $("perm-censor-phone").checked = true;
  $("perm-allow-contact").checked = false;
  $("perm-active").checked = true;
}

function startEditListener(listener) {
  state.adminEditingId = listener.id;
  $("admin-form-title").textContent = `Editando ouvinte: ${listener.name}`;
  $("admin-submit-btn").textContent = "Salvar alterações";
  $("admin-cancel-edit-btn").classList.remove("hidden");
  $("admin-listener-name").value = listener.name;
  $("admin-listener-code").value = listener.access_code;
  $("perm-public-name").checked = Boolean(listener.permissions.public_name);
  $("perm-censor-phone").checked = Boolean(listener.permissions.censor_phone);
  $("perm-allow-contact").checked = Boolean(listener.permissions.allow_contact_request);
  $("perm-active").checked = Boolean(listener.active);
  showAdminFeedback("");
  $("admin-listener-name").focus();
}

function createPermBadge(text, activeStyle) {
  const badge = document.createElement("span");
  badge.className = `perm-badge ${activeStyle ? "perm-badge-on" : "perm-badge-off"}`;
  badge.textContent = text;
  return badge;
}

function renderAdminListeners() {
  const listEl = $("admin-listeners-list");
  const countEl = $("admin-listeners-count");
  countEl.textContent = String(state.adminListeners.length);
  listEl.textContent = "";

  if (state.adminListeners.length === 0) {
    const empty = document.createElement("div");
    empty.className = "notice-box";
    empty.textContent =
      "Nenhum ouvinte individual cadastrado ainda. Use o formulário acima para cadastrar ouvintes, definir códigos e configurar permissões.";
    listEl.appendChild(empty);
    return;
  }

  for (const listener of state.adminListeners) {
    const card = document.createElement("div");
    card.className = `admin-listener-card ${listener.active ? "" : "admin-listener-inactive"}`;

    const top = document.createElement("div");
    top.className = "admin-listener-top";

    const titleWrap = document.createElement("div");
    titleWrap.className = "admin-listener-identity";
    const nameEl = document.createElement("strong");
    nameEl.textContent = listener.name;
    const statusPill = document.createElement("span");
    statusPill.className = `badge ${listener.active ? "status-pill-active" : "status-pill-inactive"}`;
    statusPill.textContent = listener.active ? "Ativo" : "Desativado";
    titleWrap.append(nameEl, statusPill);

    const codeWrap = document.createElement("div");
    codeWrap.className = "admin-code-wrap";
    const codeLabel = document.createElement("span");
    codeLabel.className = "muted-small";
    codeLabel.textContent = "Código:";
    const codeEl = document.createElement("code");
    codeEl.className = "admin-code-pill";
    codeEl.textContent = listener.access_code;
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-secondary btn-tiny";
    copyBtn.textContent = "Copiar";
    copyBtn.addEventListener("click", () => {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(listener.access_code).then(() => {
          copyBtn.textContent = "Copiado!";
          setTimeout(() => { copyBtn.textContent = "Copiar"; }, 1400);
        }).catch(() => {});
      }
    });
    codeWrap.append(codeLabel, codeEl, copyBtn);

    top.append(titleWrap, codeWrap);

    const permsRow = document.createElement("div");
    permsRow.className = "perm-badges";
    permsRow.append(
      createPermBadge(
        listener.permissions.public_name ? "Nome público no chat" : "Nome anônimo (OUV-...)",
        listener.permissions.public_name
      ),
      createPermBadge(
        listener.permissions.censor_phone ? "Número censurado" : "Número liberado (sem censura)",
        !listener.permissions.censor_phone
      ),
      createPermBadge(
        listener.permissions.allow_contact_request ? "Contato externo liberado" : "Contato externo bloqueado",
        listener.permissions.allow_contact_request
      )
    );

    const actions = document.createElement("div");
    actions.className = "toolbar-actions";

    const editBtn = document.createElement("button");
    editBtn.type = "button";
    editBtn.className = "btn btn-secondary btn-tiny";
    editBtn.textContent = "Editar";
    editBtn.addEventListener("click", () => startEditListener(listener));

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "btn btn-secondary btn-tiny";
    toggleBtn.textContent = listener.active ? "Desativar" : "Reativar";
    toggleBtn.addEventListener("click", () => toggleListenerActive(listener));

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger btn-tiny";
    delBtn.textContent = "Excluir";
    delBtn.addEventListener("click", () => openDeleteListenerModal(listener));

    actions.append(editBtn, toggleBtn, delBtn);
    card.append(top, permsRow, actions);
    listEl.appendChild(card);
  }
}

async function loadAdminListeners() {
  const { ok, status, data } = await api("/api/admin/listeners", { admin: true }).catch(() => ({
    ok: false,
    status: 0,
    data: {},
  }));
  if (status === 403) {
    state.adminToken = null;
    showScreen("screen-home");
    openModal("admin-login-modal", "#admin-login-code");
    return;
  }
  if (!ok) {
    showAdminFeedback(data.error || "Não foi possível carregar os ouvintes.", true);
    return;
  }
  state.adminListeners = data.listeners || [];
  renderAdminListeners();
}

async function toggleListenerActive(listener) {
  const { ok, status, data } = await api("/api/admin/listeners/update", {
    method: "POST",
    admin: true,
    body: { id: listener.id, active: !listener.active },
  }).catch(() => ({ ok: false, status: 0, data: {} }));
  if (status === 403) {
    state.adminToken = null;
    showScreen("screen-home");
    openModal("admin-login-modal", "#admin-login-code");
    return;
  }
  if (!ok) {
    showAdminFeedback(data.error || "Erro ao atualizar status do ouvinte.", true, true);
    return;
  }
  showAdminFeedback(`Ouvinte "${listener.name}" ${!listener.active ? "reativado" : "desativado"}.`, false, true);
  await loadAdminListeners();
}

function openDeleteListenerModal(listener) {
  state.pendingDeleteListener = listener;
  $("admin-delete-message").textContent =
    `Deseja excluir o cadastro de "${listener.name}" (código: ${listener.access_code})?`;
  openModal("admin-delete-modal", "#confirm-delete-listener-btn");
}

async function confirmDeleteListener() {
  const listener = state.pendingDeleteListener;
  if (!listener) return;
  const btn = $("confirm-delete-listener-btn");
  btn.disabled = true;
  btn.textContent = "Excluindo...";
  try {
    const { ok, status, data } = await api("/api/admin/listeners/delete", {
      method: "POST",
      admin: true,
      body: { id: listener.id },
    }).catch(() => ({ ok: false, status: 0, data: {} }));
    closeModals();
    if (status === 403) {
      state.adminToken = null;
      showScreen("screen-home");
      openModal("admin-login-modal", "#admin-login-code");
      return;
    }
    if (!ok) {
      showAdminFeedback(data.error || "Erro ao excluir ouvinte.", true, true);
      return;
    }
    if (state.adminEditingId === listener.id) resetAdminForm();
    showAdminFeedback(`Cadastro de "${listener.name}" excluído.`, false, true);
    await loadAdminListeners();
  } finally {
    btn.disabled = false;
    btn.textContent = "Excluir cadastro";
  }
}

async function adminLogout() {
  if (state.adminToken) {
    await api("/api/admin/logout", { method: "POST", admin: true, body: {} }).catch(() => {});
  }
  state.adminToken = null;
  state.adminListeners = [];
  resetAdminForm();
  showAdminFeedback("");
  resetToHome();
}

/* ------------------------------------------------------------ Eventos --- */
const ACTIONS = {
  "open-help": () => openModal("help-modal"),
  "close-modals": closeModals,
  "backdrop-close": (el, event) => { if (event.target === el) closeModals(); },
  "quick-exit": quickExit,
  "select-topic": (el) => selectTopic(el.dataset.topic),
  "join-student": async (el) => {
    const error = await joinNetwork("estudante", { urgency: el.dataset.urgency });
    if (error) showToast(error, true);
  },
  "open-listener": () => {
    $("listener-error").classList.add("hidden");
    openModal("listener-modal", "#listener-code");
  },
  "toggle-stats": (el) => toggleStatsPanel(el),
  "open-admin": openAdminPanel,
  "confirm-delete-listener": confirmDeleteListener,
  "admin-logout": adminLogout,
  "admin-generate-code": generateListenerCode,
  "admin-cancel-edit": () => { resetAdminForm(); showAdminFeedback(""); },
  "toggle-breathing": toggleBreathing,
  "toggle-audio": toggleAmbientAudio,
  "leave-queue": leaveQueue,
  "open-report": () => openModal("report-modal", "#confirm-report-btn"),
  "confirm-report": confirmReport,
  "end-session": endSession,
  "toggle-guide": () => toggleListenerGuide(),
  "toggle-emotes": () => toggleEmoteBar(),
  "emote": (el) => insertEmote(el.dataset.emote),
  "feedback": (el) => sendFeedback(el.dataset.helped === "true"),
  "listener-next": listenerNext,
  "reset-home": resetToHome,
};

document.addEventListener("click", (event) => {
  const el = event.target.closest("[data-action]");
  if (!el) return;
  const handler = ACTIONS[el.dataset.action];
  if (handler) handler(el, event);
});

document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  const now = Date.now();
  if (now - state.lastEscapeAt < 800) {
    quickExit(); // Esc duas vezes seguidas
    return;
  }
  state.lastEscapeAt = now;
  closeModals();
});

$("chat-form").addEventListener("submit", sendMessage);
$("msg-input").addEventListener("input", notifyTyping);
$("msg-input").addEventListener("blur", stopTypingNotice);
$("msg-input").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.repeat || state.isSendingMessage)) event.preventDefault();
});

$("listener-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const codeInput = $("listener-code");
  const error = await joinNetwork("ouvinte", { listenerCode: codeInput.value });
  if (error) {
    const box = $("listener-error");
    box.textContent = error;
    box.classList.remove("hidden");
    return;
  }
  codeInput.value = "";
  for (const box of document.querySelectorAll("#listener-form input[type=checkbox]")) box.checked = false;
  $("listener-modal").classList.add("hidden");
});

$("admin-login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const codeInput = $("admin-login-code");
  const errorBox = $("admin-login-error");
  errorBox.classList.add("hidden");
  const { ok, data } = await api("/api/admin/login", {
    method: "POST",
    body: { admin_code: codeInput.value },
  }).catch(() => ({ ok: false, data: { error: "Falha de conexão com o servidor." } }));
  if (!ok) {
    errorBox.textContent = data.error || "Código inválido.";
    errorBox.classList.remove("hidden");
    return;
  }
  codeInput.value = "";
  state.adminToken = data.admin_token;
  closeModals();
  resetAdminForm();
  showAdminFeedback("");
  showScreen("screen-admin");
  $("admin-title").focus();
  await loadAdminListeners();
});

$("admin-listener-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload = {
    name: $("admin-listener-name").value,
    access_code: $("admin-listener-code").value,
    active: $("perm-active").checked,
    permissions: {
      public_name: $("perm-public-name").checked,
      censor_phone: $("perm-censor-phone").checked,
      allow_contact_request: $("perm-allow-contact").checked,
    },
  };
  const isEditing = Boolean(state.adminEditingId);
  if (isEditing) payload.id = state.adminEditingId;

  const { ok, status, data } = await api(
    isEditing ? "/api/admin/listeners/update" : "/api/admin/listeners",
    { method: "POST", admin: true, body: payload }
  ).catch(() => ({ ok: false, status: 0, data: { error: "Falha de conexão." } }));

  if (status === 403) {
    state.adminToken = null;
    showScreen("screen-home");
    openModal("admin-login-modal", "#admin-login-code");
    return;
  }
  if (!ok) {
    showAdminFeedback(data.error || "Não foi possível salvar o ouvinte.", true, true);
    return;
  }
  resetAdminForm();
  showAdminFeedback(
    isEditing
      ? `Alterações salvas para "${data.listener.name}".`
      : `Ouvinte "${data.listener.name}" cadastrado com sucesso!`,
    false,
    true
  );
  await loadAdminListeners();
});

// Fechar a aba encerra a conversa na hora (o parceiro é avisado).
window.addEventListener("pagehide", sendBeaconLeave);

loadHealth();
setInterval(() => {
  if (!$("screen-home").classList.contains("hidden")) loadHealth();
}, 3000);
