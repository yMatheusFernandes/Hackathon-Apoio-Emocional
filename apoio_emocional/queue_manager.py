"""Orquestração da rede: fila, pareamento, chat moderado e encerramento seguro.

Regras de privacidade aplicadas aqui:

* O cliente se identifica apenas pelo **token secreto**; o servidor descobre
  sozinho a sessão de cada token (o cliente não escolhe a sessão).
* Nenhuma resposta contém o token de outra pessoa.
* Ao encerrar, a sessão é apagada e, depois de alguns minutos, **tudo** o que
  o servidor lembrava sobre os participantes também é esquecido.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from . import config
from .archive import AnonymousArchive, SessionSummary
from .identity import (
    AnonymousParticipant,
    UserRole,
    generate_anonymous_participant,
    normalize_topic,
    parse_role,
    topic_label,
)
from .listeners import ListenerPermissions, ListenerRegistry
from .moderation import ModerationResult, RiskLevel, alert_for, moderate_message
from .pairing_queue import PairingQueue, Urgency
from .storage import ActiveSessionStore, SessionRecord, StoredMessage


# --------------------------------------------------------------------------- #
# Erros de domínio (o servidor HTTP converte cada um em um código de status)
# --------------------------------------------------------------------------- #
class SupportNetworkError(Exception):
    """Base dos erros esperados da rede de apoio."""


class UnknownParticipantError(SupportNetworkError):
    """Token desconhecido, expirado ou já esquecido."""


class NotInSessionError(SupportNetworkError):
    """O participante não está em uma conversa ativa."""


class ListenerNotAuthorizedError(SupportNetworkError):
    """Código de ouvinte ausente ou incorreto."""


class QueueFullError(SupportNetworkError):
    """A fila atingiu o limite de pessoas esperando."""


class RateLimitError(SupportNetworkError):
    """Muitas mensagens em pouco tempo."""


class InvalidFeedbackTokenError(SupportNetworkError):
    """Avaliação sem token válido ou já usada."""


class AdminNotAuthorizedError(SupportNetworkError):
    """Credencial administrativa ausente, inválida ou expirada."""


class EndReason(str, Enum):
    """Motivos de encerramento de uma sessão."""

    NORMAL = "normal"
    REPORTED = "reported"
    EXPIRED_INACTIVITY = "expired_inactivity"
    PARTNER_LEFT = "partner_left"


# --------------------------------------------------------------------------- #
# Resultados devolvidos ao servidor HTTP e à CLI
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class JoinResult:
    participant: AnonymousParticipant
    session: SessionRecord | None
    queue_position: int | None
    permissions: ListenerPermissions | None = None


@dataclass(frozen=True)
class SendResult:
    moderation: ModerationResult
    message: StoredMessage | None


@dataclass(frozen=True)
class EndResult:
    purged_messages: int
    remaining_messages: int
    summary: SessionSummary | None
    ended_by_role: str
    ended_reason: str
    feedback_token: str | None


@dataclass
class _EndedInfo:
    ended_by_role: str
    ended_reason: str
    feedback_token: str | None
    forget_at: float


@dataclass
class _ParticipantState:
    participant: AnonymousParticipant
    topic: str
    last_seen: float = field(default_factory=time.monotonic)
    session_id: str | None = None
    typing_until: float = 0.0
    sent_at: deque[float] = field(default_factory=deque)
    ended: _EndedInfo | None = None
    listener_permissions: ListenerPermissions = field(default_factory=ListenerPermissions)
    listener_id: str | None = None


def public_message(message: StoredMessage, viewer_token: str) -> dict[str, Any]:
    """Converte uma mensagem para JSON **sem** expor o token de quem enviou."""
    return {
        "id": message.message_id,
        "is_mine": message.sender_token == viewer_token,
        "sender_alias": message.sender_alias,
        "sender_role": message.sender_role.value,
        "content": message.content,
        "risk_level": message.risk_level,
        "created_at": message.created_at,
    }


class SupportNetworkManager:
    """Coordena a fila, as sessões, a moderação e o descarte dos dados."""

    def __init__(
        self,
        store: ActiveSessionStore | None = None,
        archive: AnonymousArchive | None = None,
        listeners: ListenerRegistry | None = None,
        *,
        inactivity_timeout: float = config.INACTIVITY_TIMEOUT_SECONDS,
        heartbeat_timeout: float = config.HEARTBEAT_TIMEOUT_SECONDS,
        ended_retention: float = config.ENDED_META_RETENTION_SECONDS,
        rate_limit: int = config.MESSAGE_RATE_LIMIT,
        rate_window: float = config.MESSAGE_RATE_WINDOW_SECONDS,
        listener_code: str = config.LISTENER_ACCESS_CODE,
        admin_code: str = config.PSYCHOLOGIST_ADMIN_CODE,
    ) -> None:
        self.store = store if store is not None else ActiveSessionStore()
        self.archive = archive if archive is not None else AnonymousArchive()
        self.listeners = listeners if listeners is not None else ListenerRegistry()
        self._inactivity_timeout = inactivity_timeout
        self._heartbeat_timeout = heartbeat_timeout
        self._ended_retention = ended_retention
        self._rate_limit = rate_limit
        self._rate_window = rate_window
        self._listener_code = listener_code
        self._admin_code = admin_code
        self._lock = threading.RLock()
        self._people: dict[str, _ParticipantState] = {}
        self._student_queue = PairingQueue()
        self._listener_queue = PairingQueue()
        self._feedback_tokens: dict[str, float] = {}
        self._admin_tokens: dict[str, float] = {}

    # ------------------------------------------------------------------ #
    # Entrada na rede
    # ------------------------------------------------------------------ #
    def join(
        self,
        role: UserRole | str,
        topic: str | None = None,
        urgency: Urgency = Urgency.NORMAL,
        listener_code: str | None = None,
    ) -> JoinResult:
        """Cria um participante anônimo, coloca-o na fila e tenta parear."""
        resolved_role = parse_role(role)
        listener_permissions = ListenerPermissions()
        listener_id: str | None = None
        custom_alias: str | None = None

        if resolved_role is UserRole.OUVINTE:
            profile = self.listeners.find_by_code(listener_code)
            if profile is not None:
                if not profile.active:
                    raise ListenerNotAuthorizedError(
                        "Seu código de ouvinte está desativado. Procure a psicóloga responsável."
                    )
                listener_permissions = profile.permissions
                listener_id = profile.listener_id
                if listener_permissions.public_name:
                    custom_alias = profile.name
            elif not self._listener_code_ok(listener_code):
                raise ListenerNotAuthorizedError(
                    "Código de ouvinte inválido. Peça o código à coordenação do projeto."
                )

        participant = generate_anonymous_participant(resolved_role, custom_alias=custom_alias)
        with self._lock:
            self.cleanup()
            queue = self._queue_for(resolved_role)
            if len(queue) >= config.MAX_QUEUE_SIZE:
                raise QueueFullError("A fila está cheia no momento. Tente novamente em instantes.")
            self._people[participant.token] = _ParticipantState(
                participant,
                normalize_topic(topic),
                listener_permissions=listener_permissions,
                listener_id=listener_id,
            )
            # Ouvintes não declaram urgência: só o estudante sabe o quanto precisa falar.
            queue.push(participant.token, urgency if resolved_role is UserRole.ESTUDANTE else Urgency.NORMAL)
            session = self._try_pair()
            in_this_session = session is not None and session.has_member(participant.token)
            return JoinResult(
                participant=participant,
                session=session if in_this_session else None,
                queue_position=None if in_this_session else queue.position(participant.token),
                permissions=listener_permissions if resolved_role is UserRole.OUVINTE else None,
            )

    def _listener_code_ok(self, code: str | None) -> bool:
        if not self._listener_code:
            return True
        return hmac.compare_digest(str(code or "").strip().encode(), self._listener_code.encode())

    def _queue_for(self, role: UserRole) -> PairingQueue:
        return self._student_queue if role is UserRole.ESTUDANTE else self._listener_queue

    def _try_pair(self) -> SessionRecord | None:
        if not self._student_queue or not self._listener_queue:
            return None
        student = self._people[self._student_queue.pop()]  # type: ignore[index]
        listener = self._people[self._listener_queue.pop()]  # type: ignore[index]
        topic = student.topic if student.topic != "nao_definido" else listener.topic
        session = self.store.create_session(
            uuid.uuid4().hex, student.participant, listener.participant, topic
        )
        student.session_id = listener.session_id = session.session_id
        return session

    # ------------------------------------------------------------------ #
    # Consultas
    # ------------------------------------------------------------------ #
    def _state(self, token: str) -> _ParticipantState:
        state = self._people.get(token)
        if state is None:
            raise UnknownParticipantError("Participante desconhecido ou sessão já apagada.")
        state.last_seen = time.monotonic()
        return state

    def _active_session(self, state: _ParticipantState) -> SessionRecord:
        session = self.store.get_session(state.session_id) if state.session_id else None
        if session is None:
            raise NotInSessionError("Você não está em uma conversa ativa.")
        return session

    def status(self, token: str) -> dict[str, Any]:
        """Estado do participante: esperando, pareado ou encerrado."""
        with self._lock:
            self.cleanup()
            state = self._people.get(token)
            if state is None:
                return {"status": "unknown"}
            state.last_seen = time.monotonic()
            me = state.participant
            base: dict[str, Any] = {"alias": me.alias, "role": me.role.value}
            if me.role is UserRole.OUVINTE:
                base["permissions"] = state.listener_permissions.to_dict()
            if state.ended is not None:
                return {**base, "status": "ended", **self._ended_payload(state.ended)}
            if state.session_id is not None:
                session = self._active_session(state)
                _, partner_alias = session.partner_of(token)
                return {
                    **base,
                    "status": "paired",
                    "partner_alias": partner_alias,
                    "cipher_backend": session.cipher_backend,
                    "topic": session.topic,
                    "topic_label": topic_label(session.topic),
                }
            queue = self._queue_for(me.role)
            return {
                **base,
                "status": "waiting",
                "queue_position": queue.position(token),
                "topic": state.topic,
                "topic_label": topic_label(state.topic),
                **self.queue_stats(),
            }

    @staticmethod
    def _ended_payload(info: _EndedInfo) -> dict[str, Any]:
        return {
            "ended_by_role": info.ended_by_role,
            "ended_reason": info.ended_reason,
            "feedback_token": info.feedback_token,
        }

    def queue_stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "waiting_students": len(self._student_queue),
                "waiting_listeners": len(self._listener_queue),
            }

    def audit(self) -> dict[str, int]:
        """Contagens que provam o descarte (nenhum conteúdo é exposto)."""
        with self._lock:
            return {
                "active_sessions": self.store.count_sessions(),
                "stored_messages": self.store.count_messages(),
                "active_cipher_keys": self.store.count_active_keys(),
                "participants_in_memory": len(self._people),
                **self.queue_stats(),
            }

    # ------------------------------------------------------------------ #
    # Chat
    # ------------------------------------------------------------------ #
    def set_typing(self, token: str, is_typing: bool) -> None:
        with self._lock:
            state = self._state(token)
            session = self._active_session(state)
            state.typing_until = (
                time.monotonic() + config.TYPING_INDICATOR_SECONDS if is_typing else 0.0
            )
            self.store.touch(session.session_id)

    def _check_rate_limit(self, state: _ParticipantState) -> None:
        now = time.monotonic()
        while state.sent_at and state.sent_at[0] < now - self._rate_window:
            state.sent_at.popleft()
        if len(state.sent_at) >= self._rate_limit:
            raise RateLimitError("Muitas mensagens em pouco tempo. Aguarde alguns segundos.")
        state.sent_at.append(now)

    def send_message(self, token: str, text: str) -> SendResult:
        """Modera em Python e, se permitido, cifra e entrega a mensagem."""
        if len(text) > config.MAX_MESSAGE_LENGTH:
            raise ValueError(f"A mensagem pode ter no máximo {config.MAX_MESSAGE_LENGTH} caracteres.")
        with self._lock:
            state = self._state(token)
            session = self._active_session(state)
            self._check_rate_limit(state)
            state.typing_until = 0.0
            permissions = (
                state.listener_permissions if state.participant.role is UserRole.OUVINTE else None
            )
            moderation = moderate_message(text, state.participant.role, permissions=permissions)
            if not moderation.allowed:
                return SendResult(moderation, None)
            stored = self.store.save_message(
                session.session_id,
                state.participant,
                moderation.delivered_text,
                int(moderation.risk_level),
            )
            return SendResult(moderation, stored)

    def fetch_messages(self, token: str, after_id: int = 0) -> dict[str, Any]:
        """Mensagens novas para quem pergunta, já com o alerta certo para o papel dele."""
        with self._lock:
            self.cleanup()
            state = self._state(token)
            if state.ended is not None or state.session_id is None:
                ended = self._ended_payload(state.ended) if state.ended else {}
                return {"active": False, "messages": [], **ended}
            session = self._active_session(state)
            messages = self.store.get_messages(session.session_id, after_id=after_id)
            partner_token, _ = session.partner_of(token)
            partner = self._people.get(partner_token)
            level, alert = self._alert_for_viewer(messages, token, state.participant.role)
            return {
                "active": True,
                "partner_typing": bool(partner and partner.typing_until > time.monotonic()),
                "risk_alert_level": int(level),
                "risk_alert_message": alert,
                "messages": [public_message(message, token) for message in messages],
            }

    @staticmethod
    def _alert_for_viewer(
        messages: list[StoredMessage], viewer_token: str, viewer_role: UserRole
    ) -> tuple[RiskLevel, str | None]:
        """Escolhe o alerta da mensagem mais grave, adequado a quem está vendo."""
        worst = max(messages, key=lambda message: message.risk_level, default=None)
        if worst is None or worst.risk_level == RiskLevel.NENHUM:
            return RiskLevel.NENHUM, None
        level = RiskLevel(worst.risk_level)
        is_author = worst.sender_token == viewer_token
        return level, alert_for(level, is_author=is_author, viewer_role=viewer_role)

    # ------------------------------------------------------------------ #
    # Saída e encerramento
    # ------------------------------------------------------------------ #
    def leave(self, token: str) -> bool:
        """Sai da fila ou, se já estiver conversando, encerra a conversa."""
        with self._lock:
            state = self._people.get(token)
            if state is None:
                return False
            if state.session_id is not None and state.ended is None:
                self._end(state, EndReason.PARTNER_LEFT)
                return True
            removed = self._queue_for(state.participant.role).remove(token)
            if removed:
                del self._people[token]
            return removed

    def end_session(self, token: str, reason: EndReason = EndReason.NORMAL) -> EndResult:
        """Encerra a conversa de quem pediu e apaga todo o histórico."""
        with self._lock:
            state = self._state(token)
            self._active_session(state)
            return self._end(state, reason)

    def report_and_end(self, token: str) -> EndResult:
        return self.end_session(token, EndReason.REPORTED)

    def _end(self, actor: _ParticipantState, reason: EndReason) -> EndResult:
        session_id = actor.session_id
        assert session_id is not None  # garantido pelos chamadores
        report = self.store.purge_session(session_id)
        summary = self.archive.record_session(report, reason.value) if report else None
        ended_by = "sistema" if reason is EndReason.EXPIRED_INACTIVITY else actor.participant.role.value
        feedback_token = secrets.token_urlsafe(16)
        self._feedback_tokens[feedback_token] = time.monotonic() + self._ended_retention
        forget_at = time.monotonic() + self._ended_retention
        members = [report.session.student_token, report.session.listener_token] if report else [actor.participant.token]
        for member_token in members:
            member = self._people.get(member_token)
            if member is None:
                continue
            is_student = member.participant.role is UserRole.ESTUDANTE
            member.ended = _EndedInfo(
                ended_by_role=ended_by,
                ended_reason=reason.value,
                feedback_token=feedback_token if is_student else None,
                forget_at=forget_at,
            )
            member.session_id = None
            member.typing_until = 0.0
        return EndResult(
            purged_messages=report.purged_messages if report else 0,
            remaining_messages=self.store.count_messages(session_id),
            summary=summary,
            ended_by_role=ended_by,
            ended_reason=reason.value,
            feedback_token=feedback_token if actor.participant.role is UserRole.ESTUDANTE else None,
        )

    def submit_feedback(self, feedback_token: str, helped: bool) -> dict[str, int]:
        """Registra a avaliação anônima; cada token de avaliação vale uma vez."""
        with self._lock:
            expires_at = self._feedback_tokens.pop(str(feedback_token or ""), None)
            if expires_at is None or expires_at < time.monotonic():
                raise InvalidFeedbackTokenError("Avaliação já enviada ou expirada.")
            for state in self._people.values():
                if state.ended and state.ended.feedback_token == feedback_token:
                    state.ended.feedback_token = None
        return self.archive.record_feedback(helped)

    # ------------------------------------------------------------------ #
    # Limpeza automática (chamada a cada requisição)
    # ------------------------------------------------------------------ #
    def cleanup(self) -> None:
        """Expira sessões paradas, detecta quem saiu e esquece participantes."""
        with self._lock:
            now = time.monotonic()
            for session_id in self.store.inactive_session_ids(self._inactivity_timeout):
                actor = next((s for s in self._people.values() if s.session_id == session_id), None)
                if actor is not None:
                    self._end(actor, EndReason.EXPIRED_INACTIVITY)
                else:
                    self.store.purge_session(session_id)
            for state in list(self._people.values()):
                silent_for = now - state.last_seen
                if state.ended is not None:
                    if state.ended.forget_at <= now:
                        del self._people[state.participant.token]
                elif silent_for > self._heartbeat_timeout:
                    if state.session_id is not None:
                        self._end(state, EndReason.PARTNER_LEFT)
                    else:
                        self._queue_for(state.participant.role).remove(state.participant.token)
                        del self._people[state.participant.token]
            for feedback_token, expires_at in list(self._feedback_tokens.items()):
                if expires_at <= now:
                    del self._feedback_tokens[feedback_token]
            for admin_token, expires_at in list(self._admin_tokens.items()):
                if expires_at <= now:
                    del self._admin_tokens[admin_token]

    # ------------------------------------------------------------------ #
    # Painel administrativo da psicóloga
    # ------------------------------------------------------------------ #
    def admin_login(self, admin_code: str | None) -> str:
        """Autentica a psicóloga e emite um token administrativo efêmero."""
        expected = self._admin_code.encode("utf-8")
        provided = str(admin_code or "").strip().encode("utf-8")
        if not expected or not hmac.compare_digest(provided, expected):
            raise AdminNotAuthorizedError("Código administrativo inválido.")
        token = secrets.token_urlsafe(32)
        with self._lock:
            self.cleanup()
            self._admin_tokens[token] = time.monotonic() + config.ADMIN_SESSION_TTL_SECONDS
        return token

    def admin_logout(self, admin_token: str | None) -> None:
        with self._lock:
            self._admin_tokens.pop(str(admin_token or "").strip(), None)

    def _require_admin(self, admin_token: str | None) -> None:
        token = str(admin_token or "").strip()
        with self._lock:
            expires_at = self._admin_tokens.get(token)
            now = time.monotonic()
            if expires_at is None or expires_at <= now:
                self._admin_tokens.pop(token, None)
                raise AdminNotAuthorizedError("Sessão administrativa expirada ou não autenticada.")
            self._admin_tokens[token] = now + config.ADMIN_SESSION_TTL_SECONDS

    def admin_list_listeners(self, admin_token: str | None) -> list[dict[str, Any]]:
        self._require_admin(admin_token)
        return [item.to_dict() for item in self.listeners.list_listeners()]

    def admin_create_listener(
        self,
        admin_token: str | None,
        *,
        name: str,
        access_code: str,
        permissions: dict[str, Any] | ListenerPermissions | None = None,
        active: bool = True,
    ) -> dict[str, Any]:
        self._require_admin(admin_token)
        created = self.listeners.create_listener(
            name=name,
            access_code=access_code,
            permissions=permissions,
            active=active,
        )
        return created.to_dict()

    def admin_update_listener(
        self,
        admin_token: str | None,
        listener_id: str,
        *,
        name: str | None = None,
        access_code: str | None = None,
        permissions: dict[str, Any] | ListenerPermissions | None = None,
        active: bool | None = None,
    ) -> dict[str, Any]:
        self._require_admin(admin_token)
        updated = self.listeners.update_listener(
            listener_id,
            name=name,
            access_code=access_code,
            permissions=permissions,
            active=active,
        )
        return updated.to_dict()

    def admin_delete_listener(self, admin_token: str | None, listener_id: str) -> bool:
        self._require_admin(admin_token)
        return self.listeners.delete_listener(listener_id)

    def close(self) -> None:
        """Apaga tudo o que estiver ativo (usado ao desligar o servidor)."""
        with self._lock:
            self._people.clear()
            self._feedback_tokens.clear()
            self._admin_tokens.clear()
            self.store.close()
            self.archive.close()
            self.listeners.close()
