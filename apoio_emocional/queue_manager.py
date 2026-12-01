"""Gerenciamento de filas, pareamento automático e ciclo de vida das sessões."""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass

from .identity import (
    AnonymousParticipant,
    UserRole,
    generate_anonymous_participant,
    normalize_topic,
    topic_label,
)
from .moderation import CVV_ALERT_MESSAGE, ModerationResult, moderate_message
from .storage import E2EE_CIPHER_BACKEND, EphemeralStorage, SessionRecord, SessionSummary, StoredMessage


class RateLimitError(Exception):
    """Exceção lançada quando um participante excede o limite de taxa anti-spam."""


@dataclass(frozen=True)
class JoinResult:
    """Estado retornado quando um usuário entra na rede anônima."""

    participant: AnonymousParticipant
    status: str  # "paired" ou "waiting"
    session: SessionRecord | None = None
    queue_position: int | None = None


@dataclass(frozen=True)
class SendMessageResult:
    """Resultado do envio de uma mensagem dentro de uma sessão."""

    moderation: ModerationResult
    stored_message: StoredMessage | None = None


@dataclass(frozen=True)
class EndSessionResult:
    """Confirmação do encerramento da sessão e limpeza dos dados."""

    session_id: str
    purged_messages: int
    remaining_messages: int
    summary: SessionSummary | None = None
    ended_by_role: str | None = None
    ended_reason: str = "normal"


class SupportNetworkManager:
    """Orquestra filas de pareamento, chat moderado e encerramento seguro."""

    def __init__(
        self,
        storage: EphemeralStorage | None = None,
        inactivity_timeout_seconds: float = 1800.0,
        rate_limit_max_messages: int = 8,
        rate_limit_window_seconds: float = 10.0,
    ) -> None:
        self._storage = storage if storage is not None else EphemeralStorage()
        self._inactivity_timeout_seconds = inactivity_timeout_seconds
        self._rate_limit_max_messages = rate_limit_max_messages
        self._rate_limit_window_seconds = rate_limit_window_seconds
        self._lock = threading.RLock()
        self._student_queue: deque[AnonymousParticipant] = deque()
        self._listener_queue: deque[AnonymousParticipant] = deque()
        self._participants: dict[str, AnonymousParticipant] = {}
        self._user_topic: dict[str, str] = {}
        self._user_public_key: dict[str, str] = {}
        self._user_session: dict[str, str] = {}
        self._ended_sessions_for_user: dict[str, str] = {}
        self._ended_session_meta: dict[str, dict[str, str]] = {}
        self._typing_until: dict[tuple[str, str], float] = {}
        self._rate_windows: dict[str, deque[float]] = {}

    @property
    def storage(self) -> EphemeralStorage:
        return self._storage

    def cleanup_expired_sessions(self) -> list[str]:
        """Encerra automaticamente sessões inativas para garantir descarte por TTL."""
        with self._lock:
            expired_ids = self._storage.purge_expired_sessions(self._inactivity_timeout_seconds)
            if expired_ids:
                expired_set = set(expired_ids)
                for sid in expired_ids:
                    self._ended_session_meta[sid] = {
                        "ended_by_role": "sistema",
                        "ended_reason": "expired_inactivity",
                    }
                for uid, sid in list(self._user_session.items()):
                    if sid in expired_set:
                        self._user_session.pop(uid, None)
                        self._ended_sessions_for_user[uid] = sid
                        self._typing_until.pop((sid, uid), None)
            return expired_ids

    def get_ended_session_meta(self, session_id: str) -> dict[str, str | None]:
        """Retorna metadados efêmeros de quem encerrou a sessão (sem PII)."""
        with self._lock:
            meta = self._ended_session_meta.get(session_id)
            if meta is None:
                return {"ended_by_role": None, "ended_reason": "normal"}
            return {
                "ended_by_role": meta.get("ended_by_role"),
                "ended_reason": meta.get("ended_reason", "normal"),
            }

    def _check_rate_limit_locked(self, actor_id: str) -> None:
        now = time.time()
        window = self._rate_windows.setdefault(actor_id, deque())
        cutoff = now - self._rate_limit_window_seconds
        while window and window[0] < cutoff:
            window.popleft()
        if len(window) >= self._rate_limit_max_messages:
            raise RateLimitError("Muitas mensagens em pouco tempo. Aguarde alguns segundos.")
        window.append(now)

    def join(
        self,
        role: UserRole | str,
        topic: str | None = None,
        public_key: str | None = None,
    ) -> JoinResult:
        """Cria um participante anônimo, entra na fila e tenta pareamento imediato."""
        participant = generate_anonymous_participant(role)
        safe_topic = normalize_topic(topic)
        clean_key = (
            public_key.strip()
            if isinstance(public_key, str) and 20 <= len(public_key.strip()) <= 2048
            else None
        )
        with self._lock:
            self.cleanup_expired_sessions()
            self._participants[participant.user_id] = participant
            self._user_topic[participant.user_id] = safe_topic
            if clean_key is not None:
                self._user_public_key[participant.user_id] = clean_key
            if participant.role is UserRole.ESTUDANTE:
                self._student_queue.append(participant)
            else:
                self._listener_queue.append(participant)

            session = self._try_pair_locked()
            if session is not None:
                return JoinResult(
                    participant=participant,
                    status="paired",
                    session=session,
                    queue_position=None,
                )

            queue = (
                self._student_queue
                if participant.role is UserRole.ESTUDANTE
                else self._listener_queue
            )
            return JoinResult(
                participant=participant,
                status="waiting",
                session=None,
                queue_position=len(queue),
            )

    def _try_pair_locked(self) -> SessionRecord | None:
        if not self._student_queue or not self._listener_queue:
            return None
        student = self._student_queue.popleft()
        listener = self._listener_queue.popleft()
        student_topic = self._user_topic.get(student.user_id, "nao_definido")
        listener_topic = self._user_topic.get(listener.user_id, "nao_definido")
        chosen_topic = student_topic if student_topic != "nao_definido" else listener_topic
        student_pk = self._user_public_key.get(student.user_id)
        listener_pk = self._user_public_key.get(listener.user_id)
        session_id = uuid.uuid4().hex
        session = self._storage.create_session(
            session_id,
            student,
            listener,
            topic=chosen_topic,
            student_public_key=student_pk,
            listener_public_key=listener_pk,
        )
        self._user_session[student.user_id] = session_id
        self._user_session[listener.user_id] = session_id
        self._ended_sessions_for_user.pop(student.user_id, None)
        self._ended_sessions_for_user.pop(listener.user_id, None)
        return session

    def get_status(self, user_id: str) -> dict[str, object]:
        """Consulta o estado atual do participante (em espera, pareado ou encerrado)."""
        with self._lock:
            self.cleanup_expired_sessions()
            participant = self._participants.get(user_id)
            if participant is None:
                return {"status": "unknown"}

            session_id = self._user_session.get(user_id)
            if session_id is not None:
                session = self._storage.get_session(session_id)
                if session is not None:
                    is_student = participant.role is UserRole.ESTUDANTE
                    partner_alias = session.listener_alias if is_student else session.student_alias
                    partner_public_key = (
                        session.listener_public_key if is_student else session.student_public_key
                    )
                    return {
                        "status": "paired",
                        "user_id": participant.user_id,
                        "alias": participant.alias,
                        "role": participant.role.value,
                        "session_id": session.session_id,
                        "partner_alias": partner_alias,
                        "cipher_backend": session.cipher_backend,
                        "e2ee": session.cipher_backend == E2EE_CIPHER_BACKEND,
                        "partner_public_key": (
                            partner_public_key
                            if session.cipher_backend == E2EE_CIPHER_BACKEND
                            else None
                        ),
                        "topic": session.topic,
                        "topic_label": topic_label(session.topic),
                    }

            if user_id in self._ended_sessions_for_user:
                return {
                    "status": "ended",
                    "user_id": participant.user_id,
                    "alias": participant.alias,
                    "role": participant.role.value,
                    "session_id": self._ended_sessions_for_user[user_id],
                }

            queue = (
                self._student_queue
                if participant.role is UserRole.ESTUDANTE
                else self._listener_queue
            )
            for index, queued in enumerate(queue, start=1):
                if queued.user_id == user_id:
                    user_topic = self._user_topic.get(user_id, "geral")
                    return {
                        "status": "waiting",
                        "user_id": participant.user_id,
                        "alias": participant.alias,
                        "role": participant.role.value,
                        "queue_position": index,
                        "topic": user_topic,
                        "topic_label": topic_label(user_topic),
                        "waiting_students": len(self._student_queue),
                        "waiting_listeners": len(self._listener_queue),
                    }

            return {"status": "unknown"}

    def leave_queue(self, user_id: str) -> bool:
        """Remove participante da fila de espera antes do pareamento."""
        with self._lock:
            participant = self._participants.get(user_id)
            if participant is None:
                return False
            queue = (
                self._student_queue
                if participant.role is UserRole.ESTUDANTE
                else self._listener_queue
            )
            for item in list(queue):
                if item.user_id == user_id:
                    queue.remove(item)
                    self._participants.pop(user_id, None)
                    self._user_topic.pop(user_id, None)
                    self._user_public_key.pop(user_id, None)
                    return True
            return False

    def set_typing(self, session_id: str, user_id: str, is_typing: bool = True) -> None:
        """Atualiza o indicador efêmero de digitação de um participante."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            if user_id not in (session.student_id, session.listener_id):
                raise PermissionError("Participante não pertence a esta sessão.")
            if is_typing:
                self._typing_until[(session_id, user_id)] = time.time() + 6.0
            else:
                self._typing_until.pop((session_id, user_id), None)
            self._storage.touch_session(session_id)

    def is_partner_typing(self, session_id: str, requester_id: str) -> bool:
        """Indica se o outro participante digitou nos últimos segundos."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                return False
            partner_id = (
                session.listener_id
                if requester_id == session.student_id
                else session.student_id
            )
            until = self._typing_until.get((session_id, partner_id), 0.0)
            return until > time.time()

    def send_message(
        self,
        session_id: str,
        sender_id: str,
        text: str,
        *,
        e2ee: bool = False,
        risk_alert: bool = False,
    ) -> SendMessageResult:
        """Modera (quando aplicável), valida taxa e envia uma mensagem na sessão ativa."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            if sender_id not in (session.student_id, session.listener_id):
                raise PermissionError("Participante não pertence a esta sessão.")
            self._check_rate_limit_locked(sender_id)
            sender = self._participants[sender_id]
            self._typing_until.pop((session_id, sender_id), None)

        if e2ee:
            if session.cipher_backend != E2EE_CIPHER_BACKEND:
                raise ValueError("Sessão atual não utiliza criptografia ponta a ponta.")
            clean_payload = text.strip()
            if not clean_payload or len(clean_payload) > 8192:
                raise ValueError("Carga cifrada E2EE inválida.")
            stored = self._storage.save_message(
                session_id=session_id,
                sender=sender,
                plaintext=clean_payload,
                risk_alert=risk_alert,
                e2ee=True,
            )
            moderation = ModerationResult(
                allowed=True,
                abuse_detected=False,
                risk_detected=risk_alert,
                feedback_message=None,
                risk_alert_message=CVV_ALERT_MESSAGE if risk_alert else None,
            )
            return SendMessageResult(moderation=moderation, stored_message=stored)

        moderation = moderate_message(text)
        if not moderation.allowed:
            return SendMessageResult(moderation=moderation, stored_message=None)

        stored = self._storage.save_message(
            session_id=session_id,
            sender=sender,
            plaintext=text.strip(),
            risk_alert=moderation.risk_detected,
            e2ee=False,
        )
        return SendMessageResult(moderation=moderation, stored_message=stored)

    def fetch_messages(
        self,
        session_id: str,
        requester_id: str,
        after_id: int = 0,
    ) -> list[StoredMessage]:
        """Retorna mensagens da sessão ativa para um dos participantes pareados."""
        with self._lock:
            self.cleanup_expired_sessions()
            session = self._storage.get_session(session_id)
            if session is None:
                return []
            if requester_id not in (session.student_id, session.listener_id):
                raise PermissionError("Participante não autorizado para esta sessão.")
        return self._storage.get_messages(session_id, after_id=after_id)

    def end_session(
        self,
        session_id: str,
        requester_id: str,
        reason: str = "normal",
    ) -> EndSessionResult:
        """Encerra a sessão ativa e apaga definitivamente o histórico da conversa."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            if requester_id not in (session.student_id, session.listener_id):
                raise PermissionError("Apenas participantes da sessão podem encerrá-la.")

            actor_role = "estudante" if requester_id == session.student_id else "ouvinte"
            purged = self._storage.end_session(session_id, reason=reason)
            remaining = self._storage.count_raw_messages(session_id)
            summary = self._storage.get_summary_for_session(session_id)
            self._user_session.pop(session.student_id, None)
            self._user_session.pop(session.listener_id, None)
            self._typing_until.pop((session_id, session.student_id), None)
            self._typing_until.pop((session_id, session.listener_id), None)
            self._ended_sessions_for_user[session.student_id] = session_id
            self._ended_sessions_for_user[session.listener_id] = session_id
            self._ended_session_meta[session_id] = {
                "ended_by_role": actor_role,
                "ended_reason": reason,
            }

            return EndSessionResult(
                session_id=session_id,
                purged_messages=purged,
                remaining_messages=remaining,
                summary=summary,
                ended_by_role=actor_role,
                ended_reason=reason,
            )

    def report_and_end_session(self, session_id: str, requester_id: str) -> EndSessionResult:
        """Encerra imediatamente uma sessão denunciada e registra métrica anônima."""
        return self.end_session(session_id, requester_id, reason="reported")

    def submit_feedback(self, helped: bool) -> dict[str, int]:
        """Registra avaliação anônima pós-atendimento ('Esta conversa ajudou?')."""
        return self._storage.record_anonymous_feedback(helped)

    def queue_stats(self) -> dict[str, int]:
        """Retorna apenas contadores anônimos das filas."""
        with self._lock:
            self.cleanup_expired_sessions()
            return {
                "waiting_students": len(self._student_queue),
                "waiting_listeners": len(self._listener_queue),
            }
