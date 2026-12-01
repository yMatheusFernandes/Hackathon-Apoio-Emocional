"""Gerenciamento de filas, pareamento automático e ciclo de vida das sessões."""

from __future__ import annotations

import threading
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
from .moderation import ModerationResult, moderate_message
from .storage import EphemeralStorage, SessionRecord, SessionSummary, StoredMessage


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


class SupportNetworkManager:
    """Orquestra filas de pareamento, chat moderado e encerramento seguro."""

    def __init__(self, storage: EphemeralStorage | None = None) -> None:
        self._storage = storage if storage is not None else EphemeralStorage()
        self._lock = threading.RLock()
        self._student_queue: deque[AnonymousParticipant] = deque()
        self._listener_queue: deque[AnonymousParticipant] = deque()
        self._participants: dict[str, AnonymousParticipant] = {}
        self._user_topic: dict[str, str] = {}
        self._user_session: dict[str, str] = {}
        self._ended_sessions_for_user: dict[str, str] = {}

    @property
    def storage(self) -> EphemeralStorage:
        return self._storage

    def join(self, role: UserRole | str, topic: str | None = None) -> JoinResult:
        """Cria um participante anônimo, entra na fila e tenta pareamento imediato."""
        participant = generate_anonymous_participant(role)
        safe_topic = normalize_topic(topic)
        with self._lock:
            self._participants[participant.user_id] = participant
            self._user_topic[participant.user_id] = safe_topic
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
        student_topic = self._user_topic.get(student.user_id, "geral")
        listener_topic = self._user_topic.get(listener.user_id, "geral")
        chosen_topic = student_topic if student_topic != "geral" else listener_topic
        session_id = uuid.uuid4().hex
        session = self._storage.create_session(session_id, student, listener, topic=chosen_topic)
        self._user_session[student.user_id] = session_id
        self._user_session[listener.user_id] = session_id
        self._ended_sessions_for_user.pop(student.user_id, None)
        self._ended_sessions_for_user.pop(listener.user_id, None)
        return session

    def get_status(self, user_id: str) -> dict[str, object]:
        """Consulta o estado atual do participante (em espera, pareado ou encerrado)."""
        with self._lock:
            participant = self._participants.get(user_id)
            if participant is None:
                return {"status": "unknown"}

            session_id = self._user_session.get(user_id)
            if session_id is not None:
                session = self._storage.get_session(session_id)
                if session is not None:
                    partner_alias = (
                        session.listener_alias
                        if participant.role is UserRole.ESTUDANTE
                        else session.student_alias
                    )
                    return {
                        "status": "paired",
                        "user_id": participant.user_id,
                        "alias": participant.alias,
                        "role": participant.role.value,
                        "session_id": session.session_id,
                        "partner_alias": partner_alias,
                        "cipher_backend": session.cipher_backend,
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
                    return True
            return False

    def send_message(
        self,
        session_id: str,
        sender_id: str,
        text: str,
    ) -> SendMessageResult:
        """Modera e envia uma mensagem dentro de uma sessão ativa."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            if sender_id not in (session.student_id, session.listener_id):
                raise PermissionError("Participante não pertence a esta sessão.")
            sender = self._participants[sender_id]

        moderation = moderate_message(text)
        if not moderation.allowed:
            return SendMessageResult(moderation=moderation, stored_message=None)

        stored = self._storage.save_message(
            session_id=session_id,
            sender=sender,
            plaintext=text.strip(),
            risk_alert=moderation.risk_detected,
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
            session = self._storage.get_session(session_id)
            if session is None:
                return []
            if requester_id not in (session.student_id, session.listener_id):
                raise PermissionError("Participante não autorizado para esta sessão.")
        return self._storage.get_messages(session_id, after_id=after_id)

    def end_session(self, session_id: str, requester_id: str) -> EndSessionResult:
        """Encerra a sessão ativa e apaga definitivamente o histórico da conversa."""
        with self._lock:
            session = self._storage.get_session(session_id)
            if session is None:
                raise LookupError("Sessão inexistente ou já encerrada.")
            if requester_id not in (session.student_id, session.listener_id):
                raise PermissionError("Apenas participantes da sessão podem encerrá-la.")

            purged = self._storage.end_session(session_id)
            remaining = self._storage.count_raw_messages(session_id)
            summary = self._storage.get_summary_for_session(session_id)
            self._user_session.pop(session.student_id, None)
            self._user_session.pop(session.listener_id, None)
            self._ended_sessions_for_user[session.student_id] = session_id
            self._ended_sessions_for_user[session.listener_id] = session_id

            return EndSessionResult(
                session_id=session_id,
                purged_messages=purged,
                remaining_messages=remaining,
                summary=summary,
            )

    def submit_feedback(self, helped: bool) -> dict[str, int]:
        """Registra avaliação anônima pós-atendimento ('Esta conversa ajudou?')."""
        return self._storage.record_anonymous_feedback(helped)

    def queue_stats(self) -> dict[str, int]:
        """Retorna apenas contadores anônimos das filas."""
        with self._lock:
            return {
                "waiting_students": len(self._student_queue),
                "waiting_listeners": len(self._listener_queue),
            }
