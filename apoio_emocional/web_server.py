"""Servidor web HTTP com API JSON para a Rede Anônima de Apoio Emocional.

Implementado exclusivamente com a biblioteca padrão do Python (http.server)
para execução imediata sem dependências externas.
"""

from __future__ import annotations

import json
import os
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .identity import SESSION_TOPICS, topic_label
from .moderation import CVV_ALERT_MESSAGE
from .queue_manager import RateLimitError, SupportNetworkManager
from .storage import E2EE_CIPHER_BACKEND, EphemeralStorage

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_DB_PATH = Path("data/apoio_emocional.db")
DEFAULT_JSON_DIR = Path("data/sessions")


def _make_handler(manager: SupportNetworkManager) -> type[BaseHTTPRequestHandler]:
    class SupportRequestHandler(BaseHTTPRequestHandler):
        """Handler HTTP sem registro de endereços IP ou conteúdo de mensagens."""

        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Preserva anonimato: não registra IPs nem detalhes das requisições em logs.
            return

        def _send_json(
            self,
            status: HTTPStatus,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, file_path: Path) -> None:
            if not file_path.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Página não encontrada."})
                return
            body = file_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length_header = self.headers.get("Content-Length", "0")
            try:
                length = int(length_header)
            except ValueError as exc:
                raise ValueError("Cabeçalho Content-Length inválido.") from exc
            if length <= 0 or length > 65_536:
                raise ValueError("Corpo da requisição vazio ou acima do limite permitido.")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON deve ser um objeto.")
            return data

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            query = parse_qs(parsed.query)

            if path == "/":
                self._send_html(STATIC_DIR / "index.html")
                return

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "queue": manager.queue_stats(),
                        "feedback": manager.storage.get_feedback_summary(),
                        "stats": manager.storage.get_archive_stats(),
                    },
                )
                return

            if path == "/api/stats":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "queue": manager.queue_stats(),
                        "feedback": manager.storage.get_feedback_summary(),
                        "sessions": manager.storage.get_archive_stats(),
                    },
                )
                return

            if path == "/api/sessions/export":
                limit_raw = (query.get("limit") or ["200"])[0]
                try:
                    limit = int(limit_raw)
                except ValueError:
                    limit = 200
                self._send_json(
                    HTTPStatus.OK,
                    manager.storage.export_archive_payload(limit=limit),
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="apoio-emocional-sessions.json"'
                    },
                )
                return

            if path == "/api/status":
                user_id = (query.get("user_id") or [""])[0]
                if not user_id:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Parâmetro user_id é obrigatório."},
                    )
                    return
                self._send_json(HTTPStatus.OK, manager.get_status(user_id))
                return

            if path == "/api/messages":
                session_id = (query.get("session_id") or [""])[0]
                user_id = (query.get("user_id") or [""])[0]
                after_raw = (query.get("after_id") or ["0"])[0]
                try:
                    after_id = int(after_raw)
                except ValueError:
                    after_id = 0

                if not session_id or not user_id:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Parâmetros session_id e user_id são obrigatórios."},
                    )
                    return

                manager.cleanup_expired_sessions()
                session = manager.storage.get_session(session_id)
                if session is None:
                    ended_meta = manager.get_ended_session_meta(session_id)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "active": False,
                            "messages": [],
                            "risk_alert_message": None,
                            "partner_typing": False,
                            "ended_by_role": ended_meta["ended_by_role"],
                            "ended_reason": ended_meta["ended_reason"],
                        },
                    )
                    return

                try:
                    messages = manager.fetch_messages(session_id, user_id, after_id=after_id)
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return

                has_risk = any(msg.risk_alert for msg in messages)
                partner_typing = manager.is_partner_typing(session_id, user_id)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "active": True,
                        "partner_typing": partner_typing,
                        "risk_alert_message": CVV_ALERT_MESSAGE if has_risk else None,
                        "messages": [
                            {
                                "id": msg.message_id,
                                "sender_id": msg.sender_id,
                                "sender_alias": msg.sender_alias,
                                "sender_role": msg.sender_role.value,
                                "content": msg.content,
                                "risk_alert": msg.risk_alert,
                                "e2ee": msg.e2ee,
                                "created_at": msg.created_at,
                            }
                            for msg in messages
                        ],
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Rota não encontrada."})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            try:
                data = self._read_json_body()
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/join":
                role = str(data.get("role", "")).strip().lower()
                raw_topic = data.get("topic")
                topic = str(raw_topic) if raw_topic is not None else None
                raw_pk = data.get("public_key")
                public_key = str(raw_pk) if raw_pk is not None else None
                try:
                    result = manager.join(role, topic=topic, public_key=public_key)
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Papel inválido. Escolha 'estudante' ou 'ouvinte'."},
                    )
                    return

                payload: dict[str, Any] = {
                    "user_id": result.participant.user_id,
                    "alias": result.participant.alias,
                    "role": result.participant.role.value,
                    "status": result.status,
                    "queue_position": result.queue_position,
                }
                if result.session is not None:
                    is_student = result.participant.role.value == "estudante"
                    partner_alias = (
                        result.session.listener_alias if is_student else result.session.student_alias
                    )
                    partner_public_key = (
                        result.session.listener_public_key
                        if is_student
                        else result.session.student_public_key
                    )
                    is_e2ee = result.session.cipher_backend == E2EE_CIPHER_BACKEND
                    payload.update(
                        {
                            "session_id": result.session.session_id,
                            "partner_alias": partner_alias,
                            "cipher_backend": result.session.cipher_backend,
                            "e2ee": is_e2ee,
                            "partner_public_key": partner_public_key if is_e2ee else None,
                            "topic": result.session.topic,
                            "topic_label": topic_label(result.session.topic),
                        }
                    )
                self._send_json(HTTPStatus.OK, payload)
                return

            if path == "/api/leave":
                user_id = str(data.get("user_id", "")).strip()
                removed = manager.leave_queue(user_id)
                self._send_json(HTTPStatus.OK, {"removed": removed})
                return

            if path == "/api/typing":
                session_id = str(data.get("session_id", "")).strip()
                user_id = str(data.get("user_id", "")).strip()
                is_typing = bool(data.get("typing", True))
                try:
                    manager.set_typing(session_id, user_id, is_typing=is_typing)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True})
                return

            if path == "/api/messages":
                session_id = str(data.get("session_id", "")).strip()
                sender_id = str(data.get("sender_id", "")).strip()
                text = str(data.get("text", ""))
                e2ee = bool(data.get("e2ee", False))
                risk_alert = bool(data.get("risk_alert", False))
                if not session_id or not sender_id:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "session_id e sender_id são obrigatórios."},
                    )
                    return
                try:
                    result = manager.send_message(
                        session_id,
                        sender_id,
                        text,
                        e2ee=e2ee,
                        risk_alert=risk_alert,
                    )
                except RateLimitError as exc:
                    self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return

                msg = result.stored_message
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "allowed": result.moderation.allowed,
                        "abuse_detected": result.moderation.abuse_detected,
                        "risk_detected": result.moderation.risk_detected,
                        "feedback_message": result.moderation.feedback_message,
                        "risk_alert_message": result.moderation.risk_alert_message,
                        "message": (
                            {
                                "id": msg.message_id,
                                "sender_id": msg.sender_id,
                                "sender_alias": msg.sender_alias,
                                "sender_role": msg.sender_role.value,
                                "content": msg.content,
                                "risk_alert": msg.risk_alert,
                                "e2ee": msg.e2ee,
                                "created_at": msg.created_at,
                            }
                            if msg is not None
                            else None
                        ),
                    },
                )
                return

            if path == "/api/report":
                session_id = str(data.get("session_id", "")).strip()
                user_id = str(data.get("user_id", "")).strip()
                try:
                    ended = manager.report_and_end_session(session_id, user_id)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "reported": True,
                        "session_id": ended.session_id,
                        "purged_messages": ended.purged_messages,
                        "remaining_messages": ended.remaining_messages,
                        "ended_by_role": ended.ended_by_role,
                        "ended_reason": ended.ended_reason,
                        "summary": ended.summary.to_dict() if ended.summary is not None else None,
                    },
                )
                return

            if path == "/api/end":
                session_id = str(data.get("session_id", "")).strip()
                user_id = str(data.get("user_id", "")).strip()
                try:
                    ended = manager.end_session(session_id, user_id)
                except LookupError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                    return
                except PermissionError as exc:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "session_id": ended.session_id,
                        "purged_messages": ended.purged_messages,
                        "remaining_messages": ended.remaining_messages,
                        "ended_by_role": ended.ended_by_role,
                        "ended_reason": ended.ended_reason,
                        "summary": ended.summary.to_dict() if ended.summary is not None else None,
                    },
                )
                return

            if path == "/api/feedback":
                helped = bool(data.get("helped"))
                summary = manager.submit_feedback(helped)
                self._send_json(HTTPStatus.OK, {"summary": summary})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Rota não encontrada."})

    return SupportRequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    manager: SupportNetworkManager | None = None,
) -> tuple[ThreadingHTTPServer, SupportNetworkManager]:
    """Cria uma instância configurada de ThreadingHTTPServer."""
    active_manager = manager if manager is not None else SupportNetworkManager()
    handler_cls = _make_handler(active_manager)
    server = ThreadingHTTPServer((host, port), handler_cls)
    return server, active_manager


def run_web_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    db_path: str | Path | None = None,
    json_dir: str | Path | None = None,
) -> None:
    """Inicia o servidor web local até interrupção via teclado."""
    resolved_db = db_path or os.environ.get("APOIO_DB_PATH") or DEFAULT_DB_PATH
    resolved_json = json_dir or os.environ.get("APOIO_JSON_DIR") or DEFAULT_JSON_DIR
    storage = EphemeralStorage(db_path=resolved_db, json_archive_dir=resolved_json)
    manager = SupportNetworkManager(storage=storage)
    server, manager = create_server(host=host, port=port, manager=manager)
    actual_port = server.server_address[1]
    print("=" * 64)
    print(" Rede Anônima de Apoio Emocional para Estudantes (MVP)")
    print(f" Servidor ativo em: http://{host}:{actual_port}")
    print(f" Banco SQLite leve: {resolved_db}")
    print(f" Snapshots JSON:    {resolved_json}")
    print(" Abra duas abas (uma como Estudante e outra como Ouvinte)")
    print(" Pressione Ctrl+C para encerrar.")
    print("=" * 64)
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrando servidor e apagando dados temporários...")
    finally:
        server.server_close()
        manager.storage.close()
