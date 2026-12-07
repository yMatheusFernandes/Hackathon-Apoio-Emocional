"""Servidor web (biblioteca padrão) com API JSON.

* Feito com ``http.server`` para rodar sem instalar nada. É um servidor de
  **prototipação**, adequado ao MVP do hackathon, não a produção.
* Não registra IPs nem requisições em log.
* O token secreto viaja no cabeçalho ``X-Apoio-Token`` ou no corpo JSON,
  **nunca na URL**, porque URLs ficam em históricos e logs.
* Envia cabeçalhos de segurança (CSP, anti-clickjacking, no-referrer, no-store).
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import config
from .archive import AnonymousArchive
from .identity import UserRole, normalize_topic, topic_label
from .listeners import ListenerNotFoundError, ListenerRegistry
from .pairing_queue import Urgency
from .queue_manager import (
    AdminNotAuthorizedError,
    EndReason,
    EndResult,
    InvalidFeedbackTokenError,
    ListenerNotAuthorizedError,
    NotInSessionError,
    QueueFullError,
    RateLimitError,
    SupportNetworkManager,
    UnknownParticipantError,
    public_message,
)
from .storage import ActiveSessionStore

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {  # lista branca: só estes arquivos podem ser servidos
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.svg", "image/svg+xml"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}
TOKEN_HEADER = "X-Apoio-Token"
ADMIN_TOKEN_HEADER = "X-Admin-Token"

# Cada erro de domínio vira um status HTTP com mensagem amigável.
ERROR_STATUS: dict[type[Exception], HTTPStatus] = {
    UnknownParticipantError: HTTPStatus.NOT_FOUND,
    ListenerNotFoundError: HTTPStatus.NOT_FOUND,
    NotInSessionError: HTTPStatus.CONFLICT,
    ListenerNotAuthorizedError: HTTPStatus.FORBIDDEN,
    AdminNotAuthorizedError: HTTPStatus.FORBIDDEN,
    QueueFullError: HTTPStatus.SERVICE_UNAVAILABLE,
    RateLimitError: HTTPStatus.TOO_MANY_REQUESTS,
    InvalidFeedbackTokenError: HTTPStatus.CONFLICT,
    ValueError: HTTPStatus.BAD_REQUEST,
}


class Request:
    """Dados já interpretados de uma requisição."""

    def __init__(
        self,
        query: dict[str, list[str]],
        body: dict[str, Any],
        header_token: str,
        admin_header_token: str = "",
    ) -> None:
        self.query = query
        self.body = body
        self._header_token = header_token
        self._admin_header_token = admin_header_token

    @property
    def token(self) -> str:
        token = self._header_token or str(self.body.get("token", ""))
        return token.strip()[:128]

    @property
    def admin_token(self) -> str:
        token = self._admin_header_token or str(self.body.get("admin_token", ""))
        return token.strip()[:128]

    def text(self, key: str, max_length: int = 64) -> str:
        value = self.body.get(key, "")
        return str(value if value is not None else "").strip()[:max_length]

    def query_int(self, key: str, default: int = 0) -> int:
        try:
            return int((self.query.get(key) or [str(default)])[0])
        except ValueError:
            return default


Handler = Callable[[SupportNetworkManager, Request], dict[str, Any]]


# --------------------------------------------------------------------------- #
# Rotas: uma função curta por rota
# --------------------------------------------------------------------------- #
def route_health(manager: SupportNetworkManager, _: Request) -> dict[str, Any]:
    manager.cleanup()
    return {
        "status": "ok",
        "queue": manager.queue_stats(),
        "feedback": manager.archive.feedback_summary(),
        "stats": manager.archive.stats(),
    }


def route_export(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return manager.archive.export_payload(limit=request.query_int("limit", 200))


def route_audit(manager: SupportNetworkManager, _: Request) -> dict[str, Any]:
    manager.cleanup()
    return {"audit": manager.audit()}


def route_status(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return manager.status(request.token)


def route_get_messages(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return manager.fetch_messages(request.token, after_id=request.query_int("after_id"))


def route_join(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    result = manager.join(
        request.text("role"),
        topic=request.text("topic"),
        urgency=Urgency.parse(request.text("urgency")),
        listener_code=request.text("listener_code"),
    )
    me = result.participant
    payload: dict[str, Any] = {
        "token": me.token,  # entregue só ao próprio dono
        "alias": me.alias,
        "role": me.role.value,
        "status": "paired" if result.session else "waiting",
        "queue_position": result.queue_position,
        "topic": normalize_topic(request.text("topic")),
        "topic_label": topic_label(normalize_topic(request.text("topic"))),
    }
    if me.role is UserRole.OUVINTE and result.permissions is not None:
        payload["permissions"] = result.permissions.to_dict()
    if result.session is not None:
        _, partner_alias = result.session.partner_of(me.token)
        payload.update(
            partner_alias=partner_alias,
            cipher_backend=result.session.cipher_backend,
            topic=result.session.topic,
            topic_label=topic_label(result.session.topic),
        )
    return payload


def route_leave(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return {"removed": manager.leave(request.token)}


def route_typing(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    manager.set_typing(request.token, bool(request.body.get("typing", True)))
    return {"ok": True}


def route_post_message(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    raw_text = request.body.get("text", "")
    text = str(raw_text if raw_text is not None else "")
    result = manager.send_message(request.token, text)
    moderation = result.moderation
    return {
        "allowed": moderation.allowed,
        "abuse_detected": moderation.abuse_detected,
        "risk_level": int(moderation.risk_level),
        "feedback_message": moderation.feedback_message,
        "risk_alert_message": moderation.risk_alert_message,
        "privacy_notice": moderation.privacy_notice,
        "message": public_message(result.message, request.token) if result.message else None,
    }


def _end_payload(result: EndResult) -> dict[str, Any]:
    return {
        "purged_messages": result.purged_messages,
        "remaining_messages": result.remaining_messages,
        "ended_by_role": result.ended_by_role,
        "ended_reason": result.ended_reason,
        "feedback_token": result.feedback_token,
        "summary": result.summary.to_dict() if result.summary else None,
    }


def route_end(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return _end_payload(manager.end_session(request.token, EndReason.NORMAL))


def route_report(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return {"reported": True, **_end_payload(manager.report_and_end(request.token))}


def route_feedback(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    summary = manager.submit_feedback(request.text("feedback_token"), bool(request.body.get("helped")))
    return {"summary": summary}


def route_admin_login(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    token = manager.admin_login(request.text("admin_code", max_length=128))
    return {"admin_token": token}


def route_admin_logout(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    manager.admin_logout(request.admin_token)
    return {"ok": True}


def route_admin_list_listeners(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    return {"listeners": manager.admin_list_listeners(request.admin_token)}


def route_admin_create_listener(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    perms = request.body.get("permissions")
    active = bool(request.body.get("active", True))
    listener = manager.admin_create_listener(
        request.admin_token,
        name=request.text("name", max_length=120),
        access_code=request.text("access_code", max_length=128),
        permissions=perms if isinstance(perms, dict) else None,
        active=active,
    )
    return {"listener": listener}


def route_admin_update_listener(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    perms = request.body.get("permissions")
    listener = manager.admin_update_listener(
        request.admin_token,
        request.text("id", max_length=64),
        name=request.text("name", max_length=120) if "name" in request.body else None,
        access_code=request.text("access_code", max_length=128) if "access_code" in request.body else None,
        permissions=perms if isinstance(perms, dict) else None,
        active=bool(request.body["active"]) if "active" in request.body else None,
    )
    return {"listener": listener}


def route_admin_delete_listener(manager: SupportNetworkManager, request: Request) -> dict[str, Any]:
    deleted = manager.admin_delete_listener(request.admin_token, request.text("id", max_length=64))
    if not deleted:
        raise ListenerNotFoundError("Ouvinte não encontrado.")
    return {"deleted": True}


GET_ROUTES: dict[str, Handler] = {
    "/api/health": route_health,
    "/api/stats": route_health,
    "/api/sessions/export": route_export,
    "/api/audit": route_audit,
    "/api/status": route_status,
    "/api/messages": route_get_messages,
    "/api/admin/listeners": route_admin_list_listeners,
}
POST_ROUTES: dict[str, Handler] = {
    "/api/join": route_join,
    "/api/leave": route_leave,
    "/api/typing": route_typing,
    "/api/messages": route_post_message,
    "/api/end": route_end,
    "/api/report": route_report,
    "/api/feedback": route_feedback,
    "/api/admin/login": route_admin_login,
    "/api/admin/logout": route_admin_logout,
    "/api/admin/listeners": route_admin_create_listener,
    "/api/admin/listeners/update": route_admin_update_listener,
    "/api/admin/listeners/delete": route_admin_delete_listener,
}


# --------------------------------------------------------------------------- #
# Infraestrutura HTTP
# --------------------------------------------------------------------------- #
def _make_handler(manager: SupportNetworkManager) -> type[BaseHTTPRequestHandler]:
    class SupportRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ApoioEmocional"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # anonimato: nenhum IP ou caminho é registrado

        def _send(self, status: HTTPStatus, body: bytes, content_type: str,
                  extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in {**SECURITY_HEADERS, **(extra_headers or {})}.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: HTTPStatus, payload: dict[str, Any],
                       extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8", extra_headers)

        def _read_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValueError("Cabeçalho Content-Length inválido.") from exc
            if length <= 0:
                return {}
            if length > config.MAX_REQUEST_BODY_BYTES:
                raise ValueError("Requisição grande demais.")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("O corpo JSON deve ser um objeto.")
            return data

        def _dispatch(self, routes: dict[str, Handler], with_body: bool) -> None:
            parsed = urlparse(self.path)
            try:
                if not with_body and parsed.path in STATIC_FILES:
                    self._send_static(parsed.path)
                    return
                handler = routes.get(parsed.path)
                if handler is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Rota não encontrada."})
                    return
                body = self._read_body() if with_body else {}
                request = Request(
                    parse_qs(parsed.query),
                    body,
                    self.headers.get(TOKEN_HEADER, ""),
                    self.headers.get(ADMIN_TOKEN_HEADER, ""),
                )
                payload = handler(manager, request)
                extra = None
                if parsed.path == "/api/sessions/export":
                    extra = {"Content-Disposition": 'attachment; filename="apoio-emocional-sessions.json"'}
                self._send_json(HTTPStatus.OK, payload, extra)
            except json.JSONDecodeError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON inválido."})
            except tuple(ERROR_STATUS) as exc:  # erros esperados e amigáveis
                status = next(code for kind, code in ERROR_STATUS.items() if isinstance(exc, kind))
                self._send_json(status, {"error": str(exc)})
            except Exception:  # noqa: BLE001 — nunca derrubar a demo nem vazar detalhes internos
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "Erro interno. Tente novamente em instantes."},
                )

        def _send_static(self, path: str) -> None:
            filename, content_type = STATIC_FILES[path]
            file_path = STATIC_DIR / filename
            if not file_path.exists():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Arquivo não encontrado."})
                return
            self._send(HTTPStatus.OK, file_path.read_bytes(), content_type)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch(GET_ROUTES, with_body=False)

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch(POST_ROUTES, with_body=True)

    return SupportRequestHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    manager: SupportNetworkManager | None = None,
) -> tuple[ThreadingHTTPServer, SupportNetworkManager]:
    """Cria o servidor HTTP (porta 0 = escolhe uma porta livre, útil em testes)."""
    active_manager = manager if manager is not None else SupportNetworkManager()
    server = ThreadingHTTPServer((host, port), _make_handler(active_manager))
    server.daemon_threads = True
    return server, active_manager


def run_web_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    archive_path: str | Path = config.DEFAULT_ARCHIVE_DB_PATH,
    json_dir: str | Path | None = config.DEFAULT_JSON_DIR,
    listeners_path: str | Path = config.DEFAULT_LISTENERS_DB_PATH,
) -> None:
    """Inicia o servidor até Ctrl+C e apaga tudo o que estiver ativo ao sair."""
    manager = SupportNetworkManager(
        store=ActiveSessionStore(),
        archive=AnonymousArchive(archive_path, json_dir),
        listeners=ListenerRegistry(listeners_path),
    )
    server, manager = create_server(host=host, port=port, manager=manager)
    actual_port = server.server_address[1]
    print("=" * 64)
    print(" Rede Anônima de Apoio Emocional para Estudantes (MVP)")
    print(f" Acesse:              http://{host}:{actual_port}")
    print(" Conversas:           somente em memória (apagadas ao encerrar)")
    print(f" Arquivo estatístico: {archive_path} (sem mensagens nem identificadores)")
    print(f" Cadastro de ouvintes:{listeners_path}")
    print(f" Código de ouvinte:   {config.LISTENER_ACCESS_CODE}  (APOIO_CODIGO_OUVINTE)")
    print(f" Painel da psicóloga: {config.PSYCHOLOGIST_ADMIN_CODE}  (APOIO_CODIGO_PSICOLOGA)")
    print(" Abra duas abas: uma como Estudante e outra como Ouvinte.")
    print(" Pressione Ctrl+C para encerrar.")
    print("=" * 64)
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nEncerrando servidor e apagando dados temporários...")
    finally:
        server.server_close()
        manager.close()
