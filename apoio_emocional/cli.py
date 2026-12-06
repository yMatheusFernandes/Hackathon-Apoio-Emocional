"""Demonstração completa pelo terminal (CLI).

O mesmo terminal controla os dois lados da conversa (Estudante e Ouvinte) com
o comando ``/trocar``. Isso permite mostrar todo o fluxo mesmo sem navegador.
A lógica é exatamente a mesma do servidor web (``SupportNetworkManager``).
"""

from __future__ import annotations

from pathlib import Path

from . import config
from .archive import AnonymousArchive
from .identity import AnonymousParticipant, UserRole
from .pairing_queue import Urgency
from .queue_manager import SupportNetworkManager
from .storage import ActiveSessionStore

COMMANDS_HELP = """Comandos durante o atendimento:
  /trocar     alterna entre Estudante e Ouvinte (simula os dois lados)
  /historico  mostra as mensagens da sessão ativa
  /auditoria  mostra quantas sessões, mensagens e chaves existem agora
  /encerrar   encerra, apaga tudo e pede a avaliação anônima"""


def _ask(prompt: str, valid: tuple[str, ...]) -> str:
    answer = ""
    while answer not in valid:
        try:
            answer = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return valid[0]
    return answer


def _print_audit(manager: SupportNetworkManager) -> None:
    audit = manager.audit()
    print(
        f"  [auditoria] sessões ativas: {audit['active_sessions']} | "
        f"mensagens guardadas: {audit['stored_messages']} | "
        f"chaves de cifra: {audit['active_cipher_keys']}"
    )


def _send(manager: SupportNetworkManager, author: AnonymousParticipant, text: str) -> None:
    result = manager.send_message(author.token, text)
    moderation = result.moderation
    if not moderation.allowed:
        print(f"\n[MENSAGEM NÃO ENVIADA] {moderation.feedback_message}")
    elif result.message is not None:
        print(f"  (entregue e cifrada como {result.message.sender_alias}: {result.message.content!r})")
    if moderation.privacy_notice:
        print(f"[PRIVACIDADE] {moderation.privacy_notice}")
    if moderation.risk_alert_message:
        print(f"\n[ACOLHIMENTO — {author.role.label}] {moderation.risk_alert_message}")
    print()


def run_cli_demo(
    archive_path: str | Path = config.DEFAULT_ARCHIVE_DB_PATH,
    json_dir: str | Path | None = config.DEFAULT_JSON_DIR,
) -> None:
    """Executa uma sessão completa de apoio no terminal."""
    manager = SupportNetworkManager(
        store=ActiveSessionStore(),
        archive=AnonymousArchive(archive_path, json_dir),
    )
    try:
        print("=" * 64)
        print(" REDE ANÔNIMA DE APOIO EMOCIONAL — MODO DEMONSTRAÇÃO (CLI)")
        print("=" * 64)
        print("Privacidade: nenhum nome, e-mail ou matrícula é solicitado.")
        print("  1 - Entrar como Estudante (busca apoio)")
        print("  2 - Entrar como Ouvinte (oferece apoio)")
        first_role = UserRole.ESTUDANTE if _ask("Opção (1 ou 2): ", ("1", "2")) == "1" else UserRole.OUVINTE

        urgency = Urgency.NORMAL
        if first_role is UserRole.ESTUDANTE:
            if _ask("Precisa conversar agora? (s/n): ", ("n", "s")) == "s":
                urgency = Urgency.AGORA
                print(f"Você terá prioridade. Se estiver em perigo, ligue {config.CVV_PHONE} (CVV, 24h).")

        code = config.LISTENER_ACCESS_CODE
        first = manager.join(first_role, urgency=urgency, listener_code=code)
        print(f"\nVocê entrou como {first_role.label}. Apelido temporário: {first.participant.alias}")
        other_role = UserRole.OUVINTE if first_role is UserRole.ESTUDANTE else UserRole.ESTUDANTE
        second = manager.join(other_role, listener_code=code)  # par simulado para a demo
        if second.session is None:
            raise RuntimeError("Falha inesperada no pareamento da demonstração.")
        print(f"Pareamento automático concluído com {second.participant.alias}.")
        print(f"Cifra da sessão: {second.session.cipher_backend}\n")
        print(COMMANDS_HELP)
        print("-" * 64)

        current = first.participant
        while True:
            try:
                text = input(f"[{current.role.label} {current.alias}] > ")
            except (EOFError, KeyboardInterrupt):
                text = "/encerrar"
            command = text.strip().lower()

            if command == "/trocar":
                current = second.participant if current is first.participant else first.participant
                print(f"-> Agora escrevendo como {current.role.label} ({current.alias}).")
            elif command == "/historico":
                for message in manager.fetch_messages(current.token)["messages"]:
                    print(f"  {message['sender_alias']}: {message['content']}")
            elif command == "/auditoria":
                _print_audit(manager)
            elif command == "/encerrar":
                ended = manager.end_session(current.token)
                print(f"\nSessão encerrada. Mensagens apagadas: {ended.purged_messages} | "
                      f"restantes: {ended.remaining_messages}")
                _print_audit(manager)
                student_token = ended.feedback_token or manager.status(
                    first.participant.token if first_role is UserRole.ESTUDANTE else second.participant.token
                ).get("feedback_token")
                if student_token:
                    helped = _ask("\nAvaliação anônima — esta conversa ajudou? (s/n): ", ("s", "n")) == "s"
                    summary = manager.submit_feedback(student_token, helped)
                    print(f"Obrigado! Avaliações registradas: {summary['total']} "
                          f"(ajudou: {summary['helped_yes']}).")
                break
            else:
                _send(manager, current, text)
    finally:
        manager.close()
