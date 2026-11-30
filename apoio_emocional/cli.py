"""Interface de linha de comando (CLI) para demonstração e uso via terminal."""

from __future__ import annotations

import os
from pathlib import Path

from .identity import UserRole
from .queue_manager import SupportNetworkManager
from .storage import EphemeralStorage

DEFAULT_DB_PATH = Path("data/apoio_emocional.db")
DEFAULT_JSON_DIR = Path("data/sessions")


def run_cli_demo(
    db_path: str | Path | None = None,
    json_dir: str | Path | None = None,
) -> None:
    """Executa uma sessão interativa completa no terminal.

    Permite iniciar uma sessão escolhendo o papel (Estudante ou Ouvinte),
    parear automaticamente com um colega simulado ou alternar entre os dois
    papéis no mesmo terminal para testes e demonstrações ao vivo.
    """
    resolved_db = db_path or os.environ.get("APOIO_DB_PATH") or DEFAULT_DB_PATH
    resolved_json = json_dir or os.environ.get("APOIO_JSON_DIR") or DEFAULT_JSON_DIR
    storage = EphemeralStorage(db_path=resolved_db, json_archive_dir=resolved_json)
    manager = SupportNetworkManager(storage=storage)
    try:
        print("=" * 64)
        print(" REDE ANÔNIMA DE APOIO EMOCIONAL PARA ESTUDANTES — CLI")
        print("=" * 64)
        print("Privacidade: nenhum nome, e-mail ou matrícula é solicitado.")
        print("Escolha como iniciar:")
        print("  1 - Entrar como Estudante (busca apoio)")
        print("  2 - Entrar como Ouvinte (oferece apoio)")

        choice = ""
        while choice not in ("1", "2"):
            choice = input("Opção (1 ou 2): ").strip()

        primary_role = UserRole.ESTUDANTE if choice == "1" else UserRole.OUVINTE
        partner_role = UserRole.OUVINTE if primary_role is UserRole.ESTUDANTE else UserRole.ESTUDANTE

        primary_join = manager.join(primary_role)
        print(
            f"\nVocê entrou na fila como {primary_role.label} com ID temporário: "
            f"{primary_join.participant.alias}"
        )

        # Pareia automaticamente com o segundo participante para fluxo completo em CLI.
        partner_join = manager.join(partner_role)
        session = partner_join.session
        assert session is not None

        print(
            f"Pareamento automático concluído! Par conectado: {partner_join.participant.alias}\n"
            f"Criptografia ativa da sessão: {session.cipher_backend}"
        )
        print("\nComandos disponíveis durante o atendimento:")
        print("  /trocar   -> alternar entre Estudante e Ouvinte para simular conversa")
        print("  /historico -> exibir mensagens decifradas da sessão ativa")
        print("  /encerrar -> finalizar atendimento e apagar histórico do banco")
        print("-" * 64)

        active_participant = primary_join.participant

        while True:
            prompt_label = f"[{active_participant.role.label} {active_participant.alias}] > "
            try:
                text = input(prompt_label)
            except (EOFError, KeyboardInterrupt):
                text = "/encerrar"

            command = text.strip().lower()
            if command == "/trocar":
                active_participant = (
                    partner_join.participant
                    if active_participant.user_id == primary_join.participant.user_id
                    else primary_join.participant
                )
                print(
                    f"-> Agora enviando como {active_participant.role.label} "
                    f"({active_participant.alias})."
                )
                continue

            if command == "/historico":
                messages = manager.fetch_messages(
                    session.session_id,
                    active_participant.user_id,
                )
                if not messages:
                    print("(Nenhuma mensagem registrada nesta sessão até o momento.)")
                else:
                    for msg in messages:
                        print(f"  {msg.sender_alias}: {msg.content}")
                continue

            if command == "/encerrar":
                ended = manager.end_session(session.session_id, active_participant.user_id)
                print(
                    f"\nSessão encerrada com segurança.\n"
                    f"Mensagens apagadas: {ended.purged_messages} | "
                    f"Restantes no banco: {ended.remaining_messages}"
                )
                if ended.summary is not None:
                    print(
                        f"Resumo anônimo salvo (SQLite + JSON): ID {ended.summary.summary_id} | "
                        f"Duração: {ended.summary.duration_seconds:.1f}s | "
                        f"Alerta CVV: {'Sim' if ended.summary.risk_alert_triggered else 'Não'}"
                    )
                break

            result = manager.send_message(
                session.session_id,
                active_participant.user_id,
                text,
            )
            if not result.moderation.allowed:
                print(f"\n[BLOQUEIO DE ABUSO] {result.moderation.feedback_message}")
                if result.moderation.risk_alert_message:
                    print(f"[ALERTA DE RISCO] {result.moderation.risk_alert_message}")
                print()
                continue

            if result.moderation.risk_detected and result.moderation.risk_alert_message:
                print(f"\n[ALERTA DE RISCO — AJUDA IMEDIATA]")
                print(f"{result.moderation.risk_alert_message}\n")

            if result.stored_message is not None:
                print(
                    f"  (Mensagem cifrada e entregue como {result.stored_message.sender_alias})"
                )

        answer = ""
        while answer not in ("s", "n", "sim", "nao", "não"):
            try:
                answer = input("\nAvaliação anônima — Esta conversa ajudou? (s/n): ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = "s"
        helped = answer in ("s", "sim")
        summary = manager.submit_feedback(helped)
        print(
            f"Obrigado! Avaliação registrada anonimamente "
            f"(Total: {summary['total']}, Ajudou: {summary['helped_yes']})."
        )
    finally:
        manager.storage.close()
