"""Testes da fila de pareamento, do armazenamento efêmero e do arquivo anônimo."""

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from apoio_emocional.archive import AnonymousArchive
from apoio_emocional.crypto import SessionCipher
from apoio_emocional.identity import UserRole, generate_anonymous_participant
from apoio_emocional.pairing_queue import PairingQueue, Urgency
from apoio_emocional.queue_manager import (
    EndReason,
    InvalidFeedbackTokenError,
    ListenerNotAuthorizedError,
    RateLimitError,
    SupportNetworkManager,
    UnknownParticipantError,
)

CODE = "codigo-teste"


def novo_manager(**kwargs) -> SupportNetworkManager:
    return SupportNetworkManager(listener_code=CODE, **kwargs)


class TestIdentidade(unittest.TestCase):
    def test_token_secreto_e_separado_do_apelido_publico(self) -> None:
        a = generate_anonymous_participant(UserRole.ESTUDANTE)
        b = generate_anonymous_participant(UserRole.ESTUDANTE)
        self.assertNotEqual(a.token, b.token)
        self.assertRegex(a.alias, r"^EST-[0-9A-F]{6}$")
        self.assertNotIn(a.alias.split("-")[1].lower(), a.token.lower())
        self.assertGreaterEqual(len(a.token), 40)


class TestFilaDePareamento(unittest.TestCase):
    def test_fifo_dentro_da_mesma_urgencia(self) -> None:
        fila = PairingQueue()
        for token in ("a", "b", "c"):
            fila.push(token)
        self.assertEqual([fila.pop(), fila.pop(), fila.pop()], ["a", "b", "c"])
        self.assertIsNone(fila.pop())

    def test_quem_precisa_agora_passa_a_frente_sem_inverter_a_ordem(self) -> None:
        fila = PairingQueue()
        fila.push("normal1")
        fila.push("urgente1", Urgency.AGORA)
        fila.push("normal2")
        fila.push("urgente2", Urgency.AGORA)
        self.assertEqual(fila.position("urgente2"), 2)
        self.assertEqual([fila.pop() for _ in range(4)], ["urgente1", "urgente2", "normal1", "normal2"])

    def test_remove_e_sem_duplicatas(self) -> None:
        fila = PairingQueue()
        self.assertTrue(fila.push("a"))
        self.assertFalse(fila.push("a"))
        fila.push("b")
        self.assertTrue(fila.remove("a"))
        self.assertNotIn("a", fila)
        self.assertEqual(len(fila), 1)
        self.assertEqual(fila.pop(), "b")


class TestCifraEArmazenamento(unittest.TestCase):
    def test_cifra_stdlib_ida_e_volta_e_destruicao(self) -> None:
        cipher = SessionCipher(force_stdlib=True)
        token = cipher.encrypt("Desabafo confidencial")
        self.assertNotIn("Desabafo", token)
        self.assertEqual(cipher.decrypt(token), "Desabafo confidencial")
        cipher.destroy()
        with self.assertRaises(RuntimeError):
            cipher.encrypt("nova")

    def test_mensagens_ficam_cifradas_e_somem_ao_encerrar(self) -> None:
        manager = novo_manager()
        est = manager.join("estudante").participant
        result = manager.join("ouvinte", listener_code=CODE)
        session_id = result.session.session_id
        manager.send_message(est.token, "segredo da prova")
        brutos = manager.store.raw_ciphertexts(session_id)
        self.assertEqual(len(brutos), 1)
        self.assertNotIn("segredo", brutos[0])

        fim = manager.end_session(est.token)
        self.assertEqual(fim.purged_messages, 1)
        self.assertEqual(fim.remaining_messages, 0)
        audit = manager.audit()
        self.assertEqual(audit["active_sessions"], 0)
        self.assertEqual(audit["stored_messages"], 0)
        self.assertEqual(audit["active_cipher_keys"], 0)
        manager.close()

    def test_arquivo_anonimo_nao_guarda_texto_nem_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "arquivo.db"
            json_dir = Path(tmp) / "json"
            manager = novo_manager(archive=AnonymousArchive(db_path, json_dir))
            est = manager.join("estudante", topic="estudos").participant
            ouv = manager.join("ouvinte", listener_code=CODE).participant
            manager.send_message(est.token, "eu quero morrer, me ajuda")
            fim = manager.end_session(ouv.token)
            self.assertTrue(fim.summary.risk_alert_triggered)
            manager.close()

            conteudo = db_path.read_bytes() + b"".join(p.read_bytes() for p in json_dir.glob("*.json"))
            for proibido in (b"morrer", est.token.encode(), est.alias.encode(), ouv.alias.encode()):
                self.assertNotIn(proibido, conteudo)
            snapshot = json.loads(next(json_dir.glob("*.json")).read_text(encoding="utf-8"))["session"]
            self.assertEqual(snapshot["topic"], "estudos")
            self.assertTrue(snapshot["started_hour"].endswith(":00Z"))

    def test_migracao_d1_legada_continua_valida(self) -> None:
        migrations = Path(__file__).resolve().parent.parent / "cloudflare" / "migrations"
        if not migrations.exists():
            self.skipTest("pasta cloudflare/ não incluída")
        conn = sqlite3.connect(":memory:")
        try:
            for arquivo in sorted(migrations.glob("*.sql")):
                conn.executescript(arquivo.read_text(encoding="utf-8"))
            tabelas = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertTrue({"sessions", "messages", "session_summaries"}.issubset(tabelas))
        finally:
            conn.close()


class TestFluxoDoGerenciador(unittest.TestCase):
    def test_ouvinte_precisa_do_codigo(self) -> None:
        manager = novo_manager()
        with self.assertRaises(ListenerNotAuthorizedError):
            manager.join("ouvinte", listener_code="errado")
        with self.assertRaises(ValueError):
            manager.join("administrador")

    def test_parceiro_nunca_recebe_o_token_do_outro(self) -> None:
        manager = novo_manager()
        est = manager.join("estudante").participant
        ouv = manager.join("ouvinte", listener_code=CODE).participant
        manager.send_message(est.token, "oi, tudo bem?")
        visto = manager.fetch_messages(ouv.token)
        bruto = json.dumps(visto, ensure_ascii=False)
        self.assertNotIn(est.token, bruto)
        self.assertEqual(visto["messages"][0]["sender_alias"], est.alias)
        self.assertFalse(visto["messages"][0]["is_mine"])
        self.assertTrue(manager.fetch_messages(est.token)["messages"][0]["is_mine"])
        with self.assertRaises(UnknownParticipantError):
            manager.send_message("token-inventado", "me passando por outra pessoa")

    def test_ouvinte_ve_guia_de_risco_e_estudante_ve_cvv(self) -> None:
        manager = novo_manager()
        est = manager.join("estudante").participant
        ouv = manager.join("ouvinte", listener_code=CODE).participant
        enviado = manager.send_message(est.token, "não aguento mais viver")
        self.assertIn("188", enviado.moderation.risk_alert_message)
        visto = manager.fetch_messages(ouv.token)
        self.assertEqual(visto["risk_alert_level"], 2)
        self.assertTrue(visto["risk_alert_message"])

    def test_limite_de_mensagens(self) -> None:
        manager = novo_manager(rate_limit=3, rate_window=60)
        est = manager.join("estudante").participant
        manager.join("ouvinte", listener_code=CODE)
        for i in range(3):
            manager.send_message(est.token, f"mensagem {i}")
        with self.assertRaises(RateLimitError):
            manager.send_message(est.token, "mais uma")

    def test_avaliacao_anonima_vale_uma_vez(self) -> None:
        manager = novo_manager()
        est = manager.join("estudante").participant
        manager.join("ouvinte", listener_code=CODE)
        fim = manager.end_session(est.token)
        self.assertTrue(fim.feedback_token)
        self.assertEqual(manager.submit_feedback(fim.feedback_token, True)["helped_yes"], 1)
        with self.assertRaises(InvalidFeedbackTokenError):
            manager.submit_feedback(fim.feedback_token, True)

    def test_denuncia_encerra_e_registra_motivo(self) -> None:
        manager = novo_manager()
        est = manager.join("estudante").participant
        manager.join("ouvinte", listener_code=CODE)
        fim = manager.report_and_end(est.token)
        self.assertEqual(fim.ended_reason, EndReason.REPORTED)
        self.assertEqual(manager.archive.stats()["total_reports"], 1)

    def test_inatividade_e_quem_fechou_a_aba_sao_detectados(self) -> None:
        manager = novo_manager(inactivity_timeout=0.05, heartbeat_timeout=60, ended_retention=0)
        est = manager.join("estudante").participant
        manager.join("ouvinte", listener_code=CODE)
        time.sleep(0.1)
        manager.cleanup()
        self.assertEqual(manager.audit()["active_sessions"], 0)
        self.assertEqual(manager.archive.stats()["total_expired"], 1)
        manager.cleanup()
        with self.assertRaises(UnknownParticipantError):
            manager.send_message(est.token, "ainda estou aqui?")

        manager2 = novo_manager(heartbeat_timeout=0.05)
        a = manager2.join("estudante").participant
        b = manager2.join("ouvinte", listener_code=CODE).participant
        time.sleep(0.1)
        manager2.status(b.token)  # só o ouvinte continua ativo
        manager2.cleanup()
        self.assertEqual(manager2.status(b.token)["ended_reason"], EndReason.PARTNER_LEFT.value)
        self.assertNotIn(a.token, json.dumps(manager2.status(b.token)))


if __name__ == "__main__":
    unittest.main()
