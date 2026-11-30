"""Testes de criptografia efêmera, armazenamento temporário, fila e servidor HTTP."""

import json
import threading
import unittest
import urllib.request

from apoio_emocional.crypto import SessionCipher
from apoio_emocional.identity import UserRole, generate_anonymous_participant
from apoio_emocional.moderation import CVV_PHONE, CVV_URL
from apoio_emocional.queue_manager import SupportNetworkManager
from apoio_emocional.storage import EphemeralStorage
from apoio_emocional.web_server import create_server


class TestCryptoAndStorage(unittest.TestCase):
    def test_stdlib_cipher_roundtrip_and_destroy(self) -> None:
        cipher = SessionCipher(force_stdlib=True)
        token = cipher.encrypt("Desabafo confidencial")
        self.assertNotIn("Desabafo", token)
        self.assertEqual(cipher.decrypt(token), "Desabafo confidencial")

        cipher.destroy()
        self.assertTrue(cipher.is_destroyed)
        with self.assertRaises(RuntimeError):
            cipher.encrypt("nova mensagem")

    def test_storage_encrypts_at_rest_and_purges_on_end(self) -> None:
        storage = EphemeralStorage(":memory:")
        student = generate_anonymous_participant(UserRole.ESTUDANTE)
        listener = generate_anonymous_participant(UserRole.OUVINTE)
        storage.create_session("sess-1", student, listener)

        secret_text = "Segredo muito pessoal sobre minha ansiedade"
        storage.save_message("sess-1", student, secret_text)

        raw_ciphertexts = storage.fetch_raw_ciphertexts("sess-1")
        self.assertEqual(len(raw_ciphertexts), 1)
        self.assertNotIn(secret_text, raw_ciphertexts[0])

        decrypted = storage.get_messages("sess-1")
        self.assertEqual(len(decrypted), 1)
        self.assertEqual(decrypted[0].content, secret_text)

        purged = storage.end_session("sess-1")
        self.assertEqual(purged, 1)
        self.assertEqual(storage.count_raw_messages("sess-1"), 0)
        self.assertIsNone(storage.get_session("sess-1"))
        storage.close()


class TestQueueAndEndToEndFlow(unittest.TestCase):
    def test_pairing_moderation_purge_and_anonymous_feedback(self) -> None:
        manager = SupportNetworkManager()
        try:
            s_join = manager.join(UserRole.ESTUDANTE)
            self.assertEqual(s_join.status, "waiting")
            self.assertEqual(s_join.queue_position, 1)

            l_join = manager.join(UserRole.OUVINTE)
            self.assertEqual(l_join.status, "paired")
            self.assertIsNotNone(l_join.session)
            assert l_join.session is not None
            session_id = l_join.session.session_id

            # Envio de mensagem normal
            ok_res = manager.send_message(
                session_id, s_join.participant.user_id, "Olá, preciso desabafar."
            )
            self.assertTrue(ok_res.moderation.allowed)

            # Envio de mensagem abusiva deve ser bloqueado e NÃO armazenado
            abuse_res = manager.send_message(
                session_id, l_join.participant.user_id, "Você é um idiota"
            )
            self.assertFalse(abuse_res.moderation.allowed)
            self.assertIsNone(abuse_res.stored_message)
            self.assertEqual(manager.storage.count_raw_messages(session_id), 1)

            # Envio de mensagem de crise deve acionar alerta do CVV
            risk_res = manager.send_message(
                session_id, s_join.participant.user_id, "Às vezes penso em me matar"
            )
            self.assertTrue(risk_res.moderation.allowed)
            self.assertTrue(risk_res.moderation.risk_detected)
            assert risk_res.moderation.risk_alert_message is not None
            self.assertIn(CVV_PHONE, risk_res.moderation.risk_alert_message)
            self.assertIn(CVV_URL, risk_res.moderation.risk_alert_message)

            # Encerramento apaga tudo
            ended = manager.end_session(session_id, s_join.participant.user_id)
            self.assertEqual(ended.purged_messages, 2)
            self.assertEqual(ended.remaining_messages, 0)

            # Avaliação anônima após encerramento
            summary = manager.submit_feedback(True)
            self.assertEqual(summary["total"], 1)
            self.assertEqual(summary["helped_yes"], 1)
        finally:
            manager.storage.close()

    def test_http_api_full_session(self) -> None:
        server, manager = create_server(host="127.0.0.1", port=0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request_json(method: str, path: str, body: dict | None = None) -> dict:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{path}",
                data=data,
                method=method,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        try:
            student = request_json("POST", "/api/join", {"role": "estudante"})
            self.assertEqual(student["status"], "waiting")

            listener = request_json("POST", "/api/join", {"role": "ouvinte"})
            self.assertEqual(listener["status"], "paired")
            session_id = listener["session_id"]

            sent = request_json(
                "POST",
                "/api/messages",
                {
                    "session_id": session_id,
                    "sender_id": student["user_id"],
                    "text": "Estou me sentindo sobrecarregado.",
                },
            )
            self.assertTrue(sent["allowed"])

            fetched = request_json(
                "GET",
                f"/api/messages?session_id={session_id}&user_id={listener['user_id']}&after_id=0",
            )
            self.assertTrue(fetched["active"])
            self.assertEqual(len(fetched["messages"]), 1)
            self.assertEqual(fetched["messages"][0]["content"], "Estou me sentindo sobrecarregado.")

            ended = request_json(
                "POST",
                "/api/end",
                {"session_id": session_id, "user_id": student["user_id"]},
            )
            self.assertEqual(ended["purged_messages"], 1)
            self.assertEqual(ended["remaining_messages"], 0)
        finally:
            server.shutdown()
            server.server_close()
            manager.storage.close()


if __name__ == "__main__":
    unittest.main()
