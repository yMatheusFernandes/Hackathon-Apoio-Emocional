"""Teste ponta a ponta da API HTTP (servidor real em porta livre)."""

import json
import threading
import unittest
import urllib.error
import urllib.request

from apoio_emocional.queue_manager import SupportNetworkManager
from apoio_emocional.web_server import TOKEN_HEADER, create_server

CODE = "codigo-teste"


class TestApiHttp(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.manager = create_server(
            "127.0.0.1", 0, SupportNetworkManager(listener_code=CODE)
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.manager.close()

    def call(self, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, dict, dict]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers[TOKEN_HEADER] = token
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers,
                                         method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read()), dict(response.headers)
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read()), dict(error.headers)

    def test_sessao_completa_pela_api(self) -> None:
        status, est, headers = self.call("/api/join", {"role": "estudante", "topic": "ansiedade"})
        self.assertEqual(status, 200)
        self.assertEqual(est["status"], "waiting")
        self.assertIn("Content-Security-Policy", headers)

        status, _, _ = self.call("/api/join", {"role": "ouvinte", "listener_code": "errado"})
        self.assertEqual(status, 403)
        _, ouv, _ = self.call("/api/join", {"role": "ouvinte", "listener_code": CODE})
        self.assertEqual(ouv["status"], "paired")
        self.assertEqual(ouv["topic"], "ansiedade")
        self.assertNotIn(est["token"], json.dumps(ouv))

        _, sent, _ = self.call("/api/messages", {"text": "acho que quero morrer"}, est["token"])
        self.assertTrue(sent["allowed"])
        _, blocked, _ = self.call("/api/messages", {"text": "você é um lixo"}, ouv["token"])
        self.assertFalse(blocked["allowed"])

        _, seen, _ = self.call("/api/messages?after_id=0", token=ouv["token"])
        self.assertEqual(len(seen["messages"]), 1)
        self.assertEqual(seen["risk_alert_level"], 2)

        _, ended, _ = self.call("/api/end", {}, est["token"])
        self.assertEqual(ended["remaining_messages"], 0)
        status, _, _ = self.call("/api/feedback", {"feedback_token": ended["feedback_token"], "helped": True})
        self.assertEqual(status, 200)
        status, _, _ = self.call("/api/feedback", {"feedback_token": ended["feedback_token"], "helped": True})
        self.assertEqual(status, 409)

        _, audit, _ = self.call("/api/audit")
        self.assertEqual(audit["audit"]["stored_messages"], 0)
        _, health, _ = self.call("/api/health")
        self.assertEqual(health["stats"]["total_sessions"], 1)

    def test_token_desconhecido_e_rotas_invalidas(self) -> None:
        status, _, _ = self.call("/api/messages", {"text": "oi"}, "token-falso")
        self.assertEqual(status, 404)
        status, _, _ = self.call("/../apoio_emocional/config.py")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
