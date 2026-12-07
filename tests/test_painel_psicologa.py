"""Testes do painel administrativo da psicóloga, cadastro de ouvintes e permissões."""

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from apoio_emocional.listeners import ListenerPermissions, ListenerRegistry
from apoio_emocional.queue_manager import (
    AdminNotAuthorizedError,
    ListenerNotAuthorizedError,
    SupportNetworkManager,
)
from apoio_emocional.web_server import ADMIN_TOKEN_HEADER, TOKEN_HEADER, create_server

ADMIN_CODE = "psico-teste-2026"
DEFAULT_LISTENER_CODE = "geral-2026"


class TestListenerRegistry(unittest.TestCase):
    def test_crud_e_persistencia_em_disco(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ouvintes.db"
            reg = ListenerRegistry(db_path)
            created = reg.create_listener(
                name="Dra. Ana Paula",
                access_code="ana-2026",
                permissions={"public_name": True, "censor_phone": False, "allow_contact_request": True},
            )
            self.assertEqual(created.name, "Dra. Ana Paula")
            self.assertTrue(created.permissions.public_name)
            self.assertFalse(created.permissions.censor_phone)
            self.assertTrue(created.permissions.allow_contact_request)

            with self.assertRaises(ValueError):
                reg.create_listener(name="Outro", access_code="ana-2026")

            updated = reg.update_listener(
                created.listener_id,
                name="Psic. Ana Paula",
                permissions=ListenerPermissions(public_name=False, censor_phone=True, allow_contact_request=False),
                active=False,
            )
            self.assertEqual(updated.name, "Psic. Ana Paula")
            self.assertFalse(updated.active)
            self.assertFalse(updated.permissions.public_name)
            reg.close()

            reopened = ListenerRegistry(db_path)
            found = reopened.find_by_code("ana-2026")
            self.assertIsNotNone(found)
            assert found is not None
            self.assertEqual(found.name, "Psic. Ana Paula")
            self.assertTrue(reopened.delete_listener(created.listener_id))
            self.assertEqual(reopened.list_listeners(), [])
            reopened.close()


class TestPermissoesOuvinteNoFluxo(unittest.TestCase):
    def setUp(self) -> None:
        self.manager = SupportNetworkManager(
            listener_code=DEFAULT_LISTENER_CODE,
            admin_code=ADMIN_CODE,
        )

    def tearDown(self) -> None:
        self.manager.close()

    def test_autenticacao_admin(self) -> None:
        with self.assertRaises(AdminNotAuthorizedError):
            self.manager.admin_login("errado")
        with self.assertRaises(AdminNotAuthorizedError):
            self.manager.admin_list_listeners("token-invalido")
        token = self.manager.admin_login(ADMIN_CODE)
        self.assertEqual(self.manager.admin_list_listeners(token), [])
        self.manager.admin_logout(token)
        with self.assertRaises(AdminNotAuthorizedError):
            self.manager.admin_list_listeners(token)

    def test_nome_publico_e_telefone_sem_censura(self) -> None:
        admin = self.manager.admin_login(ADMIN_CODE)
        self.manager.admin_create_listener(
            admin,
            name="Dra. Camila",
            access_code="camila2026",
            permissions={"public_name": True, "censor_phone": False, "allow_contact_request": False},
        )
        self.manager.admin_create_listener(
            admin,
            name="Voluntario Pedro",
            access_code="pedro2026",
            permissions={"public_name": False, "censor_phone": True, "allow_contact_request": False},
        )

        est = self.manager.join("estudante").participant
        camila = self.manager.join("ouvinte", listener_code="camila2026").participant
        self.assertEqual(camila.alias, "Dra. Camila")
        self.assertEqual(self.manager.status(est.token)["partner_alias"], "Dra. Camila")

        # Nome público não mascara "me chamo ..." e telefone não é censurado
        res_camila = self.manager.send_message(
            camila.token, "Oi, me chamo Camila e meu plantão é 86 99999-1234"
        )
        self.assertTrue(res_camila.moderation.allowed)
        self.assertIsNotNone(res_camila.message)
        assert res_camila.message is not None
        self.assertIn("Camila", res_camila.message.content)
        self.assertIn("86 99999-1234", res_camila.message.content)

        # Estudante continua tendo número censurado normalmente
        res_est = self.manager.send_message(est.token, "meu zap é 86 98888-0000")
        assert res_est.message is not None
        self.assertIn("[contato removido]", res_est.message.content)

        # Mas sem allow_contact_request, pedir contato do estudante continua bloqueado
        blocked_req = self.manager.send_message(camila.token, "me passa teu whatsapp")
        self.assertFalse(blocked_req.moderation.allowed)

        # Pedro tem public_name=False -> recebe apelido anônimo OUV-XXXXXX e telefone censurado
        self.manager.join("estudante")
        pedro = self.manager.join("ouvinte", listener_code="pedro2026").participant
        self.assertTrue(pedro.alias.startswith("OUV-"))
        res_pedro = self.manager.send_message(pedro.token, "meu numero é 86 97777-1111")
        assert res_pedro.message is not None
        self.assertIn("[contato removido]", res_pedro.message.content)

    def test_ouvinte_desativado_e_permissao_contato(self) -> None:
        admin = self.manager.admin_login(ADMIN_CODE)
        created = self.manager.admin_create_listener(
            admin,
            name="Psic. Lucas",
            access_code="lucas2026",
            permissions={"public_name": True, "censor_phone": False, "allow_contact_request": True},
        )
        self.manager.join("estudante")
        lucas = self.manager.join("ouvinte", listener_code="lucas2026").participant
        res = self.manager.send_message(lucas.token, "me passa teu whatsapp para agendar")
        self.assertTrue(res.moderation.allowed)

        self.manager.admin_update_listener(admin, created["id"], active=False)
        with self.assertRaises(ListenerNotAuthorizedError):
            self.manager.join("ouvinte", listener_code="lucas2026")


class TestAdminPainelHttp(unittest.TestCase):
    def setUp(self) -> None:
        self.server, self.manager = create_server(
            "127.0.0.1",
            0,
            SupportNetworkManager(listener_code=DEFAULT_LISTENER_CODE, admin_code=ADMIN_CODE),
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.manager.close()

    def call(
        self,
        path: str,
        body: dict | None = None,
        *,
        token: str | None = None,
        admin_token: str | None = None,
    ) -> tuple[int, dict]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers[TOKEN_HEADER] = token
        if admin_token:
            headers[ADMIN_TOKEN_HEADER] = admin_token
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path,
            data=data,
            headers=headers,
            method="POST" if body is not None else "GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def test_fluxo_completo_painel_admin_e_chat(self) -> None:
        status, _ = self.call("/api/admin/listeners")
        self.assertEqual(status, 403)

        status, _ = self.call("/api/admin/login", {"admin_code": "errado"})
        self.assertEqual(status, 403)

        status, login = self.call("/api/admin/login", {"admin_code": ADMIN_CODE})
        self.assertEqual(status, 200)
        admin_token = login["admin_token"]

        status, created = self.call(
            "/api/admin/listeners",
            {
                "name": "Psic. Beatriz",
                "access_code": "bia-2026",
                "permissions": {
                    "public_name": True,
                    "censor_phone": False,
                    "allow_contact_request": False,
                },
            },
            admin_token=admin_token,
        )
        self.assertEqual(status, 200)
        listener_id = created["listener"]["id"]

        status, listed = self.call("/api/admin/listeners", admin_token=admin_token)
        self.assertEqual(status, 200)
        self.assertEqual(len(listed["listeners"]), 1)

        _, est = self.call("/api/join", {"role": "estudante", "topic": "ansiedade"})
        status, ouv = self.call("/api/join", {"role": "ouvinte", "listener_code": "bia-2026"})
        self.assertEqual(status, 200)
        self.assertEqual(ouv["alias"], "Psic. Beatriz")
        self.assertEqual(ouv["partner_alias"], est["alias"])
        self.assertFalse(ouv["permissions"]["censor_phone"])

        _, sent = self.call(
            "/api/messages",
            {"text": "Pode ligar para o plantão 86 99999-4321"},
            token=ouv["token"],
        )
        self.assertTrue(sent["allowed"])
        self.assertIn("86 99999-4321", sent["message"]["content"])

        status, updated = self.call(
            "/api/admin/listeners/update",
            {
                "id": listener_id,
                "active": False,
                "permissions": {"public_name": False, "censor_phone": True, "allow_contact_request": False},
            },
            admin_token=admin_token,
        )
        self.assertEqual(status, 200)
        self.assertFalse(updated["listener"]["active"])

        status, _ = self.call("/api/join", {"role": "ouvinte", "listener_code": "bia-2026"})
        self.assertEqual(status, 403)

        status, _ = self.call("/api/admin/listeners/delete", {"id": listener_id}, admin_token=admin_token)
        self.assertEqual(status, 200)

        status, _ = self.call("/api/admin/logout", {}, admin_token=admin_token)
        self.assertEqual(status, 200)
        status, _ = self.call("/api/admin/listeners", admin_token=admin_token)
        self.assertEqual(status, 403)


if __name__ == "__main__":
    unittest.main()
