"""Testes de anonimato e moderação automatizada (bloqueio de abuso e alerta CVV)."""

import unittest

from apoio_emocional.identity import UserRole, generate_anonymous_participant
from apoio_emocional.moderation import CVV_PHONE, CVV_URL, moderate_message


class TestIdentity(unittest.TestCase):
    def test_generates_unique_anonymous_ids_without_pii(self) -> None:
        student = generate_anonymous_participant(UserRole.ESTUDANTE)
        listener = generate_anonymous_participant("ouvinte")

        self.assertNotEqual(student.user_id, listener.user_id)
        self.assertTrue(student.alias.startswith("EST-"))
        self.assertTrue(listener.alias.startswith("OUV-"))
        self.assertEqual(student.role, UserRole.ESTUDANTE)
        self.assertEqual(listener.role, UserRole.OUVINTE)
        # Garante que não existem campos pessoais na estrutura do participante
        self.assertEqual(set(student.__dataclass_fields__.keys()), {"user_id", "alias", "role"})


class TestModeration(unittest.TestCase):
    def test_allows_safe_emotional_venting(self) -> None:
        for text in (
            "Estou muito ansioso com as provas desta semana e precisava conversar.",
            "Sinto muita culpa e medo de decepcionar minha família na escola.",
            "Meu computador travou no meio do curso e fiquei desesperado.",
            "Meu curso e cuidado no documento evitaram um problema no custo.",
            "No fds tenho prova, o que rola hoje?",
            "Obrigado por me ouvir 💚 🫂 🤝 🌿",
        ):
            with self.subTest(text=text):
                result = moderate_message(text)
                self.assertTrue(result.allowed)
                self.assertFalse(result.abuse_detected)
                self.assertFalse(result.risk_detected)
                self.assertIsNone(result.risk_alert_message)

    def test_blocks_empty_message(self) -> None:
        result = moderate_message("   ")
        self.assertFalse(result.allowed)
        self.assertFalse(result.abuse_detected)

    def test_blocks_abuse_profanity_and_evasion(self) -> None:
        for text in (
            "Você é um idiota",
            "seu 1d10t4",
            "vai se fdp",
            "lixo humano",
            "seu f.d.p",
            "p*rra nenhuma",
            "c@r@lho",
            "porraaaaa vai se f0d3r",
            "f d p",
            "cu",
            "cú",
            "cuuu",
            "c.u",
            "c-u",
            "c_u",
            "c*",
            "c*u",
            "ku",
            "c\u200bu",
            "vai tomar no cu",
            "kct",
            "bct",
            "crl",
            "mrd",
            "prr",
            "carai",
            "cacete",
            "quenga",
            "rapariga",
            "f*d*",
            "p*t*",
            "m*rd*",
            "c*r*lh*",
            "vtnc seu babaca",
            "que merda é essa, seu trouxa",
            "foda-se você é um arrombado",
            "vai tomar 🖕",
            "seu 💩 🤡",
        ):
            with self.subTest(text=text):
                result = moderate_message(text)
                self.assertFalse(result.allowed)
                self.assertTrue(result.abuse_detected)
                self.assertIsNotNone(result.feedback_message)

    def test_triggers_cvv_risk_alert_on_crisis_keywords(self) -> None:
        for text in (
            "Não aguento mais viver, penso em suicídio",
            "Às vezes acho que quero morrer",
            "Estou pensando em me cortar hoje",
            "Sinto vontade de morrer, minha vida não faz mais sentido viver",
            "Quero dormir e não acordar nunca mais",
        ):
            with self.subTest(text=text):
                result = moderate_message(text)
                self.assertTrue(result.allowed)
                self.assertTrue(result.risk_detected)
                self.assertIsNotNone(result.risk_alert_message)
                assert result.risk_alert_message is not None
                self.assertIn(CVV_PHONE, result.risk_alert_message)
                self.assertIn(CVV_URL, result.risk_alert_message)


if __name__ == "__main__":
    unittest.main()
