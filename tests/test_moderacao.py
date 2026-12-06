"""Testes da moderação ética: risco, ofensas e dados pessoais."""

import unittest

from apoio_emocional.identity import UserRole
from apoio_emocional.moderation import AbuseKind, RiskLevel, moderate_message
from apoio_emocional.privacy_filter import scan_personal_data


class TestRisco(unittest.TestCase):
    def test_frase_de_crise_gera_alerta_cvv(self) -> None:
        for frase in ("eu quero morrer", "qero morrer", "não aguento mais viver", "vou me matar"):
            with self.subTest(frase=frase):
                result = moderate_message(frase, UserRole.ESTUDANTE)
                self.assertTrue(result.allowed, "pedido de ajuda nunca é bloqueado")
                self.assertEqual(result.risk_level, RiskLevel.CRITICO)
                self.assertIn("188", result.risk_alert_message)
                self.assertIn("cvv.org.br", result.risk_alert_message)

    def test_expressoes_figuradas_nao_disparam_alerta(self) -> None:
        for frase in ("vou morrer de rir", "essa prova me matou de cansaço", "morrendo de fome"):
            with self.subTest(frase=frase):
                self.assertEqual(moderate_message(frase).risk_level, RiskLevel.NENHUM)

    def test_autodepreciacao_e_atencao_e_nao_bloqueio(self) -> None:
        result = moderate_message("me sinto um inútil", UserRole.ESTUDANTE)
        self.assertTrue(result.allowed)
        self.assertEqual(result.risk_level, RiskLevel.ATENCAO)


class TestOfensas(unittest.TestCase):
    def test_insulto_direcionado_e_bloqueado(self) -> None:
        for frase in ("vc é um lixo", "você é um idiota", "seu inútil"):
            with self.subTest(frase=frase):
                result = moderate_message(frase)
                self.assertFalse(result.allowed)
                self.assertNotEqual(result.abuse_kind, AbuseKind.NENHUM)

    def test_discurso_de_odio_e_bloqueado_mas_relato_e_permitido(self) -> None:
        self.assertFalse(moderate_message("todo viado devia morrer").allowed)
        self.assertTrue(moderate_message("me chamam de viado na escola").allowed)

    def test_palavrao_com_sofrimento_e_mascarado_e_entregue(self) -> None:
        result = moderate_message("porra, eu quero morrer", UserRole.ESTUDANTE)
        self.assertTrue(result.allowed)
        self.assertNotIn("porra", result.delivered_text)
        self.assertEqual(result.risk_level, RiskLevel.CRITICO)

    def test_ofensa_com_crise_bloqueia_mas_mostra_ajuda(self) -> None:
        result = moderate_message("vc e um lixo, eu quero morrer", UserRole.ESTUDANTE)
        self.assertFalse(result.allowed)
        self.assertIn("188", result.risk_alert_message)

    def test_mensagem_vazia_nao_e_enviada(self) -> None:
        self.assertFalse(moderate_message("   ").allowed)


class TestDadosPessoais(unittest.TestCase):
    def test_mascara_contatos(self) -> None:
        for frase in (
            "meu zap é 86 99999-1234",
            "me manda email fulano@gmail.com",
            "me chama no @fulano_23",
            "meu cpf 123.456.789-09",
            "minha matrícula é 20231234567",
        ):
            with self.subTest(frase=frase):
                scan = scan_personal_data(frase)
                self.assertTrue(scan.pii_found)
                self.assertNotRegex(scan.masked_text, r"\d{4}-?\d{4}|@gmail|@fulano|\d{7,}")

    def test_links_de_ajuda_sao_preservados(self) -> None:
        scan = scan_personal_data("acesse cvv.org.br ou ligue 188")
        self.assertIn("cvv.org.br", scan.masked_text)
        self.assertIn("188", scan.masked_text)

    def test_ouvinte_nao_pode_pedir_contato(self) -> None:
        result = moderate_message("me passa teu insta", UserRole.OUVINTE)
        self.assertFalse(result.allowed)


if __name__ == "__main__":
    unittest.main()
