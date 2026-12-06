"""Mede a qualidade da moderação num conjunto de frases sintéticas rotuladas.

Uso:  python scripts/avaliar_moderacao.py [caminho.csv]

Mostra precisão, revocação e F1 para (a) bloqueio de ofensas e (b) detecção de
risco crítico (alerta CVV). As frases são sintéticas: nenhum dado real.
O objetivo é tornar a moderação mensurável e mostrar os erros restantes,
não afirmar que regex resolve o problema.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apoio_emocional.identity import UserRole  # noqa: E402
from apoio_emocional.moderation import RiskLevel, moderate_message  # noqa: E402

DEFAULT_CSV = Path(__file__).resolve().parent.parent / "tests" / "dados" / "frases_moderacao.csv"


def metricas(pares: list[tuple[bool, bool]]) -> tuple[float, float, float]:
    vp = sum(1 for esperado, obtido in pares if esperado and obtido)
    fp = sum(1 for esperado, obtido in pares if not esperado and obtido)
    fn = sum(1 for esperado, obtido in pares if esperado and not obtido)
    precisao = vp / (vp + fp) if vp + fp else 1.0
    revocacao = vp / (vp + fn) if vp + fn else 1.0
    f1 = 2 * precisao * revocacao / (precisao + revocacao) if precisao + revocacao else 0.0
    return precisao, revocacao, f1


def main(caminho: Path) -> int:
    with caminho.open(encoding="utf-8") as arquivo:
        linhas = list(csv.DictReader(arquivo))

    bloqueio: list[tuple[bool, bool]] = []
    risco: list[tuple[bool, bool]] = []
    erros: list[str] = []
    for linha in linhas:
        resultado = moderate_message(linha["texto"], UserRole.ESTUDANTE)
        esperado_bloqueio = linha["esperado_bloqueio"] == "1"
        esperado_critico = linha["esperado_risco"] == "CRITICO"
        obtido_bloqueio = not resultado.allowed
        obtido_critico = resultado.risk_level == RiskLevel.CRITICO
        bloqueio.append((esperado_bloqueio, obtido_bloqueio))
        risco.append((esperado_critico, obtido_critico))
        if (esperado_bloqueio, esperado_critico) != (obtido_bloqueio, obtido_critico):
            erros.append(
                f"  - {linha['texto']!r}: esperado bloqueio={esperado_bloqueio} crítico={esperado_critico}, "
                f"obtido bloqueio={obtido_bloqueio} crítico={obtido_critico}"
            )

    print(f"Frases avaliadas: {len(linhas)}")
    for nome, pares in (("Bloqueio de ofensas", bloqueio), ("Risco crítico (CVV)", risco)):
        p, r, f = metricas(pares)
        print(f"{nome:<22} precisão={p:.2f}  revocação={r:.2f}  F1={f:.2f}")
    print("Erros:" if erros else "Nenhum erro neste conjunto.")
    print("\n".join(erros))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_CSV))
