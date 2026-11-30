"""Ponto de entrada de execução via ``python -m apoio_emocional``."""

from __future__ import annotations

import argparse

from .cli import run_cli_demo
from .web_server import run_web_server


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Rede Anônima de Apoio Emocional para Estudantes (MVP)"
    )
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Executa a interface interativa no terminal (CLI) em vez do servidor web.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Endereço do servidor web (padrão: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Porta do servidor web (padrão: 8000).",
    )
    args = parser.parse_args(argv)

    if args.cli:
        run_cli_demo()
    else:
        run_web_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
