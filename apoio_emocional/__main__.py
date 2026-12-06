"""Ponto de entrada: ``python main.py`` ou ``python -m apoio_emocional``."""

from __future__ import annotations

import argparse
import json

from . import config
from .archive import AnonymousArchive
from .cli import run_cli_demo
from .web_server import run_web_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Rede Anônima de Apoio Emocional para Estudantes (MVP)"
    )
    parser.add_argument("--cli", action="store_true",
                        help="Abre a demonstração no terminal em vez do servidor web.")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço do servidor (padrão: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8000, help="Porta do servidor (padrão: 8000).")
    parser.add_argument("--archive-path", default=str(config.DEFAULT_ARCHIVE_DB_PATH),
                        help="Banco SQLite com os resumos ANÔNIMOS (nunca guarda mensagens).")
    parser.add_argument("--json-dir", default=str(config.DEFAULT_JSON_DIR),
                        help="Pasta para os snapshots JSON anônimos de cada sessão encerrada.")
    parser.add_argument("--estatisticas", action="store_true",
                        help="Mostra as estatísticas anônimas gravadas e sai.")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.estatisticas:
        archive = AnonymousArchive(args.archive_path)
        print(json.dumps(archive.stats(), ensure_ascii=False, indent=2))
        archive.close()
    elif args.cli:
        run_cli_demo(archive_path=args.archive_path, json_dir=args.json_dir)
    else:
        run_web_server(host=args.host, port=args.port,
                       archive_path=args.archive_path, json_dir=args.json_dir)


if __name__ == "__main__":
    main()
