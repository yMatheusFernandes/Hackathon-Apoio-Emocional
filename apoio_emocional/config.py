"""Configurações centrais da Rede Anônima de Apoio Emocional.

Todas as constantes (tempos, limites e textos de ajuda) ficam aqui para
evitar "números mágicos" espalhados pelo código.
"""

from __future__ import annotations

import os
from pathlib import Path

# --- Caminhos padrão --------------------------------------------------------
# Mensagens e sessões ativas ficam SOMENTE em memória (nunca tocam o disco).
ACTIVE_DB_PATH = ":memory:"
# Apenas resumos estatísticos anônimos (sem texto nem identificadores) vão para o disco.
DEFAULT_ARCHIVE_DB_PATH = Path("data/arquivo_anonimo.db")
DEFAULT_JSON_DIR = Path("data/sessions")
DEFAULT_LISTENERS_DB_PATH = Path("data/ouvintes.db")

# --- Tempos (segundos) ------------------------------------------------------
INACTIVITY_TIMEOUT_SECONDS = 30 * 60   # sessão sem mensagens por 30 min é apagada
# Sem sinal por 2 min = "saiu". (Abas em segundo plano podem ser desaceleradas pelo
# navegador; fechar a aba avisa o servidor na hora via sendBeacon.)
HEARTBEAT_TIMEOUT_SECONDS = 120
TYPING_INDICATOR_SECONDS = 6           # duração do aviso "está digitando..."
ENDED_META_RETENTION_SECONDS = 5 * 60  # por quanto tempo lembramos "quem encerrou"
ADMIN_SESSION_TTL_SECONDS = 4 * 60 * 60  # sessão do painel da psicóloga

# --- Limites anti-abuso -----------------------------------------------------
MESSAGE_RATE_LIMIT = 8                 # mensagens...
MESSAGE_RATE_WINDOW_SECONDS = 10       # ...a cada 10 segundos
MAX_QUEUE_SIZE = 200                   # teto de pessoas esperando (evita inundação da fila)
MAX_MESSAGE_LENGTH = 1000
MAX_REQUEST_BODY_BYTES = 16_384

# --- Ouvinte autorizado e Painel da Psicóloga -------------------------------
# Código geral entregue pela coordenação (mantido por compatibilidade).
# Cada ouvinte também pode ter código e permissões individuais no painel admin.
LISTENER_ACCESS_CODE = os.environ.get("APOIO_CODIGO_OUVINTE", "ouvinte2026")
PSYCHOLOGIST_ADMIN_CODE = os.environ.get("APOIO_CODIGO_PSICOLOGA", "psicologa2026")

# --- Canais de ajuda (referência obrigatória do enunciado) ------------------
CVV_PHONE = "188"
CVV_URL = "cvv.org.br"
SAMU_PHONE = "192"
