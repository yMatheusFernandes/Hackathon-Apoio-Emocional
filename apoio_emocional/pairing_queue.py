"""Fila de pareamento: FIFO justa, com urgência declarada pelo próprio estudante.

Por que **fila** e não **pilha**?

* Desempenho: inserir e retirar custam O(1) nas duas estruturas, então trocar
  por pilha não otimiza nada.
* Ética: a pilha (LIFO) atende primeiro quem chegou por último. O estudante
  que espera há mais tempo poderia nunca ser atendido ("inanição").

O que esta classe melhora em relação a uma ``deque`` simples:

* **Sair da fila custa O(1)**: um dicionário indexa cada pessoa e a remoção é
  "preguiçosa" (o item é marcado como cancelado e descartado ao chegar à frente).
* **Ninguém entra duas vezes** com o mesmo token.
* **Urgência opcional**: quem declara "preciso conversar agora" passa à frente.
  Dentro do mesmo nível a ordem de chegada é mantida (FIFO estável). A urgência
  vem **só da escolha do estudante**, nunca de palavras-chave: uma regex não
  consegue medir sofrimento com segurança.
"""

from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass, field
from enum import IntEnum


class Urgency(IntEnum):
    """Quanto menor o valor, mais cedo a pessoa é atendida."""

    AGORA = 0
    NORMAL = 1

    @classmethod
    def parse(cls, raw: object) -> Urgency:
        return cls.AGORA if str(raw).strip().lower() == "agora" else cls.NORMAL


@dataclass(order=True)
class _QueueEntry:
    urgency: int
    arrival_order: int
    token: str = field(compare=False)
    cancelled: bool = field(default=False, compare=False)


class PairingQueue:
    """Fila de prioridade estável com remoção O(1) por token."""

    def __init__(self) -> None:
        self._heap: list[_QueueEntry] = []
        self._index: dict[str, _QueueEntry] = {}
        self._arrival_counter = itertools.count()

    def push(self, token: str, urgency: Urgency = Urgency.NORMAL) -> bool:
        """Coloca o token na fila. Retorna ``False`` se ele já estiver nela."""
        if token in self._index:
            return False
        entry = _QueueEntry(int(urgency), next(self._arrival_counter), token)
        self._index[token] = entry
        heapq.heappush(self._heap, entry)
        return True

    def remove(self, token: str) -> bool:
        """Tira o token da fila em O(1). Retorna ``False`` se ele não estava nela."""
        entry = self._index.pop(token, None)
        if entry is None:
            return False
        entry.cancelled = True
        if len(self._heap) > 2 * len(self._index) + 32:
            # Limpeza ocasional dos cancelados para o heap não crescer sem limite.
            self._heap = [item for item in self._heap if not item.cancelled]
            heapq.heapify(self._heap)
        return True

    def pop(self) -> str | None:
        """Retira e devolve o próximo token a ser atendido (ou ``None``)."""
        while self._heap:
            entry = heapq.heappop(self._heap)
            if not entry.cancelled:
                del self._index[entry.token]
                return entry.token
        return None

    def position(self, token: str) -> int | None:
        """Posição (1 = próximo) do token; calculada só quando alguém pergunta."""
        entry = self._index.get(token)
        if entry is None:
            return None
        ahead = sum(1 for other in self._index.values() if other < entry)
        return ahead + 1

    def __len__(self) -> int:
        return len(self._index)

    def __contains__(self, token: object) -> bool:
        return token in self._index
