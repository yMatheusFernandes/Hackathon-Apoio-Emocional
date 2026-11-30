"""Criptografia efêmera em repouso para mensagens de sessões ativas.

Utiliza ``cryptography.fernet.Fernet`` quando a biblioteca está instalada e
faz fallback transparente para uma cifra autenticada (HMAC-SHA256 + fluxo
derivado de SHA-256) usando apenas a biblioteca padrão do Python.

A chave de cada sessão existe exclusivamente em memória RAM e é destruída
no encerramento da sessão.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

try:
    from cryptography.fernet import Fernet  # type: ignore

    _HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - fallback validado nos testes
    Fernet = None  # type: ignore
    _HAS_CRYPTOGRAPHY = False


def _derive_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Gera fluxo pseudoaleatório determinístico a partir da chave e nonce."""
    blocks: list[bytes] = []
    counter = 0
    generated = 0
    while generated < length:
        counter_bytes = counter.to_bytes(4, "big")
        block = hashlib.sha256(key + nonce + counter_bytes).digest()
        blocks.append(block)
        generated += len(block)
        counter += 1
    return b"".join(blocks)[:length]


class SessionCipher:
    """Cifra efêmera associada a uma única sessão ativa."""

    def __init__(self, force_stdlib: bool = False) -> None:
        self._destroyed = False
        if _HAS_CRYPTOGRAPHY and not force_stdlib:
            self._backend = "cryptography.Fernet"
            self._fernet_key = Fernet.generate_key()
            self._fernet = Fernet(self._fernet_key)
            self._raw_key: bytearray | None = None
        else:
            self._backend = "stdlib-hmac-sha256"
            self._fernet = None
            self._fernet_key = b""
            self._raw_key = bytearray(secrets.token_bytes(32))

    @property
    def backend_name(self) -> str:
        """Retorna o nome do backend criptográfico em uso."""
        return self._backend

    @property
    def is_destroyed(self) -> bool:
        """Indica se a chave da sessão já foi destruída."""
        return self._destroyed

    def encrypt(self, plaintext: str) -> str:
        """Cifra uma mensagem de texto em formato string base64."""
        if self._destroyed:
            raise RuntimeError("A chave desta sessão já foi destruída.")
        data = plaintext.encode("utf-8")
        if self._fernet is not None:
            return self._fernet.encrypt(data).decode("ascii")

        assert self._raw_key is not None
        key = bytes(self._raw_key)
        nonce = secrets.token_bytes(16)
        stream = _derive_keystream(key, nonce, len(data))
        ciphertext = bytes(a ^ b for a, b in zip(data, stream))
        mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
        payload = b"v1:" + nonce + mac + ciphertext
        return base64.urlsafe_b64encode(payload).decode("ascii")

    def decrypt(self, token: str) -> str:
        """Decifra uma mensagem previamente cifrada por esta instância."""
        if self._destroyed:
            raise RuntimeError("A chave desta sessão já foi destruída.")
        if self._fernet is not None:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")

        assert self._raw_key is not None
        key = bytes(self._raw_key)
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        if not raw.startswith(b"v1:") or len(raw) < 3 + 16 + 32:
            raise ValueError("Token criptográfico inválido.")
        body = raw[3:]
        nonce = body[:16]
        mac = body[16:48]
        ciphertext = body[48:]
        expected_mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("Falha na verificação de integridade da mensagem.")
        stream = _derive_keystream(key, nonce, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return plaintext.decode("utf-8")

    def destroy(self) -> None:
        """Sobrescreve e descarta a chave criptográfica da memória."""
        if self._raw_key is not None:
            for idx in range(len(self._raw_key)):
                self._raw_key[idx] = 0
            self._raw_key = None
        self._fernet = None
        self._fernet_key = b""
        self._destroyed = True
