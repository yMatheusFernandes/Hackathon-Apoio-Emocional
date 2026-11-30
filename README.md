# Rede Anônima de Apoio Emocional para Estudantes (MVP)

Projeto desenvolvido em **Python** atendendo integralmente aos requisitos obrigatórios e diferenciais do desafio **Hackathon — IFPI Campus Piripiri** (*Rede Anônima de Apoio Emocional para Estudantes*).

---

## Requisitos Implementados

### Obrigatórios (MVP)
1. **Anonimato e Identificação Temporária** ([`apoio_emocional/identity.py`](apoio_emocional/identity.py))
   - Não solicita nem armazena nome, e-mail, matrícula ou qualquer dado pessoal identificável.
   - Gera IDs efêmeros únicos via `uuid.uuid4()` e `hashlib.sha256` (ex.: `EST-A1B2C3` e `OUV-9F8E7D`).
2. **Fluxo de Comunicação (Desabafo e Acolhimento)** ([`apoio_emocional/web_server.py`](apoio_emocional/web_server.py), [`apoio_emocional/cli.py`](apoio_emocional/cli.py))
   - Interface **Web** responsiva (`http://127.0.0.1:8000`) e interface **CLI** interativa no terminal.
   - Permite iniciar sessão como **Estudante** (busca apoio) ou **Ouvinte** (oferece apoio), enviar e receber mensagens na sessão ativa.
3. **Moderação Automatizada e Protocolo de Segurança** ([`apoio_emocional/moderation.py`](apoio_emocional/moderation.py))
   - **Bloqueio de abuso**: normalização de texto (acentos e *leetspeak* básico) + expressões regulares para impedir envio e armazenamento de ofensas, xingamentos e discurso de ódio.
   - **Alerta de risco**: detecção de termos críticos de crise grave ou risco à integridade com exibição imediata do contato obrigatório do **CVV (Centro de Valorização da Vida)** — telefone **188** (ligação gratuita, 24 horas) e chat em **cvv.org.br**.
4. **Armazenamento Temporário e Descarte** ([`apoio_emocional/storage.py`](apoio_emocional/storage.py))
   - Armazenamento em **SQLite** apenas durante a sessão ativa.
   - Rotina explícita de encerramento (`end_session`) que apaga todas as mensagens e metadados da sessão e destrói a chave criptográfica da memória.

### Diferenciais Implementados
- **Sistema de Filas e Pareamento Automático** ([`apoio_emocional/queue_manager.py`](apoio_emocional/queue_manager.py)): filas FIFO separadas para Estudantes e Ouvintes com pareamento automático assim que ambos os papéis estão disponíveis.
- **Criptografia em Repouso por Sessão** ([`apoio_emocional/crypto.py`](apoio_emocional/crypto.py)): usa `cryptography.fernet.Fernet` quando instalada ou *fallback* autenticado nativo (`HMAC-SHA256` + fluxo derivado de `SHA-256`), com chave efêmera destruída no encerramento.
- **Avaliação Anônima Pós-Atendimento**: pergunta *"Esta conversa ajudou?"* sem qualquer vínculo com usuário, sessão ou mensagens.

---

## Estrutura do Projeto

```text
.
├── main.py                              # Ponto de entrada principal (Web ou CLI)
├── requirements.txt                     # Dependência opcional (cryptography)
├── apoio_emocional/
│   ├── __init__.py
│   ├── __main__.py                      # Suporte a `python -m apoio_emocional`
│   ├── identity.py                      # Anonimato e IDs temporários (uuid + hashlib)
│   ├── moderation.py                    # Filtro de abuso e alerta CVV 188 / cvv.org.br
│   ├── crypto.py                        # Criptografia efêmera por sessão
│   ├── storage.py                       # SQLite temporário + descarte ao encerrar
│   ├── queue_manager.py                 # Filas de pareamento automático e sessões
│   ├── web_server.py                    # Servidor HTTP e API JSON (stdlib)
│   ├── cli.py                           # Interface interativa de terminal (CLI)
│   └── static/
│       └── index.html                   # Interface Web de acolhimento
└── tests/
    ├── test_identity_and_moderation.py  # Testes de anonimato, abuso e alerta CVV
    └── test_storage_crypto_and_flow.py  # Testes de cifra, SQLite, filas e API HTTP
```

---

## Como Executar

> Requisito: **Python 3.10+** (funciona apenas com a biblioteca padrão; `cryptography` é opcional).

### 1. Interface Web (Recomendado para demonstração com duas abas)
```bash
python main.py
```
Abra `http://127.0.0.1:8000` em **duas abas ou janelas**:
- Na primeira aba, escolha **Estudante (Busco Apoio)**.
- Na segunda aba, escolha **Ouvinte (Ofereço Apoio)**.
- O pareamento acontece automaticamente!

### 2. Interface via Terminal (CLI)
```bash
python main.py --cli
```
No modo CLI, você pode digitar mensagens normalmente, usar `/trocar` para simular o outro participante no mesmo terminal, `/historico` para inspecionar mensagens da sessão ativa e `/encerrar` para apagar tudo e responder à avaliação anônima.

### 3. Executar Testes Automatizados
```bash
python -m unittest discover -s tests -v
```
