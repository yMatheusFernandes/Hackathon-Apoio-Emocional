<<<<<<< HEAD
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
4. **Armazenamento Temporário, Descarte e Banco Leve Pós-Sessão** ([`apoio_emocional/storage.py`](apoio_emocional/storage.py))
   - Armazenamento cifrado em **SQLite** apenas durante a sessão ativa.
   - Rotina explícita de encerramento (`end_session`) que apaga todas as mensagens e metadados da sessão, executa `VACUUM` e destrói a chave criptográfica da memória.
   - Ao encerrar cada sessão, grava apenas um **resumo anônimo leve** (ID hash, início/fim, duração, contagem de mensagens, se houve alerta CVV e avaliação anônima — **sem PII nem texto de mensagens**) no banco **SQLite** (`data/apoio_emocional.db` localmente / **Cloudflare D1** em produção) e gera um snapshot **JSON** (`data/sessions/*.json` localmente e via `GET /api/sessions/export` ou bucket R2 opcional na Cloudflare).

### Diferenciais Implementados
- **Sistema de Filas e Pareamento Automático** ([`apoio_emocional/queue_manager.py`](apoio_emocional/queue_manager.py)): filas FIFO separadas para Estudantes e Ouvintes com pareamento automático assim que ambos os papéis estão disponíveis, com tag de tema fixa opcional (`geral`, `estudos`, `ansiedade`, `familia`, `solidao`) sem texto livre.
- **Criptografia em Repouso e Ponta a Ponta (E2EE)**:
  - No navegador (`https://` ou `localhost`), os participantes trocam chaves efêmeras **ECDH P-256** e derivam localmente uma chave compartilhada **AES-256-GCM** (`e2ee-ecdh-p256-aes-gcm`) — o servidor e o banco nunca têm acesso à chave nem ao texto das mensagens.
  - Em clientes CLI/API sem chave pública, faz *fallback* transparente para cifra efêmera por sessão (`cryptography.fernet.Fernet` ou `HMAC-SHA256` stdlib localmente, `Web Crypto AES-256-GCM` na Cloudflare), destruída no encerramento.
- **Resiliência, Segurança e Presença**: expiração automática de sessões abandonadas por inatividade (TTL de 30 min), *rate limiting* anti-spam (`429 Too Many Requests`), indicador *"está digitando..."*, limpeza de fila via `sendBeacon` ao fechar a aba e botão **Sair e Denunciar** com contagem anônima sem expor conteúdo.
- **Acolhimento Imediato e Apoio ao Ouvinte** ([`apoio_emocional/static/index.html`](apoio_emocional/static/index.html)): exercício de respiração guiada (4-4-6) na tela de espera, guia rápido de escuta empática para o ouvinte e botão **Ajuda Imediata (188)** com contatos do CVV, SAMU, CAPS e assistência estudantil do IFPI.
- **Painel Visual de Métricas Anônimas & Avaliação Pós-Atendimento**: pergunta *"Esta conversa ajudou?"* sem vínculo com usuário, sessão ou mensagens, além de painel agregado por tema, duração média e alertas acionados.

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

---

## Deploy na Cloudflare (Pages + D1 SQLite)

O projeto inclui suporte nativo para deploy serverless na Cloudflare utilizando **Cloudflare Pages** (URL limpa `https://<projeto>.pages.dev`), **Pages Functions** (`functions/api/[[path]].js`) e **Cloudflare D1** (banco SQLite leve na borda):

- [`wrangler.toml`](wrangler.toml) — configuração do Cloudflare Pages (`pages_build_output_dir`) e binding `DB` (D1)
- [`functions/api/[[path]].js`](functions/api/[[path]].js) — roteador Pages Functions para `/api/*`
- [`cloudflare/worker.js`](cloudflare/worker.js) — API HTTP compatível com o frontend (`Web Crypto AES-256-GCM`, fila no D1, moderação e gravação do resumo anônimo em `session_summaries` ao encerrar)
- [`cloudflare/migrations/0001_init.sql`](cloudflare/migrations/0001_init.sql), [`0002_session_topics.sql`](cloudflare/migrations/0002_session_topics.sql), [`0003_advanced_security.sql`](cloudflare/migrations/0003_advanced_security.sql) e [`0004_ended_by_role.sql`](cloudflare/migrations/0004_ended_by_role.sql) — schema e evolução do D1

### Passo a passo do Deploy

1. Autentique o Wrangler (Node.js 18+):
   ```bash
   npx wrangler login
   ```
2. Crie o banco D1 na Cloudflare (se ainda não criou) e confirme o `database_id` em `wrangler.toml`:
   ```bash
   npx wrangler d1 create apoio-emocional-db
   ```
3. Aplique as migrações do banco SQLite no D1 (local e remoto):
   ```bash
   npx wrangler d1 migrations apply apoio-emocional-db --local
   npx wrangler d1 migrations apply apoio-emocional-db --remote
   ```
4. Crie o projeto no Cloudflare Pages (na primeira vez):
   ```bash
   npx wrangler pages project create apoio-emocional --production-branch main
   ```
   *(Se o nome `apoio-emocional` já estiver em uso globalmente no `.pages.dev`, escolha outro como `apoio-emocional-ifpi` e atualize `name` no `wrangler.toml`.)*
5. Teste localmente com o emulador do Pages + D1 ou faça o deploy direto:
   ```bash
   npx wrangler pages dev
   npx wrangler pages deploy
   ```
6. (Opcional) Para salvar um arquivo `.json` individual por sessão encerrada também na nuvem, crie um bucket R2 (`npx wrangler r2 bucket create apoio-emocional-sessions`) e descomente o bloco `[[r2_buckets]]` no `wrangler.toml`. Sem R2, todos os resumos continuam disponíveis em JSON pelo endpoint `GET /api/sessions/export`.
=======
# Hackathon-Apoio-Emocional-
DESAFIO PRÁTICO DE PROGRAMAÇÃO — HACKATHON Rede Anônima de Apoio Emocional para Estudantes
>>>>>>> 17579f2 (Initial commit)
