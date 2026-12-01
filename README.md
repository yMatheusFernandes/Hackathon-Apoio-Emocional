# Rede Anônima de Apoio Emocional para Estudantes

Plataforma web e CLI de acolhimento emocional anônimo entre pares estudantis, desenvolvida para o desafio **Hackathon — IFPI Campus Piripiri**.

O sistema conecta **Estudantes** (que buscam desabafar) a **Ouvintes** voluntários (que oferecem escuta empática) com **zero coleta de dados pessoais**, **criptografia ponta a ponta (ECDH P-256 + AES-256-GCM)**, **moderação automatizada + protocolo CVV 188**, **descarte integral das mensagens ao encerrar** e suporte completo a execução local (**Python 3.10+ / SQLite / JSON**) ou deploy serverless na **Cloudflare Pages + D1**.

---

## Sumário

- [Privacidade e Segurança por Design](#privacidade-e-segurança-por-design)
- [Funcionalidades Implementadas](#funcionalidades-implementadas)
- [Arquitetura e Fluxo de Dados](#arquitetura-e-fluxo-de-dados)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Como Executar Localmente](#como-executar-localmente)
- [Deploy na Cloudflare (Pages + Functions + D1)](#deploy-na-cloudflare-pages--functions--d1)
- [Referência da API HTTP](#referência-da-api-http)
- [Testes Automatizados](#testes-automatizados)

---

## Privacidade e Segurança por Design

- **Zero PII (Dados Pessoais Identificáveis):** não solicita nome, e-mail, matrícula, telefone ou IP em logs HTTP. Cada participante recebe apenas um identificador efêmero derivado de `UUID4` + `SHA-256` (ex.: `EST-A1B2C3` e `OUV-9F8E7D`).
- **Criptografia Ponta a Ponta Real (E2EE):**
  - No navegador (`https://` ou `localhost`), os participantes geram pares de chaves efêmeros **ECDH P-256** e derivam localmente uma chave compartilhada **AES-256-GCM** (`e2ee-ecdh-p256-aes-gcm`). O servidor e o banco D1/SQLite armazenam apenas texto cifrado opaco, sem nunca ter acesso à chave compartilhada ou ao conteúdo.
  - Em clientes CLI ou API sem suporte a ECDH, há *fallback* transparente para cifra efêmera por sessão (`cryptography.fernet.Fernet` ou `HMAC-SHA256` stdlib localmente; `Web Crypto AES-256-GCM` na Cloudflare), com chave destruída ao encerrar.
- **Descarte Integral + Banco Leve Pós-Sessão:**
  - Ao encerrar a sessão (`end_session`), por denúncia (`/api/report`) ou por expiração automática de inatividade (**TTL de 30 minutos**), todas as mensagens e chaves da sessão são apagadas (com `VACUUM` no SQLite local).
  - Apenas um **resumo estritamente anônimo** (ID hash, início/fim, duração, quantidade de mensagens, tema fixo, se houve alerta CVV e motivo de encerramento — **sem identidades nem texto de mensagens**) é gravado no banco leve (**SQLite** em `data/apoio_emocional.db` ou **Cloudflare D1**) e exportado em **JSON** (`data/sessions/*.json` localmente e `GET /api/sessions/export`).

---

## Funcionalidades Implementadas

### Requisitos Obrigatórios (MVP)
1. **Anonimato e Identificação Temporária** ([`apoio_emocional/identity.py`](apoio_emocional/identity.py))
   - Geração de IDs efêmeros (`EST-*` / `OUV-*`) e validação estrita de categorias fixas de tema (`nao_definido`, `geral`, `estudos`, `ansiedade`, `familia`, `solidao`, `outro`), sem texto livre para evitar vazamento de PII.
2. **Fluxo Completo de Desabafo e Acolhimento** ([`apoio_emocional/web_server.py`](apoio_emocional/web_server.py), [`apoio_emocional/cli.py`](apoio_emocional/cli.py))
   - Interface **Web responsiva** (mobile e desktop) e interface **CLI** interativa no terminal.
   - Pareamento automático em filas FIFO separadas para **Estudante** e **Ouvinte**, com limpeza automática de fila via `navigator.sendBeacon` ao fechar a aba.
3. **Moderação Automatizada e Protocolo de Segurança** ([`apoio_emocional/moderation.py`](apoio_emocional/moderation.py))
   - **Bloqueio de abuso:** normalização de texto (remoção de acentos, *leetspeak*, separadores de evasão como `f.d.p` / `f d p`, repetições exageradas e emojis ofensivos como `🖕`, `💩`, `🤡`) + expressões regulares para impedir envio e armazenamento de palavrões, ofensas e discurso de ódio.
   - **Alerta de risco (CVV 188):** detecção de termos e emojis associados a crise grave ou risco à integridade, exibindo imediatamente o banner obrigatório com contato do **CVV (Centro de Valorização da Vida)** — ligação gratuita 24h pelo **188** e chat em **cvv.org.br**.

### Diferenciais de Experiência, Ética e Engenharia
- **Acolhimento na Tela de Espera:** exercício de **respiração guiada 4-4-6** em `requestAnimationFrame` com contagem regressiva ao vivo e texto adaptado por papel (*Estudante*: alívio de ansiedade; *Ouvinte*: preparação para escuta empática), além de **som ambiente calmo opcional** sintetizado em `Web Audio API` (desligado por padrão, sem arquivos MP3 externos).
- **Guia Rápido de Escuta Empática (Ouvinte):** painel retrátil exclusivo para o ouvinte com boas práticas (*escutar sem julgar*, *não dar diagnósticos*, *orientar CVV 188 em risco*).
- **Botão Fixo "Ajuda Imediata (188)":** modal acessível em qualquer tela com links diretos para **CVV (188 / cvv.org.br)**, **SAMU (192)**, **CAPS (SUS)** e orientação para a **Assistência Estudantil / Psicologia do IFPI Campus Piripiri**.
- **Chat Polido e Seguro:**
  - Trava contra envios duplicados ao pressionar `Enter` rapidamente (`isSendingMessage` + `renderedMessageIds`).
  - Indicador bidirecional e animado (*"está digitando..."*) para ambos os participantes.
  - Horário minimalista `HH:MM` estilo WhatsApp no fuso local.
  - Seletor enxuto com 6 emojis acolhedores pré-aprovados (`💚`, `🫂`, `🤝`, `🌿`, `😔`, `✨`).
  - *Rate limiting* anti-spam (`429 Too Many Requests` acima de 8 mensagens em 10s).
  - Modal gráfico **Sair e Denunciar** (`POST /api/report`) que encerra a conversa, apaga tudo imediatamente e contabiliza alerta anônimo de desconforto.
- **Pós-Atendimento Contextualizado:**
  - Informa claramente **quem encerrou a conversa** (`Você`, `Estudante`, `Ouvinte` ou `Sistema` por inatividade).
  - **Estudante** responde à avaliação anônima *"Esta conversa ajudou?"* sem vínculo com sessão ou mensagens.
  - **Ouvinte** recebe mensagem de agradecimento pela escuta voluntária e lembrete de autocuidado.
- **Painel Visual de Métricas Anônimas:** KPIs agregados (sessões encerradas, % de avaliação positiva, duração média, alertas CVV) e distribuição por tema via `GET /api/stats` e download JSON em `GET /api/sessions/export`.

---

## Arquitetura e Fluxo de Dados

```mermaid
flowchart LR
    B1["Navegador (Estudante)<br/>ECDH P-256 + Moderação + AES-GCM"] <-->|"HTTPS / API JSON"| API["Backend Python (http.server)<br/>ou Cloudflare Pages Functions"]
    B2["Navegador (Ouvinte)<br/>ECDH P-256 + Moderação + AES-GCM"] <-->|"HTTPS / API JSON"| API
    API -->|"Sessão Ativa (cifrado / E2EE opaco)"| DB[("SQLite local / Cloudflare D1")]
    API -->|"Ao Encerrar / Denunciar / Expirar TTL"| PURGE["Apaga mensagens + chaves<br/>Grava resumo anônimo (sem PII)"]
    PURGE --> DB
    PURGE --> JSON["Snapshots JSON<br/>data/sessions/*.json | /api/sessions/export | R2"]
```

---

## Estrutura do Projeto

```text
.
├── main.py                                   # Ponto de entrada principal (Web ou CLI)
├── requirements.txt                          # Dependência opcional (cryptography)
├── wrangler.toml                             # Configuração do Cloudflare Pages + D1
├── apoio_emocional/
│   ├── __init__.py
│   ├── __main__.py                           # Suporte a `python -m apoio_emocional`
│   ├── identity.py                           # IDs efêmeros (uuid + sha256) e temas fixos
│   ├── moderation.py                         # Filtro de abuso/emojis e alerta CVV 188
│   ├── crypto.py                             # Cifra efêmera de fallback por sessão
│   ├── storage.py                            # SQLite efêmero + resumos SQLite/JSON + TTL
│   ├── queue_manager.py                      # Filas FIFO, E2EE, typing, rate limit e denúncia
│   ├── web_server.py                         # Servidor HTTP e API JSON (stdlib)
│   ├── cli.py                                # Interface interativa de terminal (CLI)
│   └── static/
│       └── index.html                        # Interface Web responsiva (E2EE + UI completa)
├── functions/
│   └── api/
│       └── [[path]].js                       # Roteador Cloudflare Pages Functions (/api/*)
├── cloudflare/
│   ├── worker.js                             # Handler de API serverless para D1 + Web Crypto
│   └── migrations/
│       ├── 0001_init.sql                     # Tabelas base (participants, sessions, messages, summaries, feedback)
│       ├── 0002_session_topics.sql           # Coluna de tema anônimo fixo
│       ├── 0003_advanced_security.sql        # Chaves públicas E2EE, TTL, typing, ended_reason e rate_limits
│       └── 0004_ended_by_role.sql            # Papel efêmero que encerrou a sessão (ended_by_role)
└── tests/
    ├── test_identity_and_moderation.py       # Testes de anonimato, abuso, emojis e alerta CVV
    └── test_storage_crypto_and_flow.py       # Testes de cifra, SQLite/JSON, E2EE, TTL, API HTTP e migrações D1
```

---

## Como Executar Localmente

> **Requisito:** **Python 3.10+** (funciona integralmente com a biblioteca padrão; `cryptography` é opcional).

### 1. Interface Web (Recomendado para demonstração com duas abas)
```bash
python main.py
```
Opções úteis:
```bash
python main.py --host 127.0.0.1 --port 8000 --db-path data/apoio_emocional.db --json-dir data/sessions
```
Abra `http://127.0.0.1:8000` em **duas abas ou janelas** (ou dois dispositivos na mesma rede):
- Na primeira aba, escolha o tema opcional e clique em **Estudante (Busco Apoio)**.
- Na segunda aba, clique em **Ouvinte (Ofereço Apoio)**.
- O pareamento e a negociação de chave **ECDH P-256** acontecem automaticamente.

### 2. Interface via Terminal (CLI)
```bash
python main.py --cli
```
Comandos disponíveis durante o atendimento no terminal:
- `/trocar` — alterna entre Estudante e Ouvinte no mesmo terminal para demonstração ao vivo
- `/historico` — exibe mensagens decifradas da sessão ativa
- `/encerrar` — apaga mensagens/chave, grava o resumo anônimo em SQLite + JSON e solicita avaliação

---

## Deploy na Cloudflare (Pages + Functions + D1)

> **Pré-requisito:** **Node.js 18+** e conta gratuita na [Cloudflare](https://dash.cloudflare.com/).

1. **Autenticar no Wrangler:**
   ```bash
   npx wrangler login
   ```
2. **Criar o banco SQLite na borda (D1)** *(se ainda não existir)* e confirmar o `database_id` em [`wrangler.toml`](wrangler.toml):
   ```bash
   npx wrangler d1 create apoio-emocional-db
   ```
3. **Aplicar todas as migrações (`0001` a `0004`)** no D1 local e remoto:
   ```bash
   npx wrangler d1 migrations apply apoio-emocional-db --local
   npx wrangler d1 migrations apply apoio-emocional-db --remote
   ```
4. **Criar o projeto no Cloudflare Pages** *(apenas na primeira vez)*:
   ```bash
   npx wrangler pages project create apoio-emocional --production-branch main
   ```
   *(Se o nome `apoio-emocional` já estiver ocupado em `*.pages.dev`, escolha outro como `apoio-emocional-ifpi` e atualize `name` em `wrangler.toml`.)*
5. **Testar localmente ou publicar em produção:**
   ```bash
   npx wrangler pages dev
   npx wrangler pages deploy
   ```
6. *(Opcional)* Para gravar também um arquivo `.json` individual por sessão em **Cloudflare R2**, crie o bucket (`npx wrangler r2 bucket create apoio-emocional-sessions`) e descomente o bloco `[[r2_buckets]]` em [`wrangler.toml`](wrangler.toml). Sem R2, todos os resumos já ficam salvos no D1 e acessíveis em JSON por `GET /api/sessions/export`.

---

## Referência da API HTTP

| Método | Rota | Descrição |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Status do serviço, filas atuais, resumo de avaliações e estatísticas |
| `GET` | `/api/stats` | Métricas agregadas anônimas (sessões, duração média, alertas CVV, denúncias, temas) |
| `GET` | `/api/sessions/export` | Exporta em JSON os resumos anônimos das sessões encerradas |
| `POST` | `/api/join` | Entra na fila (`role`, `topic` opcional, `public_key` ECDH opcional) e tenta parear |
| `GET` | `/api/status?user_id=...` | Consulta posição na fila, pareamento (inclui `partner_public_key`) ou encerramento |
| `POST` | `/api/leave` | Remove participante da fila de espera antes do pareamento |
| `POST` | `/api/typing` | Atualiza indicador efêmero de digitação (`typing: true/false`) |
| `POST` | `/api/messages` | Envia mensagem (cifrada E2EE ou moderada/cifrada no servidor; limite anti-spam `429`) |
| `GET` | `/api/messages` | Busca novas mensagens após `after_id`, status `partner_typing` e quem encerrou se inativa |
| `POST` | `/api/end` | Encerra a sessão normalmente, apaga mensagens/chaves e grava resumo anônimo |
| `POST` | `/api/report` | Encerra imediatamente por denúncia/desconforto, apaga histórico e contabiliza métrica |
| `POST` | `/api/feedback` | Registra avaliação anônima pós-atendimento do estudante (`helped: true/false`) |

---

## Testes Automatizados

Execute toda a suíte de testes unitários e de integração (anonimato, moderação, emojis, criptografia, persistência SQLite/JSON, E2EE, rate limit, expiração por TTL, API HTTP e validação SQL das 4 migrações D1):

```bash
python -m unittest discover -s tests -v
```
