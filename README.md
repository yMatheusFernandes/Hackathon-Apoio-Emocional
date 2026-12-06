# EntreNós — Rede Anônima de Apoio Emocional para Estudantes

Plataforma em **Python (biblioteca padrão)** onde estudantes conversam de forma
anônima com ouvintes voluntários autorizados. Tudo é temporário: ao encerrar a
conversa as mensagens e as chaves de cifra são apagadas e fica apenas um resumo
estatístico sem dados pessoais.

> **Aviso ético:** é um protótipo acadêmico de apoio entre pares. Não substitui
> atendimento psicológico. Em risco imediato: **CVV 188** (24h, gratuito,
> [cvv.org.br](https://cvv.org.br)) ou **SAMU 192**.

---

## Avalie em 2 minutos

```bash
python main.py            # abre http://127.0.0.1:8000
```

1. Aba 1 → escolha um tema → **Quero desabafar**.
2. Aba 2 (anônima) → **Sou ouvinte** → código `ouvinte2026` → aceite o compromisso.
3. Teste estas frases na aba do estudante:

| Frase | O que acontece |
|---|---|
| `eu quero morrer` | Entregue + alerta CVV 188 para o estudante e guia de acolhimento para o ouvinte |
| `vou morrer de rir` | Entregue normalmente (expressão figurada) |
| `me sinto um inútil` | Entregue + dica de acolhimento (autocrítica, não ofensa) |
| `vc é um lixo` | **Bloqueado** (ofensa dirigida ao outro) |
| `meu zap é 86 99999-1234` | Entregue como `meu zap é [contato removido]` |

4. Clique em **Encerrar e apagar** → avalie anonimamente → abra o painel de
   métricas: sessões ativas = 0, mensagens guardadas = 0.

Sem navegador? `python main.py --cli` roda a demonstração completa no terminal.

---

## Requisitos do hackathon → onde estão no código

| Requisito | Implementação |
|---|---|
| Anonimato com ID temporário | [`identity.py`](apoio_emocional/identity.py): token secreto `secrets.token_urlsafe(32)` **separado** do apelido público `EST-XXXXXX` (uuid4 + SHA-256). O parceiro nunca recebe seu token, então não consegue se passar por você. |
| Chat Estudante/Ouvinte | [`queue_manager.py`](apoio_emocional/queue_manager.py) + [`web_server.py`](apoio_emocional/web_server.py) + [`static/`](apoio_emocional/static) |
| Moderação com regex | [`moderation.py`](apoio_emocional/moderation.py): normalização anti-evasão → mascaramento de dados pessoais → nível de risco → tipo de ofensa |
| Alerta de risco (CVV 188) | `RiskLevel.CRITICO` mostra CVV 188 / cvv.org.br / SAMU 192 ao estudante e um guia de acolhimento ao ouvinte |
| Armazenamento temporário apagado | [`storage.py`](apoio_emocional/storage.py): SQLite `:memory:` com `PRAGMA secure_delete`, mensagens cifradas (Fernet ou fallback stdlib), chave destruída ao encerrar |
| Extra: fila | [`pairing_queue.py`](apoio_emocional/pairing_queue.py): FIFO com prioridade opcional “preciso conversar agora” |
| Extra: criptografia | [`crypto.py`](apoio_emocional/crypto.py) |
| Extra: avaliação anônima | token de avaliação de uso único, sem vínculo com a sessão |

---

## Decisões de projeto

### Por que fila (FIFO) e não pilha (LIFO)?
Numa pilha, quem chegou por último é atendido primeiro: quem espera há mais
tempo pode **nunca** ser atendido em horários cheios (starvation). Em apoio
emocional isso é injusto e perigoso. A fila usa `heapq` com chave
`(urgência, ordem de chegada)`: dentro de cada nível é FIFO, e quem marca
“preciso conversar agora” passa à frente. A prioridade vem **só da declaração
do próprio estudante**, nunca de leitura automática das mensagens. Remover
quem desistiu custa O(1) (remoção preguiçosa + índice).

### Moderação ética (não só bloquear)
- **Pedido de ajuda nunca é bloqueado.** Mesmo com palavrão (“porra, eu quero
  morrer”), o palavrão é mascarado e a mensagem é entregue com o alerta.
- **Direção do insulto:** “você é um lixo” é bloqueado; “me sinto um lixo” é
  autocrítica → entregue com dica de acolhimento.
- **Expressões figuradas** (“morrer de rir”, “a prova me matou”) não disparam alerta.
- **Relato x ataque:** “me chamam de viado na escola” passa; “todo viado devia morrer” é bloqueado.
- **Dados pessoais** (telefone, e-mail, @, CPF, matrícula, “meu nome é…”) são
  mascarados; ouvinte pedindo contato é bloqueado.
- **Anti-evasão:** leetspeak (`1d10t4`), letras repetidas, erros fonéticos (`qero morrer`).

### Moderação mensurável
```bash
python scripts/avaliar_moderacao.py                                       # conjunto de desenvolvimento
python scripts/avaliar_moderacao.py tests/dados/frases_moderacao_holdout.csv  # conjunto separado (não ajustado)
```
Resultado atual no conjunto separado (16 frases sintéticas): bloqueio de
ofensas F1 = 1,00; risco crítico precisão 1,00 / revocação 0,75. O erro
restante (“comprei remédio pra tomar tudo de uma vez”) fica documentado de
propósito: regex tem limites, por isso o ouvinte também recebe orientação e o
CVV está sempre visível.

### Privacidade e segurança
- Nenhum dado pessoal é pedido; o token só vive na memória da aba e viaja no cabeçalho `X-Apoio-Token` (nunca em URL, cookie ou localStorage).
- Cabeçalhos de segurança: CSP sem script inline, `X-Frame-Options`, `Referrer-Policy: no-referrer`, `no-store`.
- Limite de corpo da requisição, de tamanho da mensagem, de mensagens por janela e tamanho máximo da fila.
- Encerramento automático por inatividade (30 min) e por aba fechada (`sendBeacon` + heartbeat de 120 s).
- Botão **Saída rápida** (ou Esc duas vezes): apaga a sessão e abre uma página neutra.
- O arquivo anônimo guarda só: hora arredondada, duração, nº de mensagens, se houve alerta, tema e motivo do encerramento. Teste automático confirma que nem texto nem tokens/apelidos chegam ao disco.
- Ouvintes entram com código de acesso (`APOIO_CODIGO_OUVINTE`, padrão `ouvinte2026`) e aceitam um compromisso de conduta.

### E2EE (criptografia ponta a ponta) — removida nesta versão
A versão anterior cifrava no navegador, o que impedia o servidor de moderar e
de disparar o alerta CVV. Como a moderação é requisito obrigatório, a
moderação agora roda no servidor Python e as mensagens ficam cifradas em
repouso apenas durante a sessão. E2EE com moderação no cliente fica como
evolução futura.

---

## Estrutura

```
main.py                      ponto de entrada
apoio_emocional/
  config.py                  constantes (tempos, limites, código do ouvinte, telefones de ajuda)
  identity.py                papéis, temas, token secreto + apelido público
  privacy_filter.py          mascaramento de dados pessoais
  moderation.py              risco (CVV) e ofensas
  pairing_queue.py           fila FIFO com prioridade
  crypto.py                  cifra da sessão (Fernet ou stdlib)
  storage.py                 sessões ativas em SQLite na memória
  archive.py                 resumo anônimo (SQLite + JSON)
  queue_manager.py           regras do sistema (entrar, parear, enviar, encerrar, limpar)
  web_server.py              API HTTP (http.server) + arquivos estáticos
  cli.py                     demonstração no terminal
  static/                    index.html, app.css, app.js (sem JS inline)
scripts/avaliar_moderacao.py métricas de precisão/revocação/F1
tests/                       testes automatizados + dados sintéticos
cloudflare/, functions/, wrangler.toml   versão Cloudflare (LEGADA, ver abaixo)
```

---

## Como executar

Requer **Python 3.10+**. Nenhuma dependência obrigatória.

```bash
pip install -r requirements.txt    # opcional: usa Fernet (AES + HMAC) em vez do fallback stdlib
python main.py                     # web em http://127.0.0.1:8000
python main.py --port 8080 --host 0.0.0.0
python main.py --cli               # demonstração no terminal (/trocar, /historico, /auditoria, /encerrar)
python main.py --estatisticas      # mostra o resumo anônimo salvo
```

Código do ouvinte personalizado (PowerShell): `$env:APOIO_CODIGO_OUVINTE="meu-codigo"; python main.py`

## Testes

```bash
python -m unittest discover -s tests -v
```

28 testes cobrindo moderação, mascaramento de dados, fila (FIFO, prioridade,
remoção, duplicatas), cifra, apagamento (auditoria zerada), arquivo anônimo
sem texto nem tokens, código do ouvinte, avaliação de uso único, limite de
mensagens, expiração por inatividade/heartbeat e a API HTTP de ponta a ponta.

## API HTTP

O token vai no cabeçalho `X-Apoio-Token`.

| Método | Rota | Uso |
|---|---|---|
| POST | `/api/join` | `{role, topic, urgency, listener_code}` → token, apelido, posição na fila |
| GET | `/api/status` | estado da fila/sessão (também serve de heartbeat) |
| POST | `/api/messages` | `{text}` → resultado da moderação |
| GET | `/api/messages?after_id=N` | novas mensagens, digitando, alerta de risco |
| POST | `/api/typing` | `{typing: true/false}` |
| POST | `/api/end` / `/api/report` | encerra (ou denuncia e encerra) e apaga tudo |
| POST | `/api/leave` | sair da fila / aba fechada |
| POST | `/api/feedback` | `{feedback_token, helped}` (uso único) |
| GET | `/api/health`, `/api/audit`, `/api/sessions/export` | métricas anônimas e auditoria |

## Versão Cloudflare (legada)

`cloudflare/worker.js`, `functions/` e `wrangler.toml` são da versão anterior
(Pages + Functions + D1) e **não foram sincronizados** com as mudanças da v2
(token separado do apelido, nova moderação, fila com prioridade). A versão
oficial para avaliação é a Python. Para publicar a v2 na nuvem, o caminho mais
simples é rodar `python main.py --host 0.0.0.0` num serviço que execute Python.

## O que mudou na v2 (para quem vai continuar o projeto)

- Token secreto separado do apelido; o parceiro nunca recebe o token.
- Moderação reescrita: níveis de risco, direção do insulto, expressões figuradas, mascaramento de dados pessoais, métricas.
- Fila `heapq` FIFO com prioridade declarada; sem pilha.
- Armazenamento dividido em `storage.py` (sessão ativa) e `archive.py` (resumo anônimo).
- Encerramento por inatividade, por aba fechada e retenção curta das informações de fim.
- Frontend separado em HTML/CSS/JS, sem JS inline (CSP), acessível (foco, `aria-live`, movimento reduzido), botão Sair rápido, código e compromisso do ouvinte.
- Testes reescritos para a nova API.
