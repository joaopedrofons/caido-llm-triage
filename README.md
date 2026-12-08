# caido-llm-triage

Pipeline de **triagem de tráfego HTTP com LLM local** para testes de controle de acesso (IDOR/BAC), com o **humano no controle** de cada requisição.

O histórico de um proxy tem milhares de requisições, e revisar uma por uma toma tempo. Este projeto lê o histórico do [Caido](https://caido.io) via MCP, usa um LLM rodando localmente (Ollama) junto com regras determinísticas para apontar candidatos a vulnerabilidade, e então ajuda a planejar testes de **baseline → controle → variação** entre duas contas próprias.

> **Não é um scanner.** Nenhuma requisição é enviada ao alvo sem aprovação manual, e as travas de segurança ficam no código: não dependem de o modelo "obedecer".

Nasceu do meu uso em programas autorizados de bug bounty/VDP. Este repositório contém só a ferramenta, sem dados, IDs ou achados de nenhum programa.

## Arquitetura

```mermaid
flowchart LR
    A[Caido<br/>histórico HTTP] -->|caido-mcp-server<br/>read-only, cookies mascarados| B[filter.py]
    B -->|LLM local + regex| C[(interessantes.txt)]
    C --> D[analyst.py<br/>planeja controle + variação]
    D --> E{validador}
    E -->|recusado| D
    E -->|ok| F[[Humano aprova: s/n]]
    F --> G[ratelimit.py<br/>log + espera]
    G -->|caido_edit_request| A
    G --> H[(para_claude.txt<br/>testados.txt)]
    C --> I[chat.py<br/>agente com ferramentas]
    I --> E
    H --> J[Revisão humana / Claude → report]
```

| Estágio | Script | O que faz | Toca o alvo? |
|---|---|---|---|
| 1. Triagem | `triage/filter.py` | Exporta o histórico do Caido, mascara credenciais, agrupa endpoints repetidos e classifica em `NOAUTH, IDOR, BAC, SSRF, AUTH, MASS, TOKEN, LOGICA, INFO, RATE` (LLM ∪ regras) | **Não** |
| 2. Analista | `triage/analyst.py` | O LLM monta 2 testes (controle e variação); o validador filtra; você aprova cada envio; heurística + LLM dão o veredito | Só com seu "s" |
| 3. Chat | `triage/chat.py` | Agente conversacional com ferramentas (ler triagem, buscar no histórico, enviar teste) que usa o mesmo validador | Só com seu "s" |
| Apoio | `ratelimit.py`, `scripts/` | Limite de taxa com log de conformidade, checagem do log, pastas de evidência | — |

## Salvaguardas

Escrevi estas travas porque um LLM inventa IDs, e um ID inventado pode ser de um usuário real.

- **Validador de IDs:** todo número e UUID num teste precisa ser (a) um ID de uma das **suas** contas **do mesmo tipo do campo** (`contas.json`), (b) um **ID de controle** inexistente, ou (c) o **valor original daquele mesmo campo**. O `1` de `page=1` não libera `basket=1`, e o seu `user_id` 27 não libera `/products/27`, que pode ser de outra pessoa. Num número do path, o tipo vem do segmento anterior (`/basket/6` → `basket`).
- **Mesmo método, mesmo host, path sob o prefixo da API** (`api_prefix` da config; quanto mais específico, mais forte a trava). Mudar método, usar URL absoluta ou injetar CRLF é recusado.
- **Escrita bloqueada por padrão:** POST/PUT/PATCH/DELETE exigem `--escrita` **e** digitar `sim`.
- **Aprovação por requisição:** não existe modo automático; sem terminal interativo, o script encerra na primeira pergunta em vez de enviar.
- **Limite de taxa + trilha de auditoria:** `log_req()` grava cada envio antes de ele sair; `check_ratelimit.sh` prova que nenhum segundo passou do limite.
- **O modelo nunca vê credenciais:** o MCP roda com headers sensíveis mascarados e escopo forçado, e o script mascara de novo: Cookie, Authorization, JWT e campos de senha/token/segredo no corpo do request (JSON e form), na query e no corpo da resposta. Um teste cujo corpo traga um valor mascarado é recusado, para nunca enviar `[REDACTED]` no lugar da senha real.
- **Desconfiança do próprio veredito:** se a heurística diz BLOQUEADO e o LLM diz VULNERÁVEL, o resultado vira INCONCLUSIVO e vai para revisão humana.

Essas regras têm testes em `tests/test_safety.py`.

## Instalação

Requisitos: Python 3.10+ (só biblioteca padrão), [Caido](https://caido.io), `caido-mcp-server` autenticado (`caido-mcp-server login`) e [Ollama](https://ollama.com) com um modelo de instrução. Usei variantes do Gemma de 12B e o Llama 3.1 8B (funciona, com mais falsos positivos); o `gemma3:12b` da config de exemplo é só uma sugestão. Se o modelo não suportar `think`, o analista tenta de novo sem.

```bash
git clone https://github.com/joaopedrofons/caido-llm-triage && cd caido-llm-triage
cp configs/example.json configs/meu-alvo.json          # edite escopo, prefixo, modelo
python3 -m unittest discover -s tests -v                # não precisa de Caido/Ollama
```

## Uso

```bash
C=configs/meu-alvo.json

# 1) triagem (só leitura)
python3 triage/filter.py --config $C --limit 10 --debug   # teste rápido
python3 triage/filter.py --config $C --cats IDOR,BAC

# 2) analista: primeiro só os planos, depois com envio aprovado um a um
python3 triage/analyst.py --config $C --dry-run
python3 triage/analyst.py --config $C --cats IDOR --limit 5

# 3) chat
python3 triage/chat.py --config $C

# conformidade e evidência
# (runs/juice-shop = o "workdir" da config de exemplo; MAX_RPS deve bater com max_rps)
MAX_RPS=5 scripts/check_ratelimit.sh runs/juice-shop/rate_limit.log
scripts/new_evidence.sh runs/juice-shop nome_do_teste
```

Para apps multi-tenant, defina `tenant_header` (ex.: `"X-Tenant-Id"`) na config: o analista passa a testar troca de tenant, e o validador só aceita tenants das suas contas.

### Demo: OWASP Juice Shop

Instância local do [Juice Shop](https://github.com/juice-shop/juice-shop) em Docker. Naveguei pelo navegador do Caido criando duas contas de laboratório (`atacante` e `vitima`); depois rodei a triagem e o analista em `--dry-run`. Saída real, sem edição:

**1. Triagem**: 184 requisições → 16 endpoints únicos → 15 candidatos. Entre eles estão vulnerabilidades conhecidas do Juice Shop: mass assignment em `POST /api/Users/`, IDOR em `/rest/basket/{id}` e `/api/BasketItems/`, e endpoints de configuração acessíveis sem login.

```text
[+] 16 endpoints únicos após dedup
[1/16] NOAUTH                 GET localhost:3001/api/Challenges/
[2/16] NOAUTH                 GET localhost:3001/rest/languages
[3/16] NOAUTH,INFO            GET localhost:3001/rest/admin/application-configuration
[4/16] NOAUTH,INFO            GET localhost:3001/rest/admin/application-version
[5/16] NOAUTH,LOGICA          GET localhost:3001/api/Quantitys/
[6/16] NOAUTH,LOGICA          GET localhost:3001/rest/products/search
[7/16] AUTH                   GET localhost:3001/rest/user/whoami
[8/16] IDOR,INFO              GET localhost:3001/rest/products/1/reviews
[9/16] AUTH,TOKEN,RATE        POST localhost:3001/rest/user/login
[10/16] RATE                   GET localhost:3001/api/SecurityQuestions/
[11/16] AUTH,MASS,TOKEN,INFO   POST localhost:3001/api/Users/
[12/16] IDOR,MASS,RATE         POST localhost:3001/api/SecurityAnswers/
[13/16] IDOR,INFO              GET localhost:3001/rest/basket/6
[14/16] NENHUMA                GET localhost:3001/rest/basket/NaN
[15/16] IDOR,MASS              POST localhost:3001/api/BasketItems/
[16/16] IDOR,LOGICA            GET localhost:3001/api/Products/6
[+] 15 de 16 com categoria -> /home/rtuser/projects/caido-llm-triage/runs/juice-shop/interessantes.txt
[+] por categoria: NOAUTH=6  IDOR=5  BAC=0  SSRF=0  AUTH=3  MASS=3  TOKEN=2  LOGICA=3  INFO=5  RATE=3
```

**2. Analista (`--dry-run --cats IDOR --limit 3`)**: o modelo propõe controle e variação, e o validador corta o que é inseguro. Repare em dois pontos: no item 1 o modelo tentou usar o ID de usuário da vítima (27) como ID de *produto*, e o validador recusou; no item 2, as escritas foram bloqueadas porque o `--escrita` não estava ligado.

```text
[+] 3 endpoints na fila (de 15 blocos; 0 já testados)

===== [1/3] GET localhost:3001/rest/products/{n}/reviews  cat=IDOR,INFO  caido_id=4003
    plano em 92s: IDOR (Insecure Direct Object Reference) no ID do produto ou recurso associado, permitindo que um usuário acesse dados de outros contextos.
    [RECUSADO pelo validador] variacao: products=27: não é ID de controle, nem um ID seu desse tipo em contas.json, nem o valor original desse campo (possível dado de terceiro)
------------------------------------------------------------------------------
[controle] GET localhost:3001/rest/products/999999999/reviews
    base: caido_id 4003 (cookies/auth da request original)

===== [2/3] POST localhost:3001/api/SecurityAnswers/  cat=IDOR,MASS,RATE  caido_id=4046
    plano em 89s: IDOR no campo UserId: O sistema aceita a atualização/criação de respostas de segurança para o ID de usuário da vítima (27) enquanto o atacante (25) está autenticado.
    [RECUSADO pelo validador] controle: POST é escrita; rode com --escrita se quiser testar
    [RECUSADO pelo validador] variacao: POST é escrita; rode com --escrita se quiser testar

===== [3/3] GET localhost:3001/rest/basket/{n}  cat=IDOR,INFO  caido_id=4166
    plano em 93s: IDOR (Insecure Direct Object Reference) no recurso basket_id, permitindo que o usuário 27 acesse o cesto do usuário 25.
------------------------------------------------------------------------------
[controle] GET localhost:3001/rest/basket/999999999
    base: caido_id 4166 (cookies/auth da request original)
------------------------------------------------------------------------------
[variacao] GET localhost:3001/rest/basket/6
    base: caido_id 4166 (cookies/auth da request original)
```

Para reproduzir: `docker run -p 3001:3000 bkimminich/juice-shop`, copie `configs/example.json` (ajuste porta e modelo) e `configs/contas.example.json` (IDs das suas contas de lab) e rode os comandos da seção **Uso**. O passo a passo manual de cada vulnerabilidade está no meu [writeup do Juice Shop](https://github.com/joaopedrofons/Pentest-Juice-Shop-Writeup).

## Resultados e limitações

- Em uso real, uma rodada típica reduziu **~190 requisições a ~47 endpoints únicos e 5 candidatos** para teste manual.
- **Falsos positivos acontecem.** Num caso real, um endpoint parecia aceitar um canal de outro tenant; a comparação controle × variação mostrou que o servidor ignorava o parâmetro. Por isso o veredito final é sempre humano.
- Modelos pequenos erram categorias com frequência (ex.: `/rest/products/1/reviews` como IDOR); as regras determinísticas e o `sanity_filter` compensam parte disso, e o resto fica para o humano.
- Com raciocínio (`think`) ligado, um modelo de 12B leva cerca de 90 s por plano numa GPU de 12 GB. A triagem, sem raciocínio, é bem mais rápida.
- O LLM **não substitui** a validação manual nem a leitura do JavaScript do front, que continua sendo a melhor fonte de endpoints.

## Uso responsável

Use só em sistemas que você tem autorização para testar e dentro das regras do programa (escopo, limite de taxa, política sobre ferramentas automatizadas e IA). Muitos programas exigem que todo achado seja validado manualmente antes do report; esta ferramenta foi desenhada para isso.

## Licença

MIT
