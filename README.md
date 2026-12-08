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

- **Validador de IDs:** todo número e UUID num teste precisa ser (a) de uma das **suas** contas (`contas.json`), (b) um **ID de controle** inexistente, ou (c) o **valor original daquele mesmo campo**. O `1` de `page=1` não libera `basket=1`.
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

`configs/example.json` aponta para uma instância local do [Juice Shop](https://github.com/juice-shop/juice-shop) (`docker run -p 3000:3000 bkimminich/juice-shop`). Navegue pelo app com duas contas pelo navegador do Caido, rode o `filter.py` e o `analyst.py --dry-run`, e compare com o meu [writeup do Juice Shop](https://github.com/joaopedrofons/Pentest-Juice-Shop-Writeup).

## Resultados e limitações

- Em uso real, uma rodada típica reduziu **~190 requisições a ~47 endpoints únicos e 5 candidatos** para teste manual.
- **Falsos positivos acontecem.** Num caso real, um endpoint parecia aceitar um canal de outro tenant; a comparação controle × variação mostrou que o servidor ignorava o parâmetro. Por isso o veredito final é sempre humano.
- Modelos pequenos erram categorias com frequência; as regras determinísticas e o `sanity_filter` compensam parte disso.
- O LLM **não substitui** a validação manual nem a leitura do JavaScript do front, que continua sendo a melhor fonte de endpoints.

## Uso responsável

Use só em sistemas que você tem autorização para testar e dentro das regras do programa (escopo, limite de taxa, política sobre ferramentas automatizadas e IA). Muitos programas exigem que todo achado seja validado manualmente antes do report; esta ferramenta foi desenhada para isso.

## Licença

MIT
