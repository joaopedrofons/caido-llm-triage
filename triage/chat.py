#!/usr/bin/env python3
"""
Estágio 3 — agente de chat: LLM local (Ollama) com ferramentas ligadas ao Caido, "estilo Claude Code".

  $ python3 triage/chat.py --config configs/meu-alvo.json
  você> analise os 5 primeiros IDOR do interessantes.txt e teste o melhor

O modelo conversa em português e pode usar ferramentas:
  ler_interessantes / ler_para_claude / ler_contas / ler_testados   (arquivos locais)
  buscar_historico (HTTPQL) / ler_request (caido_id)                (Caido, só leitura)
  enviar_teste  → passa pelo MESMO validador do analyst.py, mostra a request e
                  SÓ ENVIA SE VOCÊ DIGITAR "s"; registra no ratelimit.py antes; ≥1 s entre envios
  salvar_nota   → notas na sessão

Tudo (suas mensagens, ferramentas usadas, requests enviadas e respostas) vai para
  <workdir>/sessoes/chat_AAAA-MM-DD_HHMM.md   ← é esse arquivo que vai para a revisão (humano/Claude).

Comandos no chat: /sair  /arquivo (mostra o caminho do log)  /limpar (zera o contexto)
Opções: --think (raciocínio do modelo, mais lento)  --session N (replay session do Caido)  --escrita
"""
import argparse, json, os, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import CFG                                                                             # noqa: E402
from filter import (MCP, MODEL, BASE, TENANT_HDR, OUT as INTERESSANTES, as_list, compact_response,  # noqa: E402
                    first, parse_request, raw_http, mask_request, group_of)
import analyst as ga                                                                                 # noqa: E402

CHAT_URL = CFG["ollama_url"] + "/api/chat"
SESSOES = os.path.join(BASE, "sessoes")

SYSTEM = """Você é um assistente de pentest trabalhando com um pesquisador num teste AUTORIZADO: {programa}.
{escopo}
Responda sempre em português, curto e direto.

O pesquisador tem DUAS contas próprias (ver ler_contas). Regras que você DEVE seguir:
- Só use IDs das contas do pesquisador ou os IDs de controle de ler_contas. Nunca IDs de terceiros nem chutes (1, 2, 100...).
- Método de teste: baseline (request original) → controle (ID inexistente) → variação (ID/tenant da outra conta).
- Para enviar qualquer coisa use enviar_teste; o pesquisador aprova cada envio. Um envio por vez.
- Não faça varredura nem muitas requests: escolha os testes com mais chance e explique o porquê.
- Antes de afirmar vulnerabilidade, compare variação × controle. Se a variação dá o mesmo erro do controle → bloqueado.
- Consulte ler_testados para não repetir o que já foi fechado.
- Ao concluir um teste, use salvar_nota com: endpoint, ids/requests do Caido, resultado e veredito.""".format(
    programa=CFG["program"], escopo=CFG["scope_note"])

TOOLS = [
    {"type": "function", "function": {
        "name": "ler_interessantes", "description": "Lista blocos do interessantes.txt (triagem do histórico do Caido).",
        "parameters": {"type": "object", "properties": {
            "categoria": {"type": "string", "description": "NOAUTH, IDOR, BAC, SSRF, AUTH, MASS, TOKEN, LOGICA, INFO ou RATE (opcional)"},
            "caido_id": {"type": "string", "description": "mostrar só este bloco, completo (opcional)"},
            "inicio": {"type": "integer", "description": "índice inicial (padrão 0)"},
            "quantidade": {"type": "integer", "description": "quantos (padrão 10, máx 20)"}}}}},
    {"type": "function", "function": {
        "name": "ler_para_claude", "description": "Resultados do analyst.py que não deram BLOQUEADO.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "ler_contas", "description": "IDs das duas contas do pesquisador e controles permitidos.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "ler_testados", "description": "Endpoints já testados e o veredito.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "buscar_historico", "description": "Busca requests no histórico do Caido (só leitura) com HTTPQL.",
        "parameters": {"type": "object", "required": ["httpql"], "properties": {
            "httpql": {"type": "string", "description": 'ex: req.path.cont:"/api/users" and req.method.eq:"GET"'},
            "limite": {"type": "integer", "description": "padrão 15, máx 30"}}}}},
    {"type": "function", "function": {
        "name": "ler_request", "description": "Request e resposta completas de um caido_id (credenciais mascaradas).",
        "parameters": {"type": "object", "required": ["caido_id"], "properties": {"caido_id": {"type": "string"}}}}},
    {"type": "function", "function": {
        "name": "enviar_teste",
        "description": "Reenvia a request caido_id pelo Caido com modificações. O pesquisador aprova antes. "
                       "Mantém método, host e cookies da original.",
        "parameters": {"type": "object", "required": ["caido_id", "path", "motivo"], "properties": {
            "caido_id": {"type": "string", "description": "request base (define cookies/conta)"},
            "path": {"type": "string", "description": "path completo com query, começando com " + CFG["api_prefix"]},
            "body": {"type": "string", "description": "corpo novo (omitir para manter o original)"},
            "nome": {"type": "string", "description": "baseline, controle ou variacao"},
            "motivo": {"type": "string", "description": "o que este envio testa"}}}}},
    {"type": "function", "function": {
        "name": "salvar_nota", "description": "Grava uma nota/conclusão no log da sessão.",
        "parameters": {"type": "object", "required": ["texto"], "properties": {"texto": {"type": "string"}}}}},
]


if TENANT_HDR:          # troca de tenant só existe se a config definir o header
    next(t for t in TOOLS if t["function"]["name"] == "enviar_teste")["function"]["parameters"]["properties"]["tenant"] = {
        "type": "string", "description": f"novo valor de {TENANT_HDR} (omitir para manter)"}


class Agent:
    def __init__(self, args):
        self.args = args
        self.mcp = None
        os.makedirs(SESSOES, exist_ok=True)
        self.log_path = os.path.join(SESSOES, time.strftime("chat_%Y-%m-%d_%H%M.md"))
        self.contas, self.allowed, self.groups = ga.load_contas()
        self.messages = [{"role": "system", "content": SYSTEM}]
        self.log(f"# Sessão de chat — {time.strftime('%F %T')}\nmodelo: {MODEL}\n")

    # ---------- log
    def log(self, txt):
        with open(self.log_path, "a") as f:
            f.write(txt + "\n")

    # ---------- Caido
    def caido(self):
        if self.mcp is None:
            self.mcp = MCP(toolsets="history,replay", read_only=False)
        return self.mcp

    def fetch(self, caido_id):
        res = self.caido().call("caido_get_request", {
            "ids": [str(caido_id)], "include": ["requestHeaders", "requestBody", "responseHeaders", "responseBody"],
            "bodyLimit": 3000})
        items = as_list(res, "requests", "items", "results") or ([res] if isinstance(res, dict) and res.get("id") else [])
        if not items:
            return None
        r = items[0]
        req_raw, resp_raw = raw_http(r.get("request")), raw_http(r.get("response"))
        p = parse_request(req_raw)
        return {"caido_id": str(caido_id), "method": p["method"], "host": p["host"],
                "path": p["path"] + ("?" + p["query"] if p["query"] else ""),
                "body": req_raw.replace("\r\n", "\n").partition("\n\n")[2].strip(),
                "request": mask_request(req_raw)[:4000], "response": compact_response(resp_raw, 2500),
                "group": None if group_of(req_raw) == "-" else group_of(req_raw)}

    # ---------- ferramentas
    def t_ler_interessantes(self, categoria=None, caido_id=None, inicio=0, quantidade=10):
        blocks = ga.load_blocks(INTERESSANTES)
        if caido_id:
            b = next((b for b in blocks if b["caido_id"] == str(caido_id)), None)
            return (b["request"] + "\n----- resposta -----\n" + b["response"])[:5000] if b else "não encontrado"
        if categoria:
            blocks = [b for b in blocks if categoria.upper() in b["cats"]]
        quantidade = max(1, min(int(quantidade or 10), 20))
        sel = blocks[int(inicio or 0):int(inicio or 0) + quantidade]
        linhas = [f"caido_id={b['caido_id']} status={b['status']} grp={b['group']} cat={','.join(b['cats'])} "
                  f"{b['method']} {b['target']}" for b in sel]
        return f"{len(blocks)} blocos no total; mostrando {len(sel)}:\n" + "\n".join(linhas)

    def t_ler_para_claude(self):
        return open(ga.PARA_CLAUDE).read()[-6000:] if os.path.exists(ga.PARA_CLAUDE) else "(vazio)"

    def t_ler_contas(self):
        return json.dumps(self.contas, ensure_ascii=False, indent=1)

    def t_ler_testados(self):
        return open(ga.TESTADOS).read()[-4000:] if os.path.exists(ga.TESTADOS) else "(vazio)"

    def t_buscar_historico(self, httpql, limite=15):
        res = self.caido().call("caido_list_requests", {"httpql": httpql, "limit": max(1, min(int(limite or 15), 30)),
                                                        "order": "desc"})
        page = as_list(res, "requests", "items", "results")
        out = []
        for r in page:
            alvo = first(r, "url") or f"{first(r, 'host', default='')}{first(r, 'path', default='')}"
            out.append(f"caido_id={first(r, 'id')} {first(r, 'method', default='')} {alvo} "
                       f"status={first(r, 'statusCode', 'status', default='?')}")
        return "\n".join(out) or "nenhum resultado"

    def t_ler_request(self, caido_id):
        b = self.fetch(caido_id)
        return f"{b['request']}\n----- resposta -----\n{b['response']}" if b else "não encontrado"

    def t_enviar_teste(self, caido_id, path, motivo, body=None, tenant=None, nome="teste"):
        b = self.fetch(caido_id)
        if not b or not b["method"]:
            return "caido_id não encontrado"
        test = {"nome": nome or "teste", "method": b["method"], "path": path, "body": body or None,
                "tenant": tenant or None}
        motivo_recusa = ga.validate(test, b, self.allowed, self.groups, self.args.escrita)
        if motivo_recusa:
            self.log(f"\n**[validador recusou]** {nome} {b['method']} {path} — {motivo_recusa}\n")
            return f"RECUSADO pelo validador: {motivo_recusa}. Corrija e tente de novo (só IDs de ler_contas)."
        print(f"\n\033[33m[llm quer enviar] {motivo}\033[0m")
        ga.show(b, test)
        r = ga.ask("    enviar? [s = sim / n = não] ")
        if r != "s":
            self.log(f"\n**[você recusou]** {nome} {b['method']} {path} — {motivo}\n")
            return "O pesquisador NÃO aprovou este envio. Pergunte o que ele prefere."
        if b["method"] in ga.WRITE_METHODS and ga.ask("    É ESCRITA. Digite 'sim' para confirmar: ") != "sim":
            return "Envio de escrita não confirmado."
        res = ga.send(self.caido(), b, test, self.args.session)
        resumo = res.get("erro") or res.get("resposta", "")
        print(f"    → status {res.get('status')} req {res.get('request_id')}")
        self.log(f"\n### Envio: {nome} — {motivo}\n- base caido_id {caido_id} ({b['group']})\n"
                 f"- `{b['method']} {path}`" + (f" {TENANT_HDR}={tenant}" if tenant else "")
                 + (f"\n- body: `{body[:500]}`" if body else "")
                 + f"\n- resultado: status {res.get('status')}, request Caido {res.get('request_id')}\n"
                 f"```\n{resumo[:2000]}\n```\n")
        return f"status {res.get('status')} (request Caido {res.get('request_id')})\n{resumo[:3000]}"

    def t_salvar_nota(self, texto):
        self.log(f"\n> **Nota do modelo:** {texto}\n")
        return "nota salva"

    # ---------- loop
    def chat(self):
        payload = {"model": MODEL, "messages": self.messages, "tools": TOOLS, "stream": False,
                   "think": self.args.think, "options": {"temperature": 0.3, "num_ctx": 32768}}
        req = urllib.request.Request(CHAT_URL, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=900) as r:
            return json.loads(r.read())["message"]

    def turn(self, user_text):
        self.messages.append({"role": "user", "content": user_text})
        self.log(f"\n## Você\n{user_text}\n")
        for _ in range(12):                                   # máx. 12 passos de ferramenta por mensagem
            print("\033[2m  (llm pensando...)\033[0m", end="\r")
            msg = self.chat()
            self.messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")})
            calls = msg.get("tool_calls") or []
            if not calls:
                print(" " * 30, end="\r")
                print(f"\n\033[36mllm>\033[0m {msg.get('content', '').strip()}\n")
                self.log(f"\n## Modelo\n{msg.get('content', '').strip()}\n")
                return
            for c in calls:
                fn = c["function"]["name"]
                a = c["function"].get("arguments") or {}
                if isinstance(a, str):
                    a = json.loads(a or "{}")
                print(f"\033[2m  · {fn}({json.dumps(a, ensure_ascii=False)[:150]})\033[0m")
                self.log(f"- ferramenta `{fn}` {json.dumps(a, ensure_ascii=False)[:300]}")
                try:
                    out = getattr(self, "t_" + fn)(**a)
                except AttributeError:
                    out = f"ferramenta {fn} não existe"
                except SystemExit as e:                       # MCP.call usa sys.exit em erro
                    out = f"erro: {e}"
                except Exception as e:
                    out = f"erro: {type(e).__name__}: {e}"
                self.messages.append({"role": "tool", "tool_name": fn, "content": str(out)[:8000]})
        print("\n[!] muitos passos seguidos; mande outra mensagem para continuar.\n")

    def run(self):
        print(f"LLM + Caido — {MODEL}\nlog: {self.log_path}\n/sair para encerrar\n")
        try:
            while True:
                try:
                    txt = input("\033[32mvocê>\033[0m ").strip()
                except EOFError:
                    break
                if not txt:
                    continue
                if txt in ("/sair", "/exit", "/q"):
                    break
                if txt == "/arquivo":
                    print(self.log_path); continue
                if txt == "/limpar":
                    self.messages = self.messages[:1]; print("contexto zerado"); continue
                try:
                    self.turn(txt)
                except KeyboardInterrupt:
                    print("\n[interrompido]")
                except Exception as e:
                    print(f"\n[!] erro: {e}")
        except KeyboardInterrupt:
            pass
        finally:
            if self.mcp:
                self.mcp.close()
            print(f"\nlog da sessão: {self.log_path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--think", action="store_true", help="liga o raciocínio do modelo (mais lento, às vezes melhor)")
    ap.add_argument("--session", default=os.environ.get("CAIDO_REPLAY_SESSION", "1"))
    ap.add_argument("--escrita", action="store_true", help="permite POST/PUT/PATCH/DELETE (com confirmação extra)")
    Agent(ap.parse_args()).run()
