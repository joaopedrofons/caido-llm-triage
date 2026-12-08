#!/usr/bin/env python3
"""
Estágio 2 — analista: o LLM local (Ollama) planeja testes de controle de acesso sobre o interessantes.txt.

  interessantes.txt ──► LLM monta o plano (controle + variação) ──► validador de segurança
        ──► VOCÊ aprova cada request ("s") ──► ratelimit.py ──► Caido Replay (caido_edit_request)
        ──► heurística + LLM dão o veredito ──► para_claude.txt (só o que não foi BLOQUEADO)

Garantias (travas de segurança, não dependem do modelo obedecer):
  * nenhuma request sai sem você digitar "s" no terminal (não existe modo automático);
  * só o método original; host fixo (o do request original); path sempre sob api_prefix da config;
  * escrita (POST/PUT/PATCH/DELETE) só com --escrita E confirmação extra "sim";
  * todo número (qualquer tamanho) tem que estar em contas.json, no request original ou em "controles"
    → o modelo não consegue inventar ID de terceiro;
  * header de tenant (se configurado) só pode ser um tenant seu (contas.json) ou um controle;
  * log_req() antes de cada envio (rate_limit.log) + mínimo de 1 s entre envios;
  * o caido-mcp-server roda com escopo forçado e cookies mascarados (o modelo nunca vê Cookie/JWT);
  * a autenticação é a da request original no Caido (caido_edit_request preserva cookies).

Uso (em um terminal seu, é interativo):
  python3 triage/analyst.py --config C.json --dry-run              # só gera os planos, não envia nada
  python3 triage/analyst.py --config C.json --cats IDOR --limit 5  # planeja e pergunta request por request
  python3 triage/analyst.py --config C.json --session 3 --escrita  # replay session 3, permite escrita
Saídas (no workdir): planos.jsonl, analise.jsonl, para_claude.txt, testados.txt
"""
import argparse, json, os, re, sys, time, urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ratelimit import log_req                                     # noqa: E402
from config import CFG                                            # noqa: E402
from filter import (MCP, OLLAMA_URL, MODEL, BASE, TENANT_HDR, OUT as INTERESSANTES,  # noqa: E402
                    CATEGORIES, compact_response, first, post_json, raw_http, redact, group_of)

CONTAS = os.path.join(BASE, "contas.json")
PLANOS = os.path.join(BASE, "planos.jsonl")
ANALISE = os.path.join(BASE, "analise.jsonl")
API_PREFIX = CFG["api_prefix"]
PARA_CLAUDE = os.path.join(BASE, "para_claude.txt")
TESTADOS = os.path.join(BASE, "testados.txt")
MIN_GAP = 1.0                      # segundos entre envios (bem abaixo de 5 req/s)
CONTROLES = set()                  # preenchido por load_contas()
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

HEADER_RX = re.compile(r"^===== caido_id=(\S+) status=(\S+) grp=(\S+) cat=(\S+) \[llm=(\S*) regra=(\S*)\] (\S+) (\S+)")
NUM_RX = re.compile(r"(?<![\w.])\d+(?![\w.])")
UUID_RX = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


# ---------------------------------------------------------------- entrada
def load_blocks(path):
    blocks, cur = [], None
    with open(path) as f:
        for line in f:
            m = HEADER_RX.match(line)
            if m:
                cur = {"caido_id": m.group(1), "status": m.group(2), "cats": m.group(4).split(","),
                       "method": m.group(7), "target": m.group(8), "text": ""}
                blocks.append(cur)
            elif cur is not None:
                cur["text"] += line
    for b in blocks:
        req, _, resp = b["text"].partition("----- response (trecho) -----\n")
        b["request"], b["response"] = req.rstrip(), resp.strip()
        first_line = req.split("\n", 1)[0].split(" ")
        b["path"] = first_line[1] if len(first_line) > 1 else ""
        b["body"] = req.replace("\r\n", "\n").partition("\n\n")[2].strip()
        g = group_of(req)
        b["group"] = None if g == "-" else g
        b["host"] = b["target"].split("/", 1)[0]
    return blocks


def endpoint_key(b):
    p = UUID_RX.sub("{uuid}", b["path"].split("?", 1)[0])
    p = re.sub(r"/\d+(?=/|$)", "/{n}", p)
    return f'{b["method"]} {b["host"]}{p}'


def load_testados():
    if not os.path.exists(TESTADOS):
        return set()
    with open(TESTADOS) as f:
        return {ln.split("\t", 1)[0].strip() for ln in f if ln.strip() and not ln.startswith("#")}


# ---------------------------------------------------------------- contas / validação
def kind(name):
    """Tipo de um campo/segmento: 'basket_id', 'BasketId', 'baskets' e o segmento '/basket/' viram 'basket'."""
    k = re.sub(r"[^a-z0-9]", "", str(name).lower())
    k = re.sub(r"ids?$", "", k)
    return k[:-1] if k.endswith("s") and len(k) > 3 else k


def load_contas():
    """Devolve (contas, permitidos por tipo, tenants). Um ID das suas contas só vale no campo do MESMO tipo:
    o user_id 27 não libera /products/27 nem /baskets/27, que podem ser de terceiros."""
    if not os.path.exists(CONTAS):
        sys.exit(f"[!] {CONTAS} não existe. Copie configs/contas.example.json para lá e preencha com os IDs "
                 "das SUAS duas contas de teste.")
    with open(CONTAS) as f:
        c = json.load(f)
    CONTROLES.clear(); CONTROLES.update(str(x) for x in c.get("controles", []))
    allowed, groups = {}, set()
    for conta in c["contas"].values():
        gs = {str(g) for g in conta.get("groups", [])}
        groups |= gs
        allowed.setdefault("user", set()).add(str(conta.get("user_id")))
        allowed.setdefault("group", set()).update(gs)
        for tipo, vals in conta.get("ids", {}).items():
            allowed.setdefault(kind(tipo), set()).update(str(v) for v in vals)
    return c, allowed, groups


def allowed_for(key, allowed):
    """IDs das suas contas aceitos neste campo (casamento por sufixo: filter_repo_id → repo)."""
    k = kind(key)
    if not k:
        return set()
    return set().union(*[v for t, v in allowed.items() if t and (k == t or k.endswith(t))])


def owner_of(group, contas):
    for nome, conta in contas["contas"].items():
        if group and str(group) in {str(g) for g in conta.get("groups", [])}:
            return nome
    return None


def keyed_numbers(path, body):
    """Pares (campo, número). Query/form 'k=v', JSON '"k": v' e, no path, o segmento anterior ('/basket/6'
    → ('basket', '6')). Assim o validador compara campo a campo: o '1' de page=1 não libera basket=1."""
    out = set()
    p, _, q = path.partition("?")
    prev = ""
    for seg in p.split("/"):                    # número no path herda o nome do segmento anterior
        nums = NUM_RX.findall(seg)
        out |= {(prev or "?", n) for n in nums}
        if seg and not nums:
            prev = seg
    for src in (q, body or ""):
        for k, v in re.findall(r"([\w.\[\]-]+)=([^&\s]*)", src):
            out |= {(k, n) for n in NUM_RX.findall(v)}
        for k, v in re.findall(r'"([^"]+)"\s*:\s*(\[[^\]]*\]|"[^"]*"|[\d.]+)', src):
            out |= {(k, n) for n in NUM_RX.findall(v)}
    seen = {n for _, n in out}
    out |= {("?", n) for n in NUM_RX.findall(path + " " + (body or "")) if n not in seen}   # número solto
    return out


def validate(test, b, allowed, groups, escrita):
    """Devolve None se o teste é seguro, ou o motivo da recusa."""
    if test.get("method", b["method"]).upper() != b["method"]:
        return "mudou o método HTTP"
    if b["method"] in WRITE_METHODS and not escrita:
        return f"{b['method']} é escrita; rode com --escrita se quiser testar"
    path = test.get("path") or ""
    if not path.startswith(API_PREFIX) or "://" in path or "\n" in path or "\r" in path:
        return f"path inválido: {path!r}"
    gid = test.get("tenant")
    if gid not in (None, "") and not TENANT_HDR:
        return "troca de tenant pedida, mas tenant_header não está configurado"
    if gid not in (None, "") and str(gid) not in groups | CONTROLES:
        return f"{TENANT_HDR} {gid} não é tenant seu"
    body = test.get("body") or ""
    if "[REDACTED" in body:
        return "corpo contém valor mascarado; omita body para manter o original"
    if len(body) > 20000:
        return "corpo grande demais"
    original = b["path"] + " " + (b["body"] or "")
    for u in UUID_RX.findall(path + " " + body):
        if u.lower() not in original.lower() and u.lower() not in json.dumps(load_contas()[0]).lower():
            return f"UUID {u} desconhecido"
    orig = keyed_numbers(UUID_RX.sub("{uuid}", b["path"]), UUID_RX.sub("{uuid}", b["body"] or ""))
    for key, n in keyed_numbers(UUID_RX.sub("{uuid}", path), UUID_RX.sub("{uuid}", body)):
        if n in CONTROLES or (key, n) in orig or n in allowed_for(key, allowed):
            continue
        return (f"{key}={n}: não é ID de controle, nem um ID seu desse tipo em contas.json, nem o valor original "
                "desse campo (possível dado de terceiro)")
    return None


# ---------------------------------------------------------------- LLM
def _parse(txt):
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", txt, re.S)
        try:
            return json.loads(m.group(0)) if m else {}
        except json.JSONDecodeError:
            return {}


def ask_json(prompt, num_predict=4096):
    """Com raciocínio (think) primeiro; se o raciocínio comer os tokens e a resposta vier vazia,
    tenta de novo sem think."""
    for think in (True, False):
        try:
            res = post_json(OLLAMA_URL, {"model": MODEL, "prompt": prompt, "stream": False, "think": think,
                                         "format": "json", "options": {"temperature": 0.2, "num_predict": num_predict}},
                            timeout=600)
        except urllib.error.HTTPError as e:
            if think and e.code == 400:            # modelo sem suporte a "think": tenta sem
                continue
            raise
        out = _parse(res.get("response", "").strip())
        if out:
            return out
        print(f"    [llm] resposta vazia (think={think}, done_reason={res.get('done_reason')}); "
              + ("tentando sem think" if think else "desisti"))
    return {}


PLAN_PROMPT = """Você é um pentester num teste AUTORIZADO ({programa}). Objetivo: testar
controle de acesso ENTRE AS DUAS CONTAS DO PRÓPRIO PESQUISADOR. É proibido usar IDs que não estejam listados abaixo.

Contas do pesquisador (únicos IDs permitidos, além dos que já estão no request e dos controles):
{contas}
Controles (IDs INEXISTENTES; use só estes, nunca 1, 2, 100 etc. que podem ser de terceiros): {controles}

O request abaixo foi feito pela {dono} (tenant {grupo}). Categorias da triagem: {cats}.

{req}
----- resposta original (trecho) -----
{resp}

Monte UM teste de no máximo 2 requests, mantendo o MESMO método e o MESMO endpoint, mudando só valores:
  - "controle": troque o ID principal por um ID de controle ou tenant de controle (resultado esperado: bloqueado / não encontrado);
  - "variacao": troque pelo ID equivalente da OUTRA conta (se for IDOR) ou mude o tenant para o da
    outra conta mantendo o recurso (tenant), ou adicione um campo privilegiado no corpo (MASS).
Se não existir ID equivalente da outra conta em contas.json, ou o teste não fizer sentido, responda pular=true.

Responda APENAS JSON:
{{"pular": false, "motivo_pular": "", "hipotese": "...", "parametro": "...",
  "testes": [{{"nome": "controle", "method": "{method}", "path": "{prefixo}...?...", "body": null, "tenant": null}},
             {{"nome": "variacao", "method": "{method}", "path": "{prefixo}...", "body": null, "tenant": null}}],
  "sinal_vulneravel": "o que na resposta da variacao provaria a falha"}}
(path inclui a query string; body é o corpo completo em texto ou null para manter o original;
 tenant null mantém o original)"""

VERDICT_PROMPT = """Você avalia um teste de controle de acesso entre as duas contas do pesquisador.
Hipótese: {hipotese}
Sinal de vulnerabilidade esperado: {sinal}

{resultados}

Regras: se a variação devolve o mesmo erro/forma que o controle → BLOQUEADO. Se a variação devolve dados da
OUTRA conta (IDs, nomes, conteúdo) ou executa a ação → VULNERAVEL. Respostas vazias com 200, filtros aplicados
dentro do próprio grupo, ou dúvida → INCONCLUSIVO.
Responda APENAS JSON: {{"veredito": "VULNERAVEL|BLOQUEADO|INCONCLUSIVO", "motivo": "...", "proximo_passo": "..."}}"""


def make_plan(b, contas):
    dono = owner_of(b["group"], contas) or "conta desconhecida"
    resumo = {n: {"user_id": c["user_id"], "groups": c["groups"], "admin": c["admin"], "ids": c.get("ids", {})}
              for n, c in contas["contas"].items()}
    return ask_json(PLAN_PROMPT.format(programa=CFG["program"], prefixo=API_PREFIX, contas=json.dumps(resumo, ensure_ascii=False), controles=contas["controles"],
                                       dono=dono, grupo=b["group"], cats=",".join(b["cats"]),
                                       req=b["request"][:3000], resp=b["response"][:1200], method=b["method"]))


# ---------------------------------------------------------------- envio (Caido)
_last = [0.0]


def send(mcp, b, test, session):
    args = {"requestId": b["caido_id"], "path": test["path"], "bodyLimit": 4000}
    if session:
        args["sessionId"] = str(session)
    if test.get("body"):
        args["body"] = test["body"]
    if test.get("tenant"):
        args["setHeaders"] = {TENANT_HDR: str(test["tenant"])}
    wait = MIN_GAP - (time.time() - _last[0])
    if wait > 0:
        time.sleep(wait)
    log_req(b["method"], f"{b['host']}{test['path']}")              # registra ANTES de enviar
    _last[0] = time.time()
    res = mcp.rpc("tools/call", {"name": "caido_edit_request", "arguments": args})
    if res.get("isError"):
        txt = "".join(c.get("text", "") for c in res.get("content", []))
        return {"erro": txt[:500]}
    data = res.get("structuredContent")
    if data is None:
        txt = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        try:
            data = json.loads(txt)
        except json.JSONDecodeError:
            data = {"_text": txt}
    resp = first(data, "response", default=None)
    raw = raw_http(resp) if resp is not None else ""
    status = first(data, "statusCode", "status", "code") or first(resp if isinstance(resp, dict) else {}, "statusCode")
    if not status:
        m = re.match(r"^HTTP/[\d.]+ (\d{3})", raw)
        status = int(m.group(1)) if m else None
    body = raw.replace("\r\n", "\n").partition("\n\n")[2] if raw else str(first(data, "body", "_text", default=""))
    return {"status": status, "request_id": first(data, "requestId", "id", "entryId"),
            "resposta": compact_response(raw, 2500) if raw else redact(body[:2500]), "body": body}


def shape(body):
    """Forma do corpo sem os valores: dois erros iguais têm a mesma forma."""
    return re.sub(r"\d+", "N", re.sub(r'"[^"]*"', '"S"', body or ""))[:500]


def heuristic(results):
    ctl, var = results.get("controle"), results.get("variacao")
    if not var or "erro" in var:
        return "INCONCLUSIVO"
    if ctl and "erro" not in ctl and ctl["status"] == var["status"] and shape(ctl["body"]) == shape(var["body"]):
        return "BLOQUEADO"
    if var["status"] and int(var["status"]) >= 400:
        return "BLOQUEADO"
    return "INCONCLUSIVO"


# ---------------------------------------------------------------- interação
def ask(prompt):
    try:
        return input(prompt).strip().lower()
    except EOFError:
        sys.exit("\n[!] Sem terminal interativo: rode num terminal seu (não pelo '!' do Claude Code).")


def show(b, test):
    print("-" * 78)
    print(f"[{test['nome']}] {b['method']} {b['host']}{test['path']}")
    print(f"    base: caido_id {b['caido_id']} (cookies/auth da request original)")
    if test.get("tenant"):
        print(f"    {TENANT_HDR}: {test['tenant']}  (original: {b['group']})")
    if test.get("body"):
        print(f"    body: {test['body'][:800]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="só gera os planos (nenhuma request ao alvo)")
    ap.add_argument("--cats", help=f"filtra categorias ({','.join(CATEGORIES)})")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--session", default=os.environ.get("CAIDO_REPLAY_SESSION", "1"), help="replay session do Caido")
    ap.add_argument("--escrita", action="store_true", help="permite planos com POST/PUT/PATCH/DELETE")
    ap.add_argument("--refazer", action="store_true", help="não pula endpoints já em testados.txt")
    args = ap.parse_args()

    contas, allowed, groups = load_contas()
    blocks = load_blocks(INTERESSANTES)
    wanted = set(args.cats.upper().split(",")) if args.cats else set(CATEGORIES)
    testados = set() if args.refazer else load_testados()
    fila, vistos = [], set()
    for b in blocks:
        k = endpoint_key(b)
        if k in testados or k in vistos or not (set(b["cats"]) & wanted) or b["status"] == "401":
            continue
        if TENANT_HDR and (not b["group"] or not owner_of(b["group"], contas)):
            continue                       # sem tenant de conta sua: nada para cruzar
        vistos.add(k)
        fila.append(b)
    if args.limit:
        fila = fila[:args.limit]
    print(f"[+] {len(fila)} endpoints na fila (de {len(blocks)} blocos; {len(testados)} já testados)")

    mcp = None
    if not args.dry_run:
        mcp = MCP(toolsets="history,replay", read_only=False)

    try:
        for i, b in enumerate(fila, 1):
            k = endpoint_key(b)
            print(f"\n===== [{i}/{len(fila)}] {k}  cat={','.join(b['cats'])}  caido_id={b['caido_id']}")
            t0 = time.time()
            try:
                plan = make_plan(b, contas)
            except Exception as e:                                    # Ollama fora, timeout...
                print(f"[!] LLM falhou: {e}"); continue
            print(f"    plano em {time.time() - t0:.0f}s: {plan.get('hipotese', '')[:200]}")
            with open(PLANOS, "a") as f:
                f.write(json.dumps({"caido_id": b["caido_id"], "endpoint": k, "plano": plan}, ensure_ascii=False) + "\n")
            if plan.get("pular") or not plan.get("testes"):
                print(f"    pulado: {plan.get('motivo_pular', 'sem testes')}"); continue

            testes = []
            for t in plan["testes"][:2]:
                t.setdefault("method", b["method"])
                motivo = validate(t, b, allowed, groups, args.escrita)
                if motivo:
                    print(f"    [RECUSADO pelo validador] {t.get('nome')}: {motivo}")
                else:
                    testes.append(t)
            if not testes or args.dry_run:
                for t in testes:
                    show(b, t)
                continue

            results = {}
            for t in testes:
                show(b, t)
                r = ask("    enviar? [s = sim / n = pula este / q = sair] ")
                if r == "q":
                    return
                if r != "s":
                    continue
                if b["method"] in WRITE_METHODS and ask("    É ESCRITA. Digite 'sim' para confirmar: ") != "sim":
                    continue
                res = send(mcp, b, t, args.session)
                results[t["nome"]] = res
                print(f"    → status {res.get('status')} req {res.get('request_id')} "
                      f"{res.get('erro') or res.get('resposta', '')[:300]}")
            if not results:
                continue

            h = heuristic(results)
            txt = "\n\n".join(f"== {n} (status {r.get('status')}) ==\n{r.get('erro') or r.get('resposta')}"
                              for n, r in results.items())
            txt = f"== original (status {b['status']}) ==\n{b['response'][:1200]}\n\n" + txt
            try:
                v = ask_json(VERDICT_PROMPT.format(hipotese=plan.get("hipotese"), sinal=plan.get("sinal_vulneravel"),
                                                   resultados=txt), 2048)
            except Exception as e:
                v = {"veredito": "INCONCLUSIVO", "motivo": f"LLM falhou: {e}"}
            final = v.get("veredito", "INCONCLUSIVO")
            if h == "BLOQUEADO" and final == "VULNERAVEL":
                final = "INCONCLUSIVO"                    # heurística e modelo discordam → humano olha
            print(f"    VEREDITO: {final} (heurística={h}, llm={v.get('veredito')}) — {v.get('motivo', '')[:200]}")

            reg = {"ts": time.strftime("%FT%TZ", time.gmtime()), "caido_id": b["caido_id"], "endpoint": k,
                   "cats": b["cats"], "plano": plan, "veredito": final, "heuristica": h, "llm": v,
                   "requests": {n: {kk: vv for kk, vv in r.items() if kk != "body"} for n, r in results.items()}}
            with open(ANALISE, "a") as f:
                f.write(json.dumps(reg, ensure_ascii=False) + "\n")
            with open(TESTADOS, "a") as f:
                f.write(f"{k}\t{final}\t{reg['ts']}\n")
            if final != "BLOQUEADO":
                with open(PARA_CLAUDE, "a") as f:
                    f.write(f"===== {final} caido_id={b['caido_id']} {k} cat={','.join(b['cats'])}\n")
                    f.write(f"hipótese: {plan.get('hipotese')}\nsinal: {plan.get('sinal_vulneravel')}\n")
                    f.write(f"llm: {v.get('motivo')}\npróximo passo: {v.get('proximo_passo')}\n")
                    for n, r in results.items():
                        t = next(x for x in testes if x["nome"] == n)
                        f.write(f"-- {n}: {b['method']} {t['path']} grp={t.get('tenant') or b['group']} "
                                f"→ req {r.get('request_id')}\n{r.get('erro') or r.get('resposta')}\n")
                    f.write("\n")
    finally:
        if mcp:
            mcp.close()


if __name__ == "__main__":
    main()
