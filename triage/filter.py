#!/usr/bin/env python3
"""
Estágio 1 — triagem: histórico HTTP do Caido (via caido-mcp-server) -> LLM local (Ollama) + regras -> interessantes.txt

1. Sobe o caido-mcp-server como cliente MCP (stdio), em modo read-only e só com o
   toolset "history". A autenticação é a do próprio servidor (~/.caido-mcp/tokens,
   feita com `caido-mcp-server login`), então não precisa de CAIDO_TOKEN.
2. Usa caido_list_requests + caido_get_request para exportar as requests que casam com o HTTPQL da config.
3. Mascara credenciais (o servidor já mascara, e o script mascara de novo).
4. Classifica cada request em categorias (NOAUTH, IDOR, BAC, SSRF, AUTH, MASS, TOKEN, LOGICA, INFO, RATE)
   pelo LLM + regras fixas (união). INFO e NOAUTH olham o trecho da resposta.
5. Grava em interessantes.txt só as que têm categoria, ordenadas por categoria, com cat=... no cabeçalho.

Uso:
  python3 triage/filter.py --config configs/meu-alvo.json [--no-dedup] [--limit N] [--debug] [--cats SSRF,AUTH]
"""
import argparse, base64, binascii, json, os, re, subprocess, sys, urllib.request

# Este script só LÊ o histórico do Caido e fala com o Ollama: nenhuma request sai para o alvo.
# Qualquer replay adicionado aqui deve chamar ratelimit.log_req(method, url) antes de enviar.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import CFG  # noqa: E402

MCP_BIN    = CFG["caido_mcp_bin"]
CAIDO_URL  = CFG["caido_url"]
HTTPQL     = CFG["httpql"]
OLLAMA_URL = CFG["ollama_url"] + "/api/generate"
MODEL      = CFG["model"]
TENANT_HDR = CFG["tenant_header"]
BASE       = CFG["workdir"]
EXPORT     = os.path.join(BASE, "caido_export.jsonl")
OUT        = os.path.join(BASE, "interessantes.txt")

SENSITIVE = re.compile(r"^(authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)[ \t]*:[^\r\n]*",
                       re.I | re.M)

CATEGORIES = ["NOAUTH", "IDOR", "BAC", "SSRF", "AUTH", "MASS", "TOKEN", "LOGICA", "INFO", "RATE"]

PROMPT = """Você é um filtro de triagem para pentest. Classifique a requisição HTTP (e o trecho da resposta) abaixo
nas categorias que se aplicam.

NOAUTH - a requisição NÃO tem Cookie/Authorization e a resposta traz dados de negócio (clientes, contratos, máquinas,
         usuários, preços, pedidos), lista de rotas, swagger/openapi, GraphQL schema, actuator/env/heapdump/config;
         ou é um endpoint de API que normalmente exigiria login

IDOR   - ID numérico/UUID/slug de um recurso em path, query ou body (user_id, repo_id, issue, task, project, team...).
         Inclui escalada horizontal: um usuário lendo/editando dados de outro usuário do MESMO nível ou grupo
BAC    - ação de escrita ou administrativa (criar, alterar, deletar, convidar, mudar papel/permissão, configurar
         integração, importar, exportar) que um usuário sem privilégio (membro, read-only) talvez não devesse conseguir
SSRF   - parâmetro que recebe URL, host, domínio, IP, webhook, callback, redirect, file_url, endpoint ou repositório remoto
AUTH   - login, logout, OAuth, SSO/SAML, convite, merge/link de contas, troca de e-mail, impersonation
MASS   - corpo JSON de criação/atualização onde campos extras (role, admin, is_admin, owner, group_id, user_id, plan,
         status, permissions, can_*) poderiam ser aceitos sem estar no formulário (mass assignment)
TOKEN  - token, segredo, código, chave, sessão ou link de convite/verificação no request ou na resposta
         (testar replay, expiração, invalidação após uso, reuso entre contas)
LOGICA - créditos, saldo, pagamento, trial, plano, limites (usuários, repos, scans), cupom/benefício, cobrança, preços
INFO   - a RESPOSTA expõe dados demais: e-mails, nomes ou IDs de outros usuários, campos internos, stack trace,
         versões, caminhos, IPs internos, chaves
RATE   - endpoint que aceita segredo/código adivinhável ou ação repetível sensível (login, convite, verificação,
         reset de senha, OTP, envio de e-mail) onde falta de rate limit importaria

Responda APENAS com as categorias separadas por vírgula (ex: IDOR,BAC) ou NENHUMA. Sem explicação.

{req}

Categorias:"""

# Regras fixas: complementam o modelo (um modelo pequeno esquece coisas). O resultado final é a UNIÃO dos dois.
RULES = {
    "NOAUTH": re.compile(r"(?i)/(swagger|api-docs|openapi|v[23]/api-docs|graphql|graphiql|actuator|env|heapdump|"
                         r"configprops|mappings|metrics|trace|debug|admin|_?config(\.json)?|appsettings|\.env|elmah|hangfire|"
                         r"odata|\$metadata)(/|\?|$| )"),
    "SSRF": re.compile(r"(?i)([?&\"\s](url|uri|href|host|hostname|domain|endpoint|webhook\w*|callback\w*|redirect\w*|"
                       r"return_?to|next|file_url|image_url|feed|proxy|target|base_url|server_url)[\"']?\s*[=:])"
                       r"|(=|:\s*\")(https?%3A|https?://)"),
    "AUTH": re.compile(r"(?i)/(auth|oauth|saml|sso|login|logout|token|session|invite|impersonat|merge|password|"
                       r"mfa|2fa|verify)|profile|email"),
    "LOGICA": re.compile(r"(?i)/(wallet|billing|invoice|payment|credit|plan|trial|subscription|coupon|benefit|"
                         r"referral|partner|license/|price|quota)|topup"),
    "IDOR": re.compile(r"(?i)/\d{3,}(/|\?|$| )|[?&\"](\w*_?ids?)[\"']?\s*[=:]\s*\"?\[?\d{3,}"
                       r"|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    "BAC": re.compile(r"(?i)^(POST|PUT|PATCH|DELETE) \S*/(create|add|update|set|delete|remove|disable|enable|invite|"
                      r"import|export|revoke|deactivate|grant|assign|link|unlink|save|start|run|sync|archive)"),
    # MASS: escrita com corpo JSON de objeto (o regex olha linha 1 + corpo; ver rule_categories)
    "MASS": re.compile(r"(?is)^(POST|PUT|PATCH) \S*/(create|add|update|set|save|edit|register|invite|claim|import)\S* "
                       r".*\n\s*\{\s*\""),
    # nome do parâmetro TERMINA em token/secret/...; "code" só sozinho (evita falsos positivos como rule_code)
    "TOKEN": re.compile(r"(?i)[\"?&]((\w*(token|secret|nonce|otp|signature|session|api_?key|password))|code|auth_code)"
                        r"[\"']?\s*[=:]"),
    "RATE": re.compile(r"(?i)/(login|invite|claim|verify|verification|reset|password|otp|mfa|2fa|"
                       r"resend|sendEmail)"),
}

# INFO olha a RESPOSTA: e-mails, stack traces, IPs internos, campos sensíveis.
INFO_RX = re.compile(r"(?i)[\w.+-]+@[\w-]+\.[\w.]+|traceback|stack ?trace|exception in|at [\w.$]+\(\w+\.java|"
                     r"\b(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+(\.\d+)?\b|"
                     r"\"(password|secret|api_?key|private_key|access_key|internal\w*|connectionstring|client_?secret|tenant_?id|clientid|instrumentationkey)\"")


# ---------------------------------------------------------------- cliente MCP (stdio)
class MCP:
    def __init__(self, debug=False, toolsets="history", read_only=True):
        # Padrão (usado por este filtro): read-only, só history → nada que envie tráfego.
        # analyst.py abre com toolsets="history,replay", read_only=False e escopo forçado.
        env = {**os.environ, "CAIDO_URL": CAIDO_URL,
               "CAIDO_ALLOW_SENSITIVE_HEADERS": "false",   # servidor mascara Cookie/Authorization
               "CAIDO_MCP_READ_ONLY": "1" if read_only else "0",
               "CAIDO_MCP_ENFORCE_SCOPE": "1",             # recusa hosts fora do escopo do projeto
               "CAIDO_MCP_TOOLSETS": toolsets}
        self.p = subprocess.Popen([MCP_BIN, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=None if debug else subprocess.DEVNULL, text=True, env=env, bufsize=1)
        self.n, self.debug = 0, debug
        self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "caido-llm-triage", "version": "1"}})
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg):
        self.p.stdin.write(json.dumps(msg) + "\n"); self.p.stdin.flush()

    def rpc(self, method, params):
        self.n += 1
        self.send({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params})
        while True:
            line = self.p.stdout.readline()
            if not line:
                sys.exit("caido-mcp-server encerrou. Rode `caido-mcp-server login` e veja se o Caido está aberto.")
            msg = json.loads(line)
            if msg.get("id") == self.n:
                if "error" in msg:
                    sys.exit(f"Erro MCP em {method}: {msg['error']}")
                return msg["result"]

    def call(self, tool, args):
        res = self.rpc("tools/call", {"name": tool, "arguments": args})
        if res.get("isError"):
            sys.exit(f"{tool} falhou: {res.get('content')}")
        if res.get("structuredContent") is not None:
            return res["structuredContent"]
        text = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"_text": text}

    def close(self):
        self.p.stdin.close(); self.p.terminate()


# ---------------------------------------------------------------- helpers
def first(d, *keys, default=None):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return default


def as_list(res, *keys):
    if isinstance(res, list):
        return res
    for k in keys:
        if isinstance(res.get(k), list):
            return res[k]
    return []


def headers_text(h):
    if not h:
        return ""
    if isinstance(h, str):
        return h
    if isinstance(h, dict):
        return "\n".join(f"{k}: {', '.join(v) if isinstance(v, list) else v}" for k, v in h.items())
    if isinstance(h, list):
        return "\n".join(f"{x.get('name')}: {x.get('value')}" if isinstance(x, dict) else str(x) for x in h)
    return str(h)


REQ_LINE = re.compile(r"^([A-Z]+) (\S+) HTTP/[\d.]+")


def raw_http(v):
    """Texto HTTP cru. Se vier em base64, decodifica; se vier dict, junta os textos."""
    if v is None:
        return ""
    if isinstance(v, dict) and "firstLine" in v:            # formato do caido-mcp-server
        body = v.get("body")
        if body is None:
            body = ""
        elif not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False)
        hdrs = headers_text(v.get("headers"))
        return f"{v['firstLine']}\r\n{hdrs.replace(chr(10), chr(13) + chr(10))}\r\n\r\n{body}" if hdrs \
            else f"{v['firstLine']}\r\n\r\n{body}"
    if isinstance(v, dict):
        v = first(v, "raw", "text", "data", default=json.dumps(v))
    v = str(v)
    if not re.match(r"^([A-Z]+ \S+ HTTP/|HTTP/)", v):
        try:
            dec = base64.b64decode(v, validate=True).decode("utf-8", "replace")
            if re.match(r"^([A-Z]+ \S+ HTTP/|HTTP/)", dec):
                return dec
        except (binascii.Error, ValueError):
            pass
    return v


def parse_request(raw):
    """Extrai method/host/path/query da linha 'METHOD /path?query HTTP/1.1' e do header Host."""
    out = {"method": "", "host": "", "path": "", "query": ""}
    head = raw.split("\r\n\r\n", 1)[0].split("\n\n", 1)[0]
    lines = head.replace("\r\n", "\n").split("\n")
    m = REQ_LINE.match(lines[0]) if lines else None
    if not m:
        return out
    out["method"], target = m.group(1), m.group(2)
    if target.startswith(("http://", "https://")):          # forma absoluta (proxy)
        out["host"] = re.sub(r"^https?://([^/]+).*", r"\1", target)
        target = re.sub(r"^https?://[^/]+", "", target) or "/"
    out["path"], _, out["query"] = target.partition("?")
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        if k.strip().lower() == "host":
            out["host"] = v.strip()
            break
    return out


def parse_status(raw):
    m = re.match(r"^HTTP/[\d.]+ (\d{3})", raw)
    return int(m.group(1)) if m else None


def redact(raw):
    return SENSITIVE.sub(lambda m: m.group(0).split(":", 1)[0] + ": [REDACTED]", raw)


# Headers de resposta que só ocupam espaço (o CSP sozinho tem ~2 KB e empurrava o corpo para fora do corte).
NOISY_RESP_HEADERS = {"content-security-policy", "permissions-policy", "strict-transport-security",
                      "x-ua-compatible", "x-frame-options", "x-content-type-options", "cross-origin-opener-policy",
                      "referrer-policy", "x-robots-tag", "vary", "connection", "server", "date"}
# Valores sensíveis que podem vir no CORPO (assinaturas, tokens de terceiros, JWT).
SENSITIVE_JSON = re.compile(r'("(?:[\w-]*(?:token|secret|password|passwd|api_?key|auth|signature|jwt|session)[\w-]*)"\s*:\s*)"[^"]*"',
                            re.I)
JWT_RE = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+")


FORM_SECRET = re.compile(r"(?i)\b([\w.-]*(?:password|passwd|secret|token|api_?key)[\w.-]*)=([^&\s]+)")


def mask_request(raw):
    """Headers sensíveis + segredos no corpo (JSON, form e JWT). Ex.: a senha no corpo do POST de login
    não pode ir para o LLM nem para o interessantes.txt."""
    head, sep, body = raw.partition("\r\n\r\n") if "\r\n\r\n" in raw else raw.partition("\n\n")
    first_line, nl, rest = head.partition("\n")
    first_line = FORM_SECRET.sub(r"\1=[REDACTED]", JWT_RE.sub("[REDACTED_JWT]", first_line))
    body = FORM_SECRET.sub(r"\1=[REDACTED]", JWT_RE.sub("[REDACTED_JWT]", SENSITIVE_JSON.sub(r'\1"[REDACTED]"', body)))
    return redact(first_line + nl + rest) + sep + body


def compact_response(raw, body_max=1500):
    """Status + headers úteis + corpo (até body_max), com credenciais mascaradas."""
    if not raw:
        return ""
    head, sep, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    keep = [lines[0]] + [ln for ln in lines[1:] if ln.split(":", 1)[0].strip().lower() not in NOISY_RESP_HEADERS]
    body = JWT_RE.sub("[REDACTED_JWT]", SENSITIVE_JSON.sub(r'\1"[REDACTED]"', body))
    cut = "" if len(body) <= body_max else f"\n... [corpo truncado, {len(body)} bytes no total]"
    return redact("\n".join(keep)) + "\n\n" + body[:body_max] + cut


def group_of(raw):
    """Valor do header de tenant da config (ex.: X-Tenant-Id), ou "-"."""
    if not TENANT_HDR:
        return "-"
    m = re.search(rf"^{re.escape(TENANT_HDR)}[ \t]*:[ \t]*(\S+)", raw, re.I | re.M)
    return m.group(1) if m else "-"


def post_json(url, payload, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


# ---------------------------------------------------------------- etapa 1: exportar via MCP
def export_caido(debug=False):
    mcp = MCP(debug)
    ids, after = [], None
    while True:
        args = {"httpql": HTTPQL, "limit": 100, "order": "asc"}
        if after:
            args["after"] = after
        res = mcp.call("caido_list_requests", args)
        page = as_list(res, "requests", "items", "results")
        ids += [str(first(r, "id")) for r in page if first(r, "id") is not None]
        after = first(res, "nextCursor", "next_cursor")
        if not page or not after:
            break
    print(f"[+] {len(ids)} requests casam com {HTTPQL}")

    rows = []
    include = ["requestHeaders", "requestBody", "responseHeaders", "responseBody"]
    for i in range(0, len(ids), 20):
        res = mcp.call("caido_get_request", {"ids": ids[i:i + 20], "include": include, "bodyLimit": 2000})
        items = as_list(res, "requests", "items", "results")
        if debug and i == 0 and items:
            print("[debug] campos de caido_get_request:", sorted(items[0].keys()), file=sys.stderr)
            print("[debug] primeiros 200 chars de 'request' (bruto, antes de decodificar):\n"
                  + redact(str(items[0].get("request", "")))[:200], file=sys.stderr)
        for r in items:
            req_raw = raw_http(r.get("request"))
            resp_raw = raw_http(r.get("response"))
            req = parse_request(req_raw)
            if not req["method"]:
                print(f"[!] caido_id={r.get('id')}: primeira linha não é HTTP, pulando", file=sys.stderr)
                continue
            rows.append({"id": str(first(r, "id")), **req, "status": parse_status(resp_raw),
                         "group": group_of(req_raw),
                         "request": mask_request(req_raw)[:4000], "response": compact_response(resp_raw)})
    mcp.close()

    with open(EXPORT, "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[+] {len(rows)} requests exportadas -> {EXPORT}")
    return rows


# ---------------------------------------------------------------- etapa 2: filtro LLM
def normalize(r):
    """Mesmo endpoint com IDs diferentes conta como um só — mas separado pelo header de tenant,
    para que a mesma request feita pela conta 1 e pela conta 2 apareça uma vez para cada."""
    p = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "{uuid}", r["path"], flags=re.I)
    p = re.sub(r"/\d+(?=/|$)", "/{n}", p)
    return f'{r["method"]} {r["host"]}{p} grp={r.get("group", "-")}'


def ask_llm(req_text):
    """Devolve o conjunto de categorias que o modelo atribuiu (pode ser vazio)."""
    res = post_json(OLLAMA_URL, {"model": MODEL, "prompt": PROMPT.format(req=req_text[:3000]),
                                 "stream": False, "think": False,
                                 "options": {"temperature": 0, "num_predict": 20}})
    txt = res.get("response", "").upper().replace("LÓGICA", "LOGICA")
    return {c for c in CATEGORIES if re.search(rf"\b{c}\b", txt)}


def sanity_filter(llm, r):
    """Corta os chutes mais comuns de um modelo pequeno (vistos nas primeiras rodadas reais)."""
    llm = set(llm)
    status = r.get("status") or 0
    first = r["request"].replace("\r\n", "\n").split("\n", 1)[0]
    body = r["request"].replace("\r\n", "\n").partition("\n\n")[2]
    if status == 401:                              # sem sessão: nada a classificar
        return set()
    if r["method"] == "GET":                       # BAC/MASS são sobre escrita
        llm -= {"BAC", "MASS"}
    if "IDOR" in llm and not re.search(r"\d{3,}|[0-9a-f]{8}-[0-9a-f]{4}|_ids?\b|Ids?\b", first + body):
        llm.discard("IDOR")                        # IDOR sem nenhum ID no request
    if "INFO" in llm and status >= 400:            # mensagem de erro genérica não é disclosure
        llm.discard("INFO")
    return llm


def rule_categories(req_text, resp_text=""):
    norm = req_text.replace("\r\n", "\n")
    head, _, body = norm.partition("\n\n")
    first = head.splitlines()[0] if head else ""
    hits = set()
    for cat, rx in RULES.items():
        # só a linha 1 (método + path + query) para as categorias de "tipo de endpoint";
        # linha 1 + corpo para as que dependem de parâmetros. Nunca os headers (Cookie/UA dariam falso positivo).
        target = first if cat in ("BAC", "AUTH", "LOGICA", "RATE") else first + "\n\n" + body
        if rx.search(target):
            hits.add(cat)
    resp_norm = resp_text.replace("\r\n", "\n")
    resp_body = resp_norm.partition("\n\n")[2]
    if resp_body and INFO_RX.search(resp_body):
        hits.add("INFO")
    # NOAUTH: request sem Cookie/Authorization + resposta 2xx com corpo JSON/XML não trivial
    sem_auth = not re.search(r"(?im)^(authorization|cookie)\s*:", head)
    status_ok = re.match(r"HTTP/\S+ 2\d\d", resp_norm)
    estatico = re.search(r"(?i)/(assets|i18n|static)/|manifest\.json|ngsw\.json", first)
    if sem_auth and status_ok and not estatico and re.match(r"\s*([\[{]|<\?xml|<edmx)", resp_body or "") and len(resp_body.strip()) > 20:
        hits.add("NOAUTH")
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-dedup", action="store_true", help="classificar todas, sem agrupar endpoints iguais")
    ap.add_argument("--limit", type=int, default=0, help="processar só N requests (teste)")
    ap.add_argument("--debug", action="store_true", help="mostra stderr do MCP e os campos retornados")
    ap.add_argument("--cats", default="", help="só estas categorias, ex: SSRF,AUTH (padrão: todas)")
    a = ap.parse_args()

    rows = export_caido(a.debug)
    if not a.no_dedup:
        seen, uniq = set(), []
        for r in rows:
            k = normalize(r)
            if k not in seen:
                seen.add(k); uniq.append(r)
        print(f"[+] {len(uniq)} endpoints únicos após dedup")
        rows = uniq
    if a.limit:
        rows = rows[:a.limit]

    wanted = set(a.cats.upper().split(",")) if a.cats else set(CATEGORIES)
    hits, counts = [], {c: 0 for c in CATEGORIES}
    for i, r in enumerate(rows, 1):
        try:
            llm = ask_llm(r["request"][:2400] + "\n----- resposta (trecho) -----\n" + r["response"][:600])
        except Exception as e:
            print(f"[!] {r['id']} falhou no Ollama: {e}"); llm = set()
        rules = rule_categories(r["request"], r["response"])
        llm = sanity_filter(llm, r)
        cats = (llm | rules) & wanted
        tag = ",".join(c for c in CATEGORIES if c in cats) or "NENHUMA"
        print(f"[{i}/{len(rows)}] {tag:<22} {r['method']} {r['host']}{r['path']}")
        if cats:
            for c in cats:
                counts[c] += 1
            hits.append((min(CATEGORIES.index(c) for c in cats), r, cats, llm, rules))

    # Ordena por categoria mais "forte" primeiro e, dentro dela, pela ordem original.
    hits.sort(key=lambda h: h[0])
    with open(OUT, "w") as f:
        for _, r, cats, llm, rules in hits:
            tag = ",".join(c for c in CATEGORIES if c in cats)
            origem = ",".join(sorted(llm)) or "-"
            regra = ",".join(sorted(rules)) or "-"
            f.write(f"===== caido_id={r['id']} status={r['status']} grp={r.get('group', '-')} cat={tag} "
                    f"[llm={origem} regra={regra}] {r['method']} {r['host']}{r['path']}"
                    f"{'?' + r['query'] if r['query'] else ''}\n")
            f.write(r["request"].rstrip() + "\n----- response (trecho) -----\n")
            f.write(r["response"].rstrip() + "\n\n")
    print(f"[+] {len(hits)} de {len(rows)} com categoria -> {OUT}")
    print("[+] por categoria: " + "  ".join(f"{c}={counts[c]}" for c in CATEGORIES))


if __name__ == "__main__":
    main()
