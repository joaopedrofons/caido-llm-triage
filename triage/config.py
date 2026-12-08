"""
Configuração por alvo. Cada alvo tem um JSON (ver configs/example.json); o caminho vem de
--config ou da variável TRIAGE_CONFIG. Variáveis de ambiente sobrescrevem o arquivo.

Nada específico de alvo fica no código: escopo (HTTPQL), header de tenant, limite de taxa,
prefixo da API, descrição do programa e modelo vêm daqui.
"""
import json, os, sys

DEFAULTS = {
    "program": "Laboratório local autorizado",
    "scope_note": "",
    "workdir": "./runs/default",
    "httpql": 'req.path.cont:"/api"',
    "api_prefix": "/api/",
    "tenant_header": None,          # ex.: "X-Tenant-Id" em apps multi-tenant; None = não usa
    "max_rps": 5,
    "caido_url": "http://127.0.0.1:9090",
    "caido_mcp_bin": "~/.local/bin/caido-mcp-server",
    "ollama_url": "http://127.0.0.1:11434",
    "model": "gemma3:12b",
}

ENV = {"httpql": "CAIDO_HTTPQL", "caido_url": "CAIDO_URL", "caido_mcp_bin": "CAIDO_MCP_BIN",
       "ollama_url": "OLLAMA_URL", "model": "OLLAMA_MODEL", "workdir": "TRIAGE_WORKDIR"}


def _config_path():
    if "--config" in sys.argv:
        i = sys.argv.index("--config")
        if i + 1 < len(sys.argv):
            path = sys.argv[i + 1]
            del sys.argv[i:i + 2]           # remove antes do argparse de cada script
            return path
    return os.environ.get("TRIAGE_CONFIG")


def load():
    cfg = dict(DEFAULTS)
    path = _config_path()
    if path:
        with open(os.path.expanduser(path)) as f:
            cfg.update({k: v for k, v in json.load(f).items() if not k.startswith("_")})
        base = os.path.dirname(os.path.abspath(os.path.expanduser(path)))
    else:
        base = os.getcwd()
    for key, var in ENV.items():
        if os.environ.get(var):
            cfg[key] = os.environ[var]
    wd = os.path.expanduser(cfg["workdir"])
    cfg["workdir"] = wd if os.path.isabs(wd) else os.path.normpath(os.path.join(base, wd))
    cfg["caido_mcp_bin"] = os.path.expanduser(cfg["caido_mcp_bin"])
    cfg["ollama_url"] = cfg["ollama_url"].rstrip("/")
    os.makedirs(cfg["workdir"], exist_ok=True)
    return cfg


CFG = load()
