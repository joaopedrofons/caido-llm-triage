"""
Limite de taxa + log de conformidade.

Toda request de TESTE/REPLAY contra o alvo passa por log_req() antes de sair. Ela grava
`timestamp UTC METHOD URL` em <workdir>/rate_limit.log e espera 1/max_rps segundos.
Leituras do histórico do Caido e chamadas ao Ollama não passam por aqui.

Python:  from ratelimit import log_req; log_req("GET", url)
Shell:   python3 triage/ratelimit.py --config configs/meu-alvo.json GET 'https://alvo/api/...'
         (para registrar replays feitos à mão pelo Caido)
"""
import os, sys, time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import CFG  # noqa: E402

LOG = os.path.join(CFG["workdir"], "rate_limit.log")
INTERVAL = 1.0 / float(CFG["max_rps"])


def log_req(method, url):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    with open(LOG, "a") as f:
        f.write(f"{ts} {method.upper()} {url}\n")
    time.sleep(INTERVAL)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Uso: ratelimit.py [--config X.json] METHOD URL")
    log_req(sys.argv[1], sys.argv[2])
