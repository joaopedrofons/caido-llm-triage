#!/usr/bin/env bash
# Prova de conformidade: lista todo segundo do rate_limit.log com mais de MAX_RPS requests.
# Uso: scripts/check_ratelimit.sh <workdir>/rate_limit.log   (MAX_RPS=5 por padrão)
# Formato de cada linha: 2026-01-01T10:00:00.123Z METHOD URL
set -euo pipefail
log="${1:?Uso: $0 <caminho do rate_limit.log>}"
max="${MAX_RPS:-5}"

if [[ ! -s "$log" ]]; then echo "[i] $log vazio ou inexistente: nenhuma request de teste registrada."; exit 0; fi

total=$(wc -l < "$log")
viol=$(cut -c1-19 "$log" | sort | uniq -c | awk -v m="$max" '$1 > m {print "  " $2 "Z  " $1 " req"}')

if [[ -z "$viol" ]]; then
  echo "[OK] $total requests registradas; nenhum segundo acima de $max req/s."
  echo "     Período: $(head -1 "$log" | cut -d' ' -f1)  ->  $(tail -1 "$log" | cut -d' ' -f1)"
else
  echo "[VIOLAÇÃO] segundos com mais de $max requests:"
  echo "$viol"
  exit 2
fi
