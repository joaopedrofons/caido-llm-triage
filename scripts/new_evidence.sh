#!/usr/bin/env bash
# Cria <workdir>/evidence/AAAA-MM-DD_<nome>/ com notes.md do template e os arquivos de prova vazios.
# Uso: scripts/new_evidence.sh <workdir> <nome>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
workdir="${1:-}"; name="${2:-}"
if [[ -z "$workdir" || -z "$name" || ! "$name" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Uso: $0 <workdir> <nome>   (nome: só letras, números, ponto, _ e -)" >&2; exit 1
fi

dir="$workdir/evidence/$(date -u +%F)_${name}"
if [[ -e "$dir" ]]; then echo "[!] $dir já existe, não sobrescrevi." >&2; exit 1; fi

mkdir -p "$dir"
cp "$here/../templates/evidence_notes.md" "$dir/notes.md"
touch "$dir/01_baseline.txt" "$dir/02_controle.txt" "$dir/03_variacao.txt"
echo "[+] criado $dir"
ls -1 "$dir"
