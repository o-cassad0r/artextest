#!/usr/bin/env python3
"""
CLI segura do Host VM para disparo do worker-playwright com validação prévia de escopo (fail-closed).
Uso: python3 scripts/capture_evidence.py --url http://10.10.10.20/admin --out-name admin_panel --project Projeto_Alpha
"""

import argparse
import ipaddress
import json
import subprocess
import sys
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlsplit

CORE_URL = "http://172.20.0.2:8000"
PLATFORM_DIR = Path(__file__).resolve().parent.parent


def extract_host(url: str) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"URL inválida: {url}")
    return parsed.hostname.lower().rstrip(".")


def is_in_scope(url: str, scope: dict) -> bool:
    host = extract_host(url)
    try:
        ip_obj = ipaddress.ip_address(host)
        return any(ip_obj in ipaddress.ip_network(c, strict=False) for c in scope.get("allowed_cidrs", []))
    except ValueError:
        return any(host == d or host.endswith(f".{d}") for d in scope.get("allowed_domains", []))


def main() -> int:
    parser = argparse.ArgumentParser(description="Disparo seguro do worker-playwright com guardrail de SoW")
    parser.add_argument("--url", required=True)
    parser.add_argument("--out-name", required=True)
    parser.add_argument("--project", default="default")
    parser.add_argument("--core-url", default=CORE_URL)
    args = parser.parse_args()

    # 1. Fail-closed: consulta escopo persistido no Core antes de disparar o worker
    try:
        req_url = f"{args.core_url.rstrip('/')}/scope?project_name={quote(args.project)}"
        with urllib.request.urlopen(req_url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        scope = data["scope"]
    except Exception as exc:
        print(f"[BLOQUEADO] Falha ao consultar escopo no Core ({exc}).", file=sys.stderr)
        return 2

    if not is_in_scope(args.url, scope):
        print(f"[BLOQUEADO] Alvo '{args.url}' está FORA do escopo autorizado: {scope}", file=sys.stderr)
        return 3

    # 2. Execução via lista de argumentos (sem shell=True)
    cmd = [
        "docker",
        "compose",
        "-f",
        str(PLATFORM_DIR / "docker-compose.yml"),
        "--profile",
        "workers",
        "run",
        "--rm",
        "worker-playwright",
        "--url",
        args.url,
        "--out-name",
        args.out_name,
    ]
    res = subprocess.run(cmd, cwd=str(PLATFORM_DIR))
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
