"""Parsers seguros de evidências (defusedxml + JSONL), cálculo SHA-256 e proteção contra path traversal."""

import hashlib
import json
import os
from pathlib import Path

from defusedxml import ElementTree as DefusedET
from fastapi import HTTPException

from scope import ScopePolicy, is_target_in_scope


def get_evidence_dir() -> Path:
    return Path(os.getenv("ARTEXTEST_EVIDENCE_DIR", "/data/evidence")).resolve()


def resolve_evidence(filename: str) -> Path:
    """Resolve caminho de evidência dentro de EVIDENCE_DIR garantindo ausência de traversal."""
    if not filename or "\x00" in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="Nome de arquivo inválido.")
    evidence_dir = get_evidence_dir()
    file_path = (evidence_dir / filename).resolve()
    if not file_path.is_relative_to(evidence_dir) or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Arquivo de evidência não encontrado.")
    return file_path


def sha256_file(path: Path) -> str:
    """Calcula SHA-256 em streaming para suportar arquivos grandes sem consumo excessivo de RAM."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_nuclei_jsonl(file_path: Path, policy: ScopePolicy) -> tuple[list[dict], int]:
    """Processa saída JSONL do Nuclei filtrando registros fora do escopo autorizado."""
    findings: list[dict] = []
    skipped = 0
    with file_path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            raw = line.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"JSONL inválido na linha {line_num}: {exc.msg}",
                ) from exc

            matched = str(entry.get("matched-at") or entry.get("host") or "").strip()
            if not is_target_in_scope(matched, policy):
                skipped += 1
                continue

            info = entry.get("info") if isinstance(entry.get("info"), dict) else {}
            classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
            cwe_ids = classification.get("cwe-id") or []
            cwe_str = ", ".join(cwe_ids) if isinstance(cwe_ids, list) else str(cwe_ids or "")

            findings.append(
                {
                    "severity": str(info.get("severity", "info")).upper(),
                    "title": str(info.get("name", "Achado sem título")),
                    "target": matched,
                    "cwe": cwe_str,
                    "evidence_detail": str(entry.get("template-id", "")),
                }
            )
    return findings, skipped


def parse_nmap_xml(file_path: Path, policy: ScopePolicy) -> tuple[list[dict], int]:
    """Processa XML do Nmap (-oX) via defusedxml contra XXE/XML Bomb, filtrando por escopo."""
    try:
        tree = DefusedET.parse(str(file_path))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"XML Nmap inválido ou inseguro: {exc}") from exc

    root = tree.getroot()
    findings: list[dict] = []
    skipped = 0

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip_str = ""
        for addr_el in host.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6", None):
                ip_str = (addr_el.get("addr") or "").strip()
                if ip_str:
                    break

        if not is_target_in_scope(ip_str, policy):
            skipped += 1
            continue

        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            portid = (port.get("portid") or "").strip()
            proto = (port.get("protocol") or "tcp").strip()
            svc = port.find("service")
            svc_name = svc.get("name", "unknown") if svc is not None else "unknown"
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            banner = f"{svc_name} {product} {version}".strip()
            target_str = f"[{ip_str}]:{portid}" if ":" in ip_str else f"{ip_str}:{portid}"

            findings.append(
                {
                    "severity": "INFO",
                    "title": f"Porta {portid}/{proto} aberta ({banner})",
                    "target": target_str,
                    "cwe": "",
                    "evidence_detail": f"nmap:{proto}/{portid}",
                }
            )
    return findings, skipped


def parse_burp_xml(file_path: Path, policy: ScopePolicy) -> tuple[list[dict], int]:
    """Processa XML de issues do Burp Suite via defusedxml, filtrando por escopo."""
    try:
        tree = DefusedET.parse(str(file_path))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"XML Burp inválido ou inseguro: {exc}") from exc

    root = tree.getroot()
    findings: list[dict] = []
    skipped = 0

    for issue in root.findall("issue"):
        host_el = issue.find("host")
        path_el = issue.find("path")
        name_el = issue.find("name")
        sev_el = issue.find("severity")

        host_url = host_el.text.strip() if host_el is not None and host_el.text else ""
        path_str = path_el.text.strip() if path_el is not None and path_el.text else ""

        if not is_target_in_scope(host_url, policy):
            skipped += 1
            continue

        findings.append(
            {
                "severity": (sev_el.text.strip().upper() if sev_el is not None and sev_el.text else "INFO"),
                "title": (name_el.text.strip() if name_el is not None and name_el.text else "Burp Issue"),
                "target": f"{host_url}{path_str}",
                "cwe": "",
                "evidence_detail": "burp_issue",
            }
        )
    return findings, skipped
