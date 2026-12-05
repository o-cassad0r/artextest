"""Gestão persistente de escopo (SoW Guardrails) e validação estrita de CIDRs e domínios."""

import ipaddress
import json
import sqlite3
from datetime import datetime, timezone
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from db import record_audit


class ScopePolicy(BaseModel):
    allowed_cidrs: list[str] = Field(default_factory=lambda: ["10.10.10.0/24"])
    allowed_domains: list[str] = Field(default_factory=list)

    @field_validator("allowed_cidrs")
    @classmethod
    def validate_cidrs(cls, cidrs: list[str]) -> list[str]:
        normalized = []
        for raw in cidrs:
            item = raw.strip()
            if not item:
                continue
            net = ipaddress.ip_network(item, strict=False)
            normalized.append(str(net))
        return normalized

    @field_validator("allowed_domains")
    @classmethod
    def validate_domains(cls, domains: list[str]) -> list[str]:
        normalized = []
        for raw in domains:
            dom = raw.strip().lower().rstrip(".")
            if dom.startswith("*."):
                dom = dom[2:]
            if dom:
                normalized.append(dom)
        return normalized


def extract_host(target: str) -> str:
    """Extrai o hostname ou IP (IPv4/IPv6) de uma URL, host:porta ou IP puro."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlsplit(raw)
        return (parsed.hostname or "").strip().lower().rstrip(".")
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            return raw[1:end].strip().lower()
    host_part = raw.split("/")[0].strip()
    try:
        ipaddress.ip_address(host_part)
        return host_part.lower()
    except ValueError:
        pass
    if host_part.count(":") == 1:
        host_part = host_part.split(":", 1)[0]
    return host_part.strip().lower().rstrip(".")


def is_target_in_scope(target: str, policy: ScopePolicy) -> bool:
    """Valida se o alvo pertence aos blocos CIDR ou domínios autorizados no SoW."""
    host = extract_host(target)
    if not host:
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return any(ip_obj in ipaddress.ip_network(c, strict=False) for c in policy.allowed_cidrs)
    except ValueError:
        return any(host == d or host.endswith(f".{d}") for d in policy.allowed_domains)


def get_scope_policy(conn: sqlite3.Connection, project_name: str = "default") -> ScopePolicy:
    """Carrega política de escopo do projeto ou faz fallback para 'default'."""
    row = conn.execute(
        "SELECT allowed_cidrs_json, allowed_domains_json FROM scope_policies WHERE project_name = ?",
        (project_name,),
    ).fetchone()
    if not row and project_name != "default":
        row = conn.execute(
            "SELECT allowed_cidrs_json, allowed_domains_json FROM scope_policies WHERE project_name = 'default'"
        ).fetchone()
    if not row:
        return ScopePolicy()
    return ScopePolicy(
        allowed_cidrs=json.loads(row["allowed_cidrs_json"]),
        allowed_domains=json.loads(row["allowed_domains_json"]),
    )


def save_scope_policy(
    conn: sqlite3.Connection,
    policy: ScopePolicy,
    project_name: str = "default",
    actor: str = "api",
) -> ScopePolicy:
    """Persiste escopo no SQLite e grava evento na trilha audit_log."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO scope_policies (project_name, allowed_cidrs_json, allowed_domains_json, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(project_name) DO UPDATE SET
            allowed_cidrs_json = excluded.allowed_cidrs_json,
            allowed_domains_json = excluded.allowed_domains_json,
            updated_at = excluded.updated_at
        """,
        (
            project_name,
            json.dumps(policy.allowed_cidrs),
            json.dumps(policy.allowed_domains),
            now_iso,
        ),
    )
    record_audit(conn, actor, "UPDATE_SCOPE", "scope_policies", project_name, policy.model_dump())
    return policy
