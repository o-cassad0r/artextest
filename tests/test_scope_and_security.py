import sqlite3

import pytest
from fastapi import HTTPException

from db import get_db, init_db
from parsers import parse_burp_xml, parse_nmap_xml, resolve_evidence
from reports import resolve_report_file
from scope import ScopePolicy, extract_host, get_scope_policy, is_target_in_scope, save_scope_policy


def test_extract_host_variants():
    assert extract_host("http://10.10.10.20/admin") == "10.10.10.20"
    assert extract_host("https://API.Example.COM:8443/v1") == "api.example.com"
    assert extract_host("http://[::1]:8000/docs") == "::1"
    assert extract_host("[2001:db8::1]:443") == "2001:db8::1"
    assert extract_host("10.10.10.20:445") == "10.10.10.20"


def test_scope_cidr_and_domain_matching():
    policy = ScopePolicy(
        allowed_cidrs=["10.10.10.0/24", "2001:db8::/32"],
        allowed_domains=["*.alvo.com.br"],
    )
    assert is_target_in_scope("http://10.10.10.20/login", policy) is True
    assert is_target_in_scope("8.8.8.8", policy) is False
    assert is_target_in_scope("http://[2001:db8::5]:8080", policy) is True
    assert is_target_in_scope("https://app.alvo.com.br/api", policy) is True
    assert is_target_in_scope("https://alvo.com.br", policy) is True
    assert is_target_in_scope("https://fakealvo.com.br", policy) is False


def test_scope_persists_in_sqlite_and_audit_log_is_immutable(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEXTEST_DB_PATH", str(tmp_path / "custody.sqlite3"))
    init_db()

    with get_db() as conn:
        save_scope_policy(
            conn,
            ScopePolicy(allowed_cidrs=["192.168.50.0/24"], allowed_domains=["corp.local"]),
            project_name="proj-1",
            actor="tester",
        )

    with get_db() as conn:
        loaded = get_scope_policy(conn, "proj-1")
        assert loaded.allowed_cidrs == ["192.168.50.0/24"]
        assert loaded.allowed_domains == ["corp.local"]

        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_log SET action = 'TAMPERED'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_log")


def test_path_traversal_blocked(tmp_path, monkeypatch):
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    ev_dir.mkdir()
    rep_dir.mkdir()
    # Irmão com prefixo parecido para testar vulnerabilidade de startswith
    sibling = tmp_path / "evidence_evil"
    sibling.mkdir()
    (sibling / "secret.txt").write_text("secret", encoding="utf-8")

    monkeypatch.setenv("ARTEXTEST_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("ARTEXTEST_REPORTS_DIR", str(rep_dir))

    for bad_name in ("../evidence_evil/secret.txt", "..\\secret.txt", "sub/file.txt", "a\x00b"):
        with pytest.raises(HTTPException):
            resolve_evidence(bad_name)
        with pytest.raises(HTTPException):
            resolve_report_file(bad_name)


def test_xxe_rejected_by_parsers(tmp_path):
    xxe_file = tmp_path / "xxe.xml"
    xxe_file.write_text(
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<nmaprun><host><address addr='&xxe;'/></host></nmaprun>",
        encoding="utf-8",
    )
    policy = ScopePolicy()
    with pytest.raises(HTTPException) as exc1:
        parse_nmap_xml(xxe_file, policy)
    assert exc1.value.status_code == 400

    with pytest.raises(HTTPException) as exc2:
        parse_burp_xml(xxe_file, policy)
    assert exc2.value.status_code == 400
