import hashlib
import json

import pytest
from docx import Document
from fastapi.testclient import TestClient

from main import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    ev_dir.mkdir()
    rep_dir.mkdir()
    monkeypatch.setenv("ARTEXTEST_DB_PATH", str(tmp_path / "custody.sqlite3"))
    monkeypatch.setenv("ARTEXTEST_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("ARTEXTEST_REPORTS_DIR", str(rep_dir))

    with TestClient(app) as c:
        yield c, ev_dir, rep_dir


def test_health_and_persistent_scope(client):
    c, _, _ = client
    res = c.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["db_exists"] is True
    assert body["scope"]["allowed_cidrs"] == ["10.10.10.0/24"]

    upd = c.post(
        "/scope?project_name=Acme",
        json={"allowed_cidrs": ["172.16.0.0/16"], "allowed_domains": ["acme.local"]},
    )
    assert upd.status_code == 200
    got = c.get("/scope?project_name=Acme")
    assert got.status_code == 200
    assert got.json()["scope"]["allowed_cidrs"] == ["172.16.0.0/16"]
    assert got.json()["scope"]["allowed_domains"] == ["acme.local"]


def test_ingest_generates_pdf_docx_and_audit(client):
    c, ev_dir, rep_dir = client
    ev_file = ev_dir / "scan_demo.jsonl"
    raw_content = json.dumps(
        {
            "template-id": "ssh-weak-algo",
            "info": {"name": "Algoritmo SSH Fraco", "severity": "medium"},
            "matched-at": "10.10.10.30:22",
        }
    )
    ev_file.write_text(raw_content, encoding="utf-8")
    expected_hash = hashlib.sha256(raw_content.encode("utf-8")).hexdigest()

    res = c.post("/ingest/nuclei/scan_demo.jsonl?project_name=Demo")
    assert res.status_code == 200
    data = res.json()
    assert data["sha256"] == expected_hash
    assert data["in_scope_findings"] == 1

    pdf_path = rep_dir / data["pdf_report"]
    docx_path = rep_dir / data["docx_report"]
    assert pdf_path.is_file() and pdf_path.read_bytes().startswith(b"%PDF")
    assert docx_path.is_file()

    doc = Document(str(docx_path))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    assert expected_hash in full_text
    assert "Demo" in full_text

    dl_pdf = c.get(f"/reports/{data['pdf_report']}")
    dl_docx = c.get(f"/reports/{data['docx_report']}")
    assert dl_pdf.status_code == 200
    assert dl_docx.status_code == 200

    audit = c.get("/history/audit").json()
    assert any(entry["action"] == "INGEST_EVIDENCE" for entry in audit)
