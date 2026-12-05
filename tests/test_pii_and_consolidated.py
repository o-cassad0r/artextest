import sys
from pathlib import Path

import pytest
from docx import Document
from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image, PngImagePlugin

from main import app
from pii_redaction import redact_screenshot


def test_redact_screenshot_destroys_pixels_and_strips_metadata(tmp_path):
    raw_path = tmp_path / "raw.png"
    out_path = tmp_path / "redacted.png"

    # Cria imagem branca com metadados PNG tEXt sensíveis
    img = Image.new("RGB", (200, 100), color=(255, 255, 255))
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Author", "nycko-secret-host")
    meta.add_text("Comment", "token=supersecret")
    img.save(str(raw_path), format="PNG", pnginfo=meta)

    res = redact_screenshot(
        raw_path,
        out_path,
        [{"x": 10, "y": 10, "w": 60, "h": 30, "label": "CPF"}],
    )
    assert res["width"] == 200
    assert res["height"] == 100
    assert res["raw_sha256"] != res["redacted_sha256"]
    assert len(res["boxes_applied"]) == 1

    with Image.open(out_path) as clean:
        # Metadados devem ter sido completamente removidos
        assert "Author" not in clean.info
        assert "Comment" not in clean.info
        # Pixel dentro da tarja deve ser escuro (15, 23, 42) e não branco (255, 255, 255)
        assert clean.getpixel((12, 12)) == (15, 23, 42)
        # Pixel fora da tarja permanece preservado
        assert clean.getpixel((180, 90)) == (255, 255, 255)


def test_redact_rejects_non_image_file(tmp_path):
    bad_file = tmp_path / "fake.png"
    bad_file.write_text("not a png image", encoding="utf-8")
    with pytest.raises(HTTPException) as exc:
        redact_screenshot(bad_file, tmp_path / "out.png", [])
    assert exc.value.status_code == 400


def test_api_redact_and_consolidated_project_report(tmp_path, monkeypatch):
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    ev_dir.mkdir()
    rep_dir.mkdir()
    monkeypatch.setenv("ARTEXTEST_DB_PATH", str(tmp_path / "custody.sqlite3"))
    monkeypatch.setenv("ARTEXTEST_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("ARTEXTEST_REPORTS_DIR", str(rep_dir))

    # Cria evidência JSONL e screenshot PNG
    (ev_dir / "scan.jsonl").write_text(
        '{"info":{"name":"Admin Panel","severity":"high"},"matched-at":"http://10.10.10.20/admin"}\n',
        encoding="utf-8",
    )
    img = Image.new("RGB", (320, 180), color=(240, 240, 240))
    img.save(str(ev_dir / "admin_print.png"), format="PNG")

    with TestClient(app) as c:
        ing = c.post("/ingest/nuclei/scan.jsonl?project_name=ProjVis")
        assert ing.status_code == 200

        red = c.post(
            "/evidences/screenshot/redact",
            json={
                "filename": "admin_print.png",
                "project_name": "ProjVis",
                "caption": "Tela de Admin com PII tarjado",
                "boxes": [{"x": 20, "y": 20, "w": 120, "h": 40, "label": "EMAIL"}],
            },
        )
        assert red.status_code == 200
        red_data = red.json()
        assert red_data["redacted_filename"].endswith(".png")

        img_resp = c.get(f"/evidences/screenshots/{red_data['redacted_filename']}/image")
        assert img_resp.status_code == 200
        assert img_resp.content.startswith(b"\x89PNG")

        cons = c.post("/reports/project/ProjVis")
        assert cons.status_code == 200
        cons_data = cons.json()
        assert cons_data["findings_count"] == 1
        assert cons_data["screenshots_count"] == 1

        pdf_path = rep_dir / cons_data["pdf_report"]
        docx_path = rep_dir / cons_data["docx_report"]
        assert pdf_path.is_file() and pdf_path.read_bytes().startswith(b"%PDF")
        assert docx_path.is_file()

        doc = Document(str(docx_path))
        assert len(doc.inline_shapes) == 1  # Imagem sanitizada embutida no DOCX


def test_playwright_capture_url_validation():
    worker_dir = Path("/workers/playwright")
    if not worker_dir.exists():
        pytest.skip("Worker directory not mounted in test container")
    sys.path.insert(0, str(worker_dir))
    from capture import sanitize_out_name, validate_url

    assert validate_url("https://10.10.10.20/login") == "https://10.10.10.20/login"
    with pytest.raises(ValueError):
        validate_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_url("javascript:alert(1)")
    assert sanitize_out_name("admin_panel.png") == "admin_panel"
