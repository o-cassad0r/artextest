import io
import json
import zipfile

from fastapi.testclient import TestClient
from PIL import Image

from main import app


def test_ui_and_strict_csp_offline(tmp_path, monkeypatch):
    monkeypatch.setenv("ARTEXTEST_DB_PATH", str(tmp_path / "custody.sqlite3"))
    monkeypatch.setenv("ARTEXTEST_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("ARTEXTEST_REPORTS_DIR", str(tmp_path / "reports"))
    (tmp_path / "evidence").mkdir()
    (tmp_path / "reports").mkdir()

    with TestClient(app) as c:
        res = c.get("/")
        assert res.status_code == 200
        csp = res.headers.get("content-security-policy", "")
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp
        assert "cdn." not in res.text

        assert c.get("/static/styles.css").status_code == 200
        assert c.get("/static/app.js").status_code == 200


def test_evidence_listing_and_delivery_bundle_zip(tmp_path, monkeypatch):
    ev_dir = tmp_path / "evidence"
    rep_dir = tmp_path / "reports"
    ev_dir.mkdir()
    rep_dir.mkdir()
    monkeypatch.setenv("ARTEXTEST_DB_PATH", str(tmp_path / "custody.sqlite3"))
    monkeypatch.setenv("ARTEXTEST_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("ARTEXTEST_REPORTS_DIR", str(rep_dir))

    (ev_dir / "scan.jsonl").write_text(
        '{"info":{"name":"Exposed Metrics","severity":"medium"},"matched-at":"http://10.10.10.20/metrics"}\n',
        encoding="utf-8",
    )
    Image.new("RGB", (160, 90), color=(250, 250, 250)).save(str(ev_dir / "metrics.png"), format="PNG")

    with TestClient(app) as c:
        files_res = c.get("/evidence-files")
        assert files_res.status_code == 200
        names = {f["filename"] for f in files_res.json()}
        assert {"scan.jsonl", "metrics.png"} <= names

        # Rejeita arquivo não-imagem no endpoint de imagem bruta
        assert c.get("/evidences/raw/scan.jsonl/image").status_code == 400
        assert c.get("/evidences/raw/metrics.png/image").status_code == 200

        assert c.post("/ingest/nuclei/scan.jsonl?project_name=BundleProj").status_code == 200
        assert (
            c.post(
                "/evidences/screenshot/redact",
                json={
                    "filename": "metrics.png",
                    "project_name": "BundleProj",
                    "caption": "Metrics mascarado",
                    "boxes": [{"x": 5, "y": 5, "w": 40, "h": 20, "label": "IP"}],
                },
            ).status_code
            == 200
        )

        bundle_res = c.get("/reports/project/BundleProj/bundle")
        assert bundle_res.status_code == 200
        assert bundle_res.headers["content-type"] == "application/zip"

        with zipfile.ZipFile(io.BytesIO(bundle_res.content), "r") as zf:
            znames = zf.namelist()
            assert "report_project_BundleProj.pdf" in znames
            assert "report_project_BundleProj.docx" in znames
            assert "manifest_sha256.json" in znames
            assert any(n.startswith("screenshots_sanitizados/") for n in znames)
            manifest = json.loads(zf.read("manifest_sha256.json"))
            assert manifest["project_name"] == "BundleProj"
            assert len(manifest["ingestions"]) == 1
            assert len(manifest["screenshots"]) == 1
