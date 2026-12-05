"""Artextest Core Orchestrator — FastAPI v0.6.0."""

import hashlib
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from db import get_db, init_db, record_audit
from parsers import (
    get_evidence_dir,
    parse_burp_xml,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    resolve_evidence,
    sha256_file,
)
from pii_redaction import get_redacted_dir, redact_screenshot
from reports import (
    build_delivery_bundle,
    compile_typst_pdf,
    generate_docx_report,
    get_reports_dir,
    resolve_redacted_file,
    resolve_report_file,
    sanitize_stem,
)
from scope import ScopePolicy, get_scope_policy, save_scope_policy

APP_VERSION = "0.6.0"
STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Artextest — Pentest Orchestrator Core", version=APP_VERSION, lifespan=lifespan)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    # Swagger UI (/docs) precisa de inline script/style; a UI principal (/) usa CSP estrita 'self'
    if not request.url.path.startswith(("/docs", "/openapi.json", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data: blob:; "
            "object-src 'none'; "
            "frame-ancestors 'self';"
        )
    return response


class ProjectCreate(BaseModel):
    name: str
    client: str = ""
    description: str = ""


class RedactBox(BaseModel):
    x: int = Field(ge=0)
    y: int = Field(ge=0)
    w: int = Field(gt=0)
    h: int = Field(gt=0)
    label: str = "REDACTED"


class ScreenshotRedactRequest(BaseModel):
    filename: str
    project_name: str = "Lab Assessment"
    caption: str = ""
    finding_id: int | None = None
    boxes: list[RedactBox] = Field(default_factory=list)


def _run_ingestion(
    filename: str,
    project_name: str,
    source_tool: str,
    parser_fn: Callable,
    stem_prefix: str = "",
) -> dict:
    """Executa ingestão segura: valida caminho, calcula SHA-256, filtra escopo, gera PDF+DOCX e persiste."""
    file_path = resolve_evidence(filename)
    evidence_hash = sha256_file(file_path)

    with get_db() as conn:
        policy = get_scope_policy(conn, project_name)

    findings, skipped = parser_fn(file_path, policy)
    now_iso = datetime.now(timezone.utc).isoformat()
    safe_stem = sanitize_stem(f"{stem_prefix}{file_path.stem}")
    pdf_name = f"report_{safe_stem}.pdf"
    docx_name = f"report_{safe_stem}.docx"

    payload = {
        "project": project_name,
        "source_tool": source_tool,
        "evidence_file": filename,
        "generated_at": now_iso,
        "evidence_sha256": evidence_hash,
        "out_of_scope_skipped": skipped,
        "findings": findings,
        "screenshots": [],
    }

    reports_dir = get_reports_dir()
    compile_typst_pdf(payload, reports_dir / pdf_name)
    generate_docx_report(payload, reports_dir / docx_name)

    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO ingestions (
                project_name, source_tool, filename, sha256, ingested_at,
                pdf_report, docx_report, out_of_scope_skipped
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (project_name, source_tool, filename, evidence_hash, now_iso, pdf_name, docx_name, skipped),
        )
        ing_id = cur.lastrowid
        conn.executemany(
            "INSERT INTO findings (ingestion_id, severity, title, target, cwe, evidence_detail) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    ing_id,
                    f["severity"],
                    f["title"],
                    f["target"],
                    f.get("cwe", ""),
                    f.get("evidence_detail", ""),
                )
                for f in findings
            ],
        )
        record_audit(
            conn,
            "api",
            "INGEST_EVIDENCE",
            "ingestions",
            ing_id,
            {
                "project_name": project_name,
                "source_tool": source_tool,
                "filename": filename,
                "sha256": evidence_hash,
                "in_scope_findings": len(findings),
                "out_of_scope_skipped": skipped,
            },
        )

    return {
        "ingestion_id": ing_id,
        "project_name": project_name,
        "source_tool": source_tool,
        "evidence_file": filename,
        "sha256": evidence_hash,
        "in_scope_findings": len(findings),
        "out_of_scope_skipped": skipped,
        "pdf_report": pdf_name,
        "docx_report": docx_name,
    }


def _collect_project_report_data(project_name: str) -> tuple[list[dict], list[dict], list[dict], dict]:
    with get_db() as conn:
        ing_rows = conn.execute(
            "SELECT * FROM ingestions WHERE project_name = ? ORDER BY id ASC",
            (project_name,),
        ).fetchall()
        finding_rows = conn.execute(
            """
            SELECT f.id, f.severity, f.title, f.target, f.cwe, f.evidence_detail
            FROM findings f
            JOIN ingestions i ON f.ingestion_id = i.id
            WHERE i.project_name = ?
            ORDER BY f.id ASC
            """,
            (project_name,),
        ).fetchall()
        sc_rows = conn.execute(
            "SELECT * FROM evidence_screenshots WHERE project_name = ? ORDER BY id ASC",
            (project_name,),
        ).fetchall()

    ingestions = [dict(r) for r in ing_rows]
    findings = [dict(r) for r in finding_rows]
    screenshots = [dict(r) for r in sc_rows]
    skipped_total = sum(int(r["out_of_scope_skipped"] or 0) for r in ingestions)

    manifest_src = json.dumps(
        [{"file": r["filename"], "sha256": r["sha256"]} for r in ingestions]
        + [{"file": s["redacted_filename"], "sha256": s["redacted_sha256"]} for s in screenshots],
        sort_keys=True,
    )
    bundle_sha256 = hashlib.sha256(manifest_src.encode("utf-8")).hexdigest()

    payload = {
        "project": project_name,
        "source_tool": f"consolidado ({len(ingestions)} ingestões)",
        "evidence_file": ", ".join(r["filename"] for r in ingestions) or "—",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evidence_sha256": bundle_sha256,
        "out_of_scope_skipped": skipped_total,
        "findings": findings,
        "screenshots": screenshots,
    }
    return ingestions, findings, screenshots, payload


@app.get("/", include_in_schema=False)
def serve_ui():
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Interface web não encontrada.")
    return FileResponse(path=str(index_file), media_type="text/html")


@app.get("/health")
def health():
    from db import get_db_path

    db_path = get_db_path()
    with get_db() as conn:
        scope = get_scope_policy(conn, "default")
    return {
        "status": "ok",
        "version": APP_VERSION,
        "db_exists": db_path.exists(),
        "scope": scope.model_dump(),
    }


@app.get("/evidence-files")
def list_evidence_files():
    """Lista arquivos regulares disponíveis em /data/evidence para ingestão e redação."""
    ev_dir = get_evidence_dir()
    if not ev_dir.is_dir():
        return []
    files = []
    for entry in sorted(ev_dir.iterdir(), key=lambda p: p.name.lower()):
        if entry.is_file() and not entry.name.startswith("."):
            files.append(
                {
                    "filename": entry.name,
                    "ext": entry.suffix.lower(),
                    "size_bytes": entry.stat().st_size,
                }
            )
    return files


@app.get("/evidences/raw/{filename}/image")
def get_raw_evidence_image(filename: str):
    """Serve imagem bruta de /data/evidence exclusivamente para seleção de tarjas no Redator PII."""
    file_path = resolve_evidence(filename)
    ext_map = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
    media_type = ext_map.get(file_path.suffix.lower())
    if not media_type:
        raise HTTPException(status_code=400, detail="Arquivo não é uma imagem suportada.")
    return FileResponse(path=str(file_path), media_type=media_type, filename=file_path.name)


@app.get("/scope")
def read_scope(project_name: str = "default"):
    with get_db() as conn:
        scope = get_scope_policy(conn, project_name)
    return {"project_name": project_name, "scope": scope.model_dump()}


@app.post("/scope")
def update_scope(policy: ScopePolicy, project_name: str = "default"):
    with get_db() as conn:
        saved = save_scope_policy(conn, policy, project_name=project_name)
    return {"status": "updated", "project_name": project_name, "scope": saved.model_dump()}


@app.get("/projects")
def list_projects():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.post("/projects")
def create_project(project: ProjectCreate):
    name = project.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Nome do projeto é obrigatório.")
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO projects (name, client, description, created_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                client = excluded.client,
                description = excluded.description
            """,
            (name, project.client.strip(), project.description.strip(), now_iso),
        )
        row = conn.execute("SELECT * FROM projects WHERE name = ?", (name,)).fetchone()
        record_audit(conn, "api", "UPSERT_PROJECT", "projects", row["id"], {"name": name})
    return dict(row)


@app.post("/evidences/screenshot/redact")
def redact_evidence_screenshot(req: ScreenshotRedactRequest):
    """Sanitiza screenshot bruto aplicando tarjas sólidas irreversíveis e removendo metadados."""
    src_path = resolve_evidence(req.filename)
    now_iso = datetime.now(timezone.utc).isoformat()
    safe_stem = sanitize_stem(src_path.stem)
    redacted_name = f"redacted_{safe_stem}_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}.png"
    dest_path = get_redacted_dir() / redacted_name

    result = redact_screenshot(src_path, dest_path, [b.model_dump() for b in req.boxes])
    caption = req.caption.strip() or req.filename

    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO evidence_screenshots (
                project_name, finding_id, raw_filename, raw_sha256,
                redacted_filename, redacted_sha256, caption, boxes_json,
                width, height, created_at_utc
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                req.project_name,
                req.finding_id,
                req.filename,
                result["raw_sha256"],
                redacted_name,
                result["redacted_sha256"],
                caption,
                json.dumps(result["boxes_applied"]),
                result["width"],
                result["height"],
                now_iso,
            ),
        )
        sc_id = cur.lastrowid
        record_audit(
            conn,
            "api",
            "REDACT_SCREENSHOT",
            "evidence_screenshots",
            sc_id,
            {
                "project_name": req.project_name,
                "raw_filename": req.filename,
                "raw_sha256": result["raw_sha256"],
                "redacted_filename": redacted_name,
                "redacted_sha256": result["redacted_sha256"],
                "boxes_count": len(result["boxes_applied"]),
            },
        )

    return {
        "screenshot_id": sc_id,
        "project_name": req.project_name,
        "raw_filename": req.filename,
        "raw_sha256": result["raw_sha256"],
        "redacted_filename": redacted_name,
        "redacted_sha256": result["redacted_sha256"],
        "width": result["width"],
        "height": result["height"],
        "boxes_applied": result["boxes_applied"],
    }


@app.get("/evidences/screenshots")
def list_screenshots(project_name: str | None = None):
    with get_db() as conn:
        if project_name:
            rows = conn.execute(
                "SELECT * FROM evidence_screenshots WHERE project_name = ? ORDER BY id DESC",
                (project_name,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM evidence_screenshots ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.get("/evidences/screenshots/{filename}/image")
def get_redacted_screenshot_image(filename: str):
    file_path = resolve_redacted_file(filename)
    return FileResponse(path=str(file_path), media_type="image/png", filename=file_path.name)


@app.post("/reports/project/{project_name}")
def compile_consolidated_project_report(project_name: str):
    """Gera relatório consolidado (PDF + DOCX) do projeto com achados e screenshots sanitizados."""
    _ingestions, findings, screenshots, payload = _collect_project_report_data(project_name)
    safe_stem = sanitize_stem(f"project_{project_name}")
    pdf_name = f"report_{safe_stem}.pdf"
    docx_name = f"report_{safe_stem}.docx"

    reports_dir = get_reports_dir()
    compile_typst_pdf(payload, reports_dir / pdf_name)
    generate_docx_report(payload, reports_dir / docx_name)

    with get_db() as conn:
        record_audit(
            conn,
            "api",
            "GENERATE_PROJECT_REPORT",
            "projects",
            project_name,
            {
                "pdf_report": pdf_name,
                "docx_report": docx_name,
                "findings_count": len(findings),
                "screenshots_count": len(screenshots),
                "bundle_sha256": payload["evidence_sha256"],
            },
        )

    return {
        "project_name": project_name,
        "findings_count": len(findings),
        "screenshots_count": len(screenshots),
        "bundle_sha256": payload["evidence_sha256"],
        "pdf_report": pdf_name,
        "docx_report": docx_name,
    }


@app.get("/reports/project/{project_name}/bundle")
def download_project_delivery_bundle(project_name: str):
    """Compila pacote de entrega (.zip) com PDF, DOCX, screenshots sanitizados e manifesto SHA-256."""
    ingestions, _findings, screenshots, payload = _collect_project_report_data(project_name)
    safe_stem = sanitize_stem(f"project_{project_name}")
    reports_dir = get_reports_dir()
    pdf_path = reports_dir / f"report_{safe_stem}.pdf"
    docx_path = reports_dir / f"report_{safe_stem}.docx"
    zip_path = reports_dir / f"bundle_{safe_stem}.zip"

    compile_typst_pdf(payload, pdf_path)
    generate_docx_report(payload, docx_path)
    bundle_meta = build_delivery_bundle(project_name, pdf_path, docx_path, ingestions, screenshots, zip_path)

    with get_db() as conn:
        record_audit(
            conn,
            "api",
            "EXPORT_DELIVERY_BUNDLE",
            "projects",
            project_name,
            {
                "bundle_filename": bundle_meta["bundle_filename"],
                "bundle_sha256": bundle_meta["bundle_sha256"],
            },
        )

    return FileResponse(path=str(zip_path), media_type="application/zip", filename=zip_path.name)


@app.get("/history/ingestions")
def list_ingestions(project_name: str | None = None):
    with get_db() as conn:
        if project_name:
            rows = conn.execute(
                "SELECT * FROM ingestions WHERE project_name = ? ORDER BY id DESC",
                (project_name,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM ingestions ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.get("/history/findings")
def list_findings(project_name: str | None = None):
    with get_db() as conn:
        if project_name:
            rows = conn.execute(
                """
                SELECT f.id, i.project_name, i.source_tool, f.severity, f.title, f.target, f.cwe, f.evidence_detail
                FROM findings f
                JOIN ingestions i ON f.ingestion_id = i.id
                WHERE i.project_name = ?
                ORDER BY f.id DESC
                """,
                (project_name,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT f.id, i.project_name, i.source_tool, f.severity, f.title, f.target, f.cwe, f.evidence_detail
                FROM findings f
                JOIN ingestions i ON f.ingestion_id = i.id
                ORDER BY f.id DESC
                """
            ).fetchall()
    return [dict(r) for r in rows]


@app.get("/history/audit")
def list_audit_log(limit: int = 100):
    bounded = max(1, min(limit, 500))
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (bounded,)).fetchall()
    return [dict(r) for r in rows]


@app.get("/reports/{filename}")
def download_report(filename: str):
    file_path = resolve_report_file(filename)
    return FileResponse(path=str(file_path), filename=file_path.name)


@app.post("/ingest/nuclei/{filename}")
def ingest_nuclei(filename: str, project_name: str = "Lab Assessment"):
    return _run_ingestion(filename, project_name, "nuclei", parse_nuclei_jsonl)


@app.post("/ingest/nmap/{filename}")
def ingest_nmap(filename: str, project_name: str = "Nmap Recon"):
    return _run_ingestion(filename, project_name, "nmap", parse_nmap_xml, stem_prefix="nmap_")


@app.post("/ingest/burp/{filename}")
def ingest_burp(filename: str, project_name: str = "Burp Audit"):
    return _run_ingestion(filename, project_name, "burp", parse_burp_xml, stem_prefix="burp_")
