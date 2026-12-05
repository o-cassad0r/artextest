"""Compilação paralela de relatórios técnicos em PDF (Typst), DOCX (python-docx) e pacote ZIP com manifesto SHA-256."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Inches, Pt, RGBColor
from fastapi import HTTPException

from pii_redaction import get_redacted_dir

TEMPLATE_PATH = Path(__file__).resolve().parent / "report_template.typ"


def get_reports_dir() -> Path:
    return Path(os.getenv("ARTEXTEST_REPORTS_DIR", "/data/reports")).resolve()


def sanitize_stem(stem: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", stem or "report").strip("._")
    return clean or "report"


def resolve_report_file(filename: str) -> Path:
    """Resolve arquivo de relatório dentro de REPORTS_DIR bloqueando path traversal."""
    if not filename or "\x00" in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="Nome de relatório inválido.")
    reports_dir = get_reports_dir()
    file_path = (reports_dir / filename).resolve()
    if not file_path.is_relative_to(reports_dir) or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Relatório não encontrado.")
    return file_path


def resolve_redacted_file(filename: str) -> Path:
    """Resolve imagem sanitizada dentro de REPORTS_DIR/redacted bloqueando path traversal."""
    if not filename or "\x00" in filename or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="Nome de imagem inválido.")
    redacted_dir = get_redacted_dir()
    file_path = (redacted_dir / filename).resolve()
    if not file_path.is_relative_to(redacted_dir) or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Imagem sanitizada não encontrada.")
    return file_path


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compile_typst_pdf(payload: dict, pdf_out: Path) -> None:
    """Compila PDF via Typst em diretório temporário isolado por requisição (compatível com read_only)."""
    pdf_out.parent.mkdir(parents=True, exist_ok=True)
    tmp_base = Path("/tmp") if Path("/tmp").exists() else None
    with tempfile.TemporaryDirectory(dir=str(tmp_base) if tmp_base else None) as tmp_dir:
        tmp_path = Path(tmp_dir)
        typ_target = tmp_path / "report_template.typ"
        json_target = tmp_path / "report_data.json"
        shutil.copyfile(TEMPLATE_PATH, typ_target)

        screenshots = payload.get("screenshots") or []
        if screenshots:
            img_dir = tmp_path / "images"
            img_dir.mkdir(exist_ok=True)
            redacted_dir = get_redacted_dir()
            for sc in screenshots:
                rname = sc.get("redacted_filename")
                if rname:
                    src = (redacted_dir / rname).resolve()
                    if src.is_relative_to(redacted_dir) and src.is_file():
                        shutil.copyfile(src, img_dir / rname)

        json_target.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        subprocess.run(
            ["typst", "compile", "--root", str(tmp_path), str(typ_target), str(pdf_out)],
            check=True,
        )


def _set_cell_bg(cell, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tc_pr.append(shd)


def generate_docx_report(payload: dict, docx_out: Path) -> None:
    """Gera relatório editável .docx com cadeia de custódia, achados e screenshots sanitizados."""
    docx_out.parent.mkdir(parents=True, exist_ok=True)
    doc = Document()

    for section in doc.sections:
        section.top_margin = Inches(0.9)
        section.bottom_margin = Inches(0.9)
        section.left_margin = Inches(0.9)
        section.right_margin = Inches(0.9)

    primary = RGBColor(15, 23, 42)
    muted = RGBColor(71, 85, 105)

    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r_title = title_p.add_run("Relatório Técnico de Pentest & Cadeia de Custódia")
    r_title.font.name = "Calibri"
    r_title.font.size = Pt(18)
    r_title.font.bold = True
    r_title.font.color.rgb = primary

    meta_p = doc.add_paragraph()
    meta_lines = [
        ("Projeto: ", payload.get("project", "")),
        ("Ferramenta / Escopo: ", payload.get("source_tool", "")),
        ("Arquivo / Origem: ", payload.get("evidence_file", "")),
        ("Data de Geração (UTC): ", payload.get("generated_at", "")),
        ("Hash SHA-256: ", payload.get("evidence_sha256", "")),
        ("Registros fora de escopo filtrados: ", str(payload.get("out_of_scope_skipped", 0))),
    ]
    for idx, (label, val) in enumerate(meta_lines):
        r_lbl = meta_p.add_run(label)
        r_lbl.bold = True
        r_lbl.font.size = Pt(10)
        r_val = meta_p.add_run(str(val) + ("\n" if idx < len(meta_lines) - 1 else ""))
        r_val.font.size = Pt(10)
        r_val.font.color.rgb = muted

    findings = payload.get("findings") or []
    sev_counts = Counter(f.get("severity", "INFO") for f in findings)

    h_sum = doc.add_heading("1. Resumo por Severidade", level=2)
    for run in h_sum.runs:
        run.font.color.rgb = primary

    if sev_counts:
        summary_p = doc.add_paragraph()
        summary_p.add_run(
            " | ".join(f"{sev}: {cnt}" for sev, cnt in sorted(sev_counts.items()))
        ).font.size = Pt(10)
    else:
        doc.add_paragraph("Nenhum achado dentro do escopo autorizado.")

    h_find = doc.add_heading(f"2. Achados Validados ({len(findings)})", level=2)
    for run in h_find.runs:
        run.font.color.rgb = primary

    if findings:
        table = doc.add_table(rows=1, cols=3)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.style = "Table Grid"
        headers = ["Severidade", "Título", "Alvo"]
        for i, h_text in enumerate(headers):
            cell = table.rows[0].cells[i]
            _set_cell_bg(cell, "1E293B")
            p = cell.paragraphs[0]
            r = p.add_run(h_text)
            r.bold = True
            r.font.size = Pt(9.5)
            r.font.color.rgb = RGBColor(255, 255, 255)

        for idx, item in enumerate(findings):
            row = table.add_row()
            bg = "F8FAFC" if idx % 2 == 1 else "FFFFFF"
            vals = [
                str(item.get("severity", "INFO")),
                str(item.get("title", "")),
                str(item.get("target", "")),
            ]
            for i, val in enumerate(vals):
                cell = row.cells[i]
                _set_cell_bg(cell, bg)
                p = cell.paragraphs[0]
                r = p.add_run(val)
                r.font.size = Pt(9)

    screenshots = payload.get("screenshots") or []
    if screenshots:
        h_sc = doc.add_heading(f"3. Evidências Visuais Sanitizadas ({len(screenshots)})", level=2)
        for run in h_sc.runs:
            run.font.color.rgb = primary

        redacted_dir = get_redacted_dir()
        for sc in screenshots:
            cap_p = doc.add_paragraph()
            r_cap = cap_p.add_run(sc.get("caption") or sc.get("raw_filename", "Evidência"))
            r_cap.bold = True
            r_cap.font.size = Pt(10)

            meta_sc = doc.add_paragraph()
            r_meta = meta_sc.add_run(
                f"Arquivo original: {sc.get('raw_filename')} (SHA-256: {sc.get('raw_sha256')})\n"
                f"Arquivo sanitizado: {sc.get('redacted_filename')} (SHA-256: {sc.get('redacted_sha256')})"
            )
            r_meta.font.size = Pt(8.5)
            r_meta.font.color.rgb = muted

            img_path = (redacted_dir / str(sc.get("redacted_filename", ""))).resolve()
            if img_path.is_relative_to(redacted_dir) and img_path.is_file():
                doc.add_picture(str(img_path), width=Inches(6.2))

    doc.save(str(docx_out))


def build_delivery_bundle(
    project_name: str,
    pdf_path: Path,
    docx_path: Path,
    ingestions: list[dict],
    screenshots: list[dict],
    zip_out: Path,
) -> dict:
    """Empacota PDF, DOCX, screenshots sanitizados e manifesto SHA-256 em um arquivo ZIP."""
    zip_out.parent.mkdir(parents=True, exist_ok=True)
    redacted_dir = get_redacted_dir()

    manifest = {
        "project_name": project_name,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "deliverables": {
            pdf_path.name: _sha256_file(pdf_path),
            docx_path.name: _sha256_file(docx_path),
        },
        "ingestions": [
            {
                "filename": r.get("filename"),
                "source_tool": r.get("source_tool"),
                "sha256": r.get("sha256"),
                "ingested_at": r.get("ingested_at"),
            }
            for r in ingestions
        ],
        "screenshots": [
            {
                "raw_filename": s.get("raw_filename"),
                "raw_sha256": s.get("raw_sha256"),
                "redacted_filename": s.get("redacted_filename"),
                "redacted_sha256": s.get("redacted_sha256"),
            }
            for s in screenshots
        ],
    }

    with zipfile.ZipFile(str(zip_out), mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(str(pdf_path), arcname=pdf_path.name)
        zf.write(str(docx_path), arcname=docx_path.name)
        zf.writestr("manifest_sha256.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        for sc in screenshots:
            rname = sc.get("redacted_filename")
            if rname:
                src = (redacted_dir / rname).resolve()
                if src.is_relative_to(redacted_dir) and src.is_file():
                    zf.write(str(src), arcname=f"screenshots_sanitizados/{rname}")

    return {"bundle_filename": zip_out.name, "bundle_sha256": _sha256_file(zip_out), "manifest": manifest}
