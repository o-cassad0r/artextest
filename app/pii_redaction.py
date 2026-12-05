"""Sanitização irreversível de imagens (PII Redaction) com remoção de metadados via Pillow."""

import hashlib
import os
from pathlib import Path

from fastapi import HTTPException
from PIL import Image, ImageDraw, UnidentifiedImageError

Image.MAX_IMAGE_PIXELS = 40_000_000  # Prevenção contra decompression bombs
ALLOWED_FORMATS = {"PNG", "JPEG", "WEBP"}


def get_redacted_dir() -> Path:
    reports_dir = Path(os.getenv("ARTEXTEST_REPORTS_DIR", "/data/reports")).resolve()
    redacted_dir = reports_dir / "redacted"
    redacted_dir.mkdir(parents=True, exist_ok=True)
    return redacted_dir


def sha256_bytes_or_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def redact_screenshot(
    source_path: Path,
    dest_path: Path,
    boxes: list[dict],
) -> dict:
    """
    Aplica tarjas sólidas irreversíveis sobre regiões sensíveis e remove todos os metadados.
    Não altera o arquivo original (mantém integridade da evidência bruta).
    """
    try:
        with Image.open(source_path) as img:
            img.verify()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise HTTPException(status_code=400, detail=f"Imagem inválida ou bloqueada: {exc}") from exc

    with Image.open(source_path) as img:
        if img.format not in ALLOWED_FORMATS:
            raise HTTPException(status_code=400, detail=f"Formato não suportado: {img.format}")

        rgb_img = img.convert("RGB")
        width, height = rgb_img.size

        # Recria imagem limpa sem EXIF/tEXt/ICC/XMP
        clean_img = Image.new("RGB", (width, height))
        clean_img.putdata(list(rgb_img.getdata()))

    draw = ImageDraw.Draw(clean_img)
    applied_boxes: list[dict] = []

    for idx, box in enumerate(boxes):
        x = max(0, min(int(box.get("x", 0)), width))
        y = max(0, min(int(box.get("y", 0)), height))
        w = max(0, int(box.get("w", 0)))
        h = max(0, int(box.get("h", 0)))
        x2 = min(width, x + w)
        y2 = min(height, y + h)
        if x2 <= x or y2 <= y:
            continue

        label = str(box.get("label") or "REDACTED").strip()[:32]
        # Tarja sólida opaca (irreversível, diferente de blur)
        draw.rectangle([x, y, x2, y2], fill=(15, 23, 42))
        if (x2 - x) >= 48 and (y2 - y) >= 16:
            draw.text((x + 4, y + 3), f"[{label}]", fill=(248, 250, 252))

        applied_boxes.append({"index": idx, "x": x, "y": y, "w": x2 - x, "h": y2 - y, "label": label})

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    clean_img.save(str(dest_path), format="PNG", optimize=True)

    return {
        "width": width,
        "height": height,
        "boxes_applied": applied_boxes,
        "raw_sha256": sha256_bytes_or_file(source_path),
        "redacted_sha256": sha256_bytes_or_file(dest_path),
    }
