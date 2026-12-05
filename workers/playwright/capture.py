"""Worker efêmero Playwright para captura isolada de evidências visuais HTTP/HTTPS."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

EVIDENCE_DIR = Path("/data/evidence").resolve()


def validate_url(url: str) -> str:
    parsed = urlsplit((url or "").strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"URL inválida ou esquema proibido: {url}")
    return url.strip()


def sanitize_out_name(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]", "_", (name or "").strip()).strip("._")
    if not clean:
        raise ValueError("Nome de saída inválido.")
    if clean.lower().endswith(".png"):
        clean = clean[:-4]
    return clean


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def capture_page(
    url: str,
    out_name: str,
    timeout_ms: int = 15000,
    full_page: bool = True,
    ignore_https_errors: bool = True,
) -> dict:
    from playwright.sync_api import sync_playwright

    valid_url = validate_url(url)
    stem = sanitize_out_name(out_name)
    png_path = (EVIDENCE_DIR / f"{stem}.png").resolve()
    meta_path = (EVIDENCE_DIR / f"{stem}.meta.json").resolve()
    if not png_path.is_relative_to(EVIDENCE_DIR):
        raise ValueError("Caminho de saída fora do diretório de evidências.")

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
        )
        context = browser.new_context(
            ignore_https_errors=ignore_https_errors,
            viewport={"width": 1366, "height": 768},
        )
        page = context.new_page()
        response = page.goto(valid_url, wait_until="networkidle", timeout=timeout_ms)
        page.screenshot(path=str(png_path), full_page=full_page)
        meta = {
            "url": valid_url,
            "final_url": page.url,
            "http_status": response.status if response else None,
            "page_title": page.title(),
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "filename": png_path.name,
            "sha256_raw": sha256_file(png_path),
        }
        browser.close()

    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Artextest Playwright Evidence Capture")
    parser.add_argument("--url", required=True)
    parser.add_argument("--out-name", required=True)
    parser.add_argument("--timeout-ms", type=int, default=15000)
    parser.add_argument("--no-full-page", action="store_true")
    parser.add_argument("--strict-tls", action="store_true")
    args = parser.parse_args()

    try:
        meta = capture_page(
            url=args.url,
            out_name=args.out_name,
            timeout_ms=args.timeout_ms,
            full_page=not args.no_full_page,
            ignore_https_errors=not args.strict_tls,
        )
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(meta, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
