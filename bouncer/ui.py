"""Self-contained pages: shared CSS and JS are inlined, nothing loads from elsewhere."""
from pathlib import Path

from fastapi.responses import HTMLResponse

HERE = Path(__file__).parent


def page(name: str) -> HTMLResponse:
    html = (HERE / name).read_text("utf-8")
    for shared in ("ui.css", "ui.js", "lab.css", "lab-scene.js", "lab.js"):
        html = html.replace(f"/*{shared}*/", (HERE / shared).read_text("utf-8"))
    return HTMLResponse(html, headers={
        "Content-Security-Policy":
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        "Cache-Control": "no-store"})
