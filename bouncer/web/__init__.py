"""Self-contained pages: shared CSS and JS are inlined, nothing loads from elsewhere."""
import re
from pathlib import Path

from fastapi.responses import HTMLResponse

HERE = Path(__file__).parent
PAGES = {"/": "overview.html", "/tour": "tour.html", "/playground": "playground.html",
         "/control": "control.html", "/investigations": "investigations.html",
         "/developers": "developers.html", "/partners": "partners.html",
         "/lab": "lab.html"}  # /lab only sends old links to their new page


def page(name: str) -> HTMLResponse:
    html = re.sub(r"/\*([a-z-]+\.(?:css|js))\*/", lambda found: (HERE / found[1]).read_text("utf-8"),
                  (HERE / name).read_text("utf-8"))
    return HTMLResponse(html, headers={
        "Content-Security-Policy":
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        "Cache-Control": "no-store"})
