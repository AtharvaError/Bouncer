"""The demo on a public web address. Each visitor gets a private copy that closes when idle.

    PORT=8800 python -m bouncer.hosted

To fit a small free server, a visitor's programs run as threads of this one process. They
still talk over HTTP with their own keys and passwords, but nothing isolates them from each
other. The downloaded demo runs them as separate processes.
"""
import os
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from . import serve, showcase
from .core.trace import send_run
from .lab import demo as lab_demo
from .partners import demo as partner_demo
from .web import page

COOKIE = "bouncer_visitor"
MAX_VISITORS = int(os.environ.get("BOUNCER_VISITORS", "15"))
IDLE = 15 * 60          # a quiet copy is closed after this
IDLE_WHEN_FULL = 3 * 60  # or after this, if someone else is waiting
AI_TRIES = 6            # per copy; the free AI plan allows about 100 a day in total
MAX_BODY = 10_000
OPENING = threading.Lock()  # one at a time: on a small server, all at once is slower for everyone


class ThreadStack:
    """Same job as stack.Stack, with threads in place of processes."""

    def __init__(self):
        self.running: list[tuple[uvicorn.Server, threading.Thread, httpx.Client]] = []

    def start(self, role: str, port: int, **settings) -> httpx.Client:
        app = serve.build(role, lambda name: str(settings[name]))
        server = uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=port, log_level="warning", timeout_graceful_shutdown=2))
        thread = threading.Thread(target=server.run, daemon=True)
        client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=15, trust_env=False,
                              event_hooks={"request": [send_run]})
        self.running.append((server, thread, client))
        thread.start()
        # Ask our own server object: another visitor's program could answer on a clashing port.
        deadline = time.monotonic() + 60
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(f"{role} did not start")
            time.sleep(0.05)
        return client

    def stop(self) -> None:
        for server, _, client in self.running:
            client.close()
            server.should_exit = True
        for _, thread, _ in self.running:
            thread.join(10)


@dataclass
class Visitor:
    lock: threading.Lock = field(default_factory=threading.Lock)
    seen: float = 0.0
    busy: int = 0
    worlds: dict = field(default_factory=dict)  # "invoice" / "partners" / "lab" -> (world, app)

    def app(self, part: str, create: bool):
        with self.lock:
            if part not in self.worlds and create:
                with OPENING:
                    self.worlds[part] = self._open(part)
            return self.worlds[part][1] if part in self.worlds else None

    def _open(self, part: str):
        if part != "invoice":
            demo = partner_demo if part == "partners" else lab_demo
            world = (partner_demo.PartnerWorld(ThreadStack, show_codes=True) if part == "partners"
                     else lab_demo.Lab(ThreadStack, online=True))
            app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
            app.include_router(demo.router(world, showcase.OURS))
            return world, app
        world = showcase.World(ThreadStack, ai_tries=AI_TRIES)
        return world, showcase.create_app(world)

    def close(self) -> None:
        with self.lock:
            for world, _ in self.worlds.values():
                world.stop()
            self.worlds.clear()


class Visitors:
    def __init__(self, clock=time.monotonic):
        self.lock, self.clock, self.open = threading.Lock(), clock, {}

    def enter(self, name: str) -> Visitor | None:
        """This visitor's copy, or None if every place is taken."""
        closing = []
        with self.lock:
            if name not in self.open:
                closing = self._leave(IDLE)
                if len(self.open) >= MAX_VISITORS:
                    closing += self._leave(IDLE_WHEN_FULL, 1)
                if len(self.open) < MAX_VISITORS:
                    self.open[name] = Visitor()
            visitor = self.open.get(name)
            if visitor:
                visitor.busy, visitor.seen = visitor.busy + 1, self.clock()
        for old in closing:
            old.close()
        return visitor

    def exit(self, visitor: Visitor) -> None:
        with self.lock:
            visitor.busy, visitor.seen = visitor.busy - 1, self.clock()

    def _leave(self, idle: float, most: int | None = None) -> list[Visitor]:
        quiet = sorted((v.seen, name) for name, v in self.open.items()
                       if not v.busy and self.clock() - v.seen > idle)
        return [self.open.pop(name) for _, name in quiet[:most]]

    def sweep(self) -> None:
        with self.lock:
            closing = self._leave(IDLE)
        for old in closing:
            old.close()

    def close_all(self) -> None:
        with self.lock:
            closing, self.open = list(self.open.values()), {}
        for old in closing:
            old.close()


def create_app(visitors: Visitors | None = None) -> FastAPI:
    visitors = visitors or Visitors()
    done = threading.Event()

    def keep_tidy():
        while not done.wait(60):
            visitors.sweep()

    @asynccontextmanager
    async def lifespan(_app):
        threading.Thread(target=keep_tidy, daemon=True).start()
        yield
        done.set()
        await run_in_threadpool(visitors.close_all)

    app = FastAPI(title="Bouncer online demo", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    def welcome(request: Request, name: str):
        response = page(name)
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", request.cookies.get(COOKIE, "")):
            response.set_cookie(COOKIE, secrets.token_urlsafe(32), httponly=True, secure=True,
                                samesite="lax")
        return response

    @app.get("/")
    def home(request: Request):
        return welcome(request, "showcase.html")

    @app.get("/partners")
    def partners(request: Request):
        return welcome(request, "partners.html")

    @app.get("/lab")
    def lab(request: Request):
        return welcome(request, "lab.html")

    @app.get("/health")
    def health():
        return {"ok": True}

    class Api:
        """Hands each /api request to its visitor's own copy of the demo."""

        async def __call__(self, scope, receive, send):
            request = Request(scope)
            status = None
            name = request.cookies.get(COOKIE, "")
            size = request.headers.get("content-length", "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", name):
                status = 403
            elif request.method != "GET" and not (size.isdecimal() and int(size) <= MAX_BODY):
                status = 413
            if status is None:
                path = scope["path"]
                part = path.split("/")[2] if path.startswith(("/api/partners/", "/api/lab/")) else "invoice"
                # Only loading a page opens a copy, so a click never lands in a silent new one.
                opening = request.method == "GET" and path.endswith("/state")
                visitor = await run_in_threadpool(visitors.enter, name)
                if visitor is None:
                    status = 503
                else:
                    try:
                        mine = await run_in_threadpool(visitor.app, part, opening)
                        if mine:
                            return await mine(scope | {"root_path": ""}, receive, send)
                        status = 410
                    finally:
                        visitors.exit(visitor)
            await JSONResponse({"detail": "demo_unavailable"}, status)(scope, receive, send)

    api = Api()

    app.router.add_route("/api/{rest:path}", api, methods=["GET", "POST"])
    return app


if __name__ == "__main__":
    uvicorn.run(create_app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8800")),
                log_level="warning")
