"""FastAPI application factory.

The server is bound to 127.0.0.1 by the CLI and wrapped in
:class:`hth.security.session.SecurityMiddleware`. OpenAPI/docs endpoints are
disabled: they would only widen the local attack surface for no benefit.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import APP_NAME, __version__, config, db
from .core.jobs import reap_stale_jobs
from .security.session import SecurityContext, SecurityMiddleware, load_or_create_token

WEB_DIR = Path(__file__).resolve().parent / "web"
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Startup/shutdown work: make sure the schema exists and clear dead jobs."""
    config.PATHS.ensure()
    db.init_db()
    with db.session() as conn:
        reap_stale_jobs(conn)
        from .core.maintenance import prune

        prune(conn, config.all_settings(conn))
    yield


def create_app(port: int = 8765, *, token: str | None = None) -> FastAPI:
    """Build the ASGI app. ``port`` is part of the Host-header allow-list."""
    config.PATHS.ensure()
    db.init_db()

    session_token = token or load_or_create_token(config.PATHS.token_path)
    security = SecurityContext(token=session_token, port=port)

    app = FastAPI(
        title=APP_NAME,
        version=__version__,
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.paths = config.PATHS
    app.state.security = security
    with db.session() as conn:
        app.state.started_config = config.all_settings(conn)

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    from .core import humanize

    templates.env.filters["age"] = humanize.age
    templates.env.filters["when"] = humanize.when
    # Every bare ISO timestamp that reaches a template becomes Pacific Time.
    templates.env.finalize = humanize.display
    templates.env.globals.update(
        app_name=APP_NAME,
        version=__version__,
        csrf_token=security.csrf_token,
    )
    app.state.templates = templates

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    from .web.routes import router

    app.include_router(router)
    app.add_middleware(SecurityMiddleware, context=security)
    return app
