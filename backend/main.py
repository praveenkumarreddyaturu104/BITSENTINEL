import logging
import os
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.api import ensemble, investigation, mempool, transactions, wallets
from backend.config import (
    ALLOWED_ORIGINS,
    MEMPOOL_RATE_LIMIT_RPM,
    RATE_LIMIT_REQUESTS_PER_MIN,
    STATIC_DIR,
    TEMPLATES_DIR,
)
from backend.services.auth_service import auth_service, get_client_ip, is_production
from backend.services.database import init_database, seed_database

logger = logging.getLogger("bitsentinel")

# Initialize DB on import/startup
init_database()
seed_database()

_enable_docs = (not is_production()) or (os.getenv("ENABLE_DOCS", "").lower() == "true")

app = FastAPI(
    title="BitSentinel - Mempool Surveillance",
    description="AI-Powered Monitoring & Analysis of Bitcoin Transaction (Mempool Surveillance)",
    version="2.3.0",
    docs_url="/docs" if _enable_docs else None,
    redoc_url="/redoc" if _enable_docs else None,
    openapi_url="/openapi.json" if _enable_docs else None,
)

# Strict CORS (no wildcard with credentials)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# In-memory sliding-window rate limiter (protects local API & live proxy quotas)
_rate_lock = threading.Lock()
_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)
_MAX_RATE_BUCKETS = 2048


def _check_rate_limit(key: str, limit_per_min: int) -> bool:
    now = time.monotonic()
    cutoff = now - 60.0
    with _rate_lock:
        if len(_rate_buckets) > _MAX_RATE_BUCKETS:
            stale = [k for k, d in _rate_buckets.items() if not d or d[-1] < cutoff]
            for k in stale:
                _rate_buckets.pop(k, None)
        dq = _rate_buckets[key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit_per_min:
            return False
        dq.append(now)
        return True


_EXPENSIVE_RATE_LIMIT_RPM = 20


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    client_ip = get_client_ip(request)

    if path.startswith("/api/"):
        is_expensive = (
            (path.startswith("/api/v1/mempool/address/") and path.endswith("/txs"))
            or (path.startswith("/api/v1/report/") and path.endswith("/csv"))
        )
        is_mempool = path.startswith("/api/v1/mempool/")
        if is_expensive:
            limit = _EXPENSIVE_RATE_LIMIT_RPM
            bucket_key = f"{client_ip}:exp"
        elif is_mempool:
            limit = MEMPOOL_RATE_LIMIT_RPM
            bucket_key = f"{client_ip}:mp"
        else:
            limit = RATE_LIMIT_REQUESTS_PER_MIN
            bucket_key = f"{client_ip}:api"
        if not _check_rate_limit(bucket_key, limit):
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": "60"},
                content={"detail": "Rate limit exceeded. Please wait before retrying."},
            )

    response = await call_next(request)

    # Hardened HTTP security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    is_https = (
        is_production()
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )
    if is_https:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    if path == "/" or path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    elif path.startswith("/static/vendor/"):
        response.headers["Cache-Control"] = "public, max-age=86400"
    elif path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-cache, must-revalidate, max-age=0"

    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s", request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred. Details have been logged server-side."},
    )


# Ensure folders exist
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

# Mount static assets
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Include API routers
app.include_router(wallets.router, prefix="/api/v1")
app.include_router(transactions.router, prefix="/api/v1")
app.include_router(investigation.router, prefix="/api/v1")
app.include_router(ensemble.router, prefix="/api/v1")
app.include_router(mempool.router, prefix="/api/v1")


@app.api_route("/health", methods=["GET", "HEAD"])
def health():
    return {
        "status": "healthy",
        "service": "BitSentinel - Mempool Surveillance",
        "description": "AI-Powered Monitoring & Analysis of Bitcoin Transaction (Mempool Surveillance)",
        "version": "2.3.0",
        "environment": "production" if is_production() else "development",
        "security_headers": True,
        "docs_enabled": _enable_docs,
        "auth_configured": auth_service.has_configured_users(),
    }


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    ico_path = STATIC_DIR / "favicon.ico"
    if ico_path.exists():
        return FileResponse(str(ico_path), media_type="image/x-icon")
    icon_path = STATIC_DIR / "favicon.svg"
    if icon_path.exists():
        return FileResponse(str(icon_path), media_type="image/svg+xml")
    return JSONResponse(status_code=204, content=None)


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
def index():
    html_path = TEMPLATES_DIR / "index.html"
    html = html_path.read_text(encoding="utf-8")
    # Dynamic asset version token based on latest static file mtime so browsers never serve stale CSS/JS
    asset_files = [
        STATIC_DIR / "css" / "style.css",
        STATIC_DIR / "js" / "graph.js",
        STATIC_DIR / "js" / "app.js",
        STATIC_DIR / "logo.png",
        STATIC_DIR / "favicon.png",
        STATIC_DIR / "favicon.ico",
        STATIC_DIR / "favicon.svg",
    ]
    version_tag = str(int(max((p.stat().st_mtime for p in asset_files if p.exists()), default=0)))
    html = html.replace("__ASSET_V__", version_tag)
    return HTMLResponse(content=html)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=True)
