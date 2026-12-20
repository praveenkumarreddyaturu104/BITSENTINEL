import os
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
ENSEMBLE_DIR = MODELS_DIR / "ensemble"
FALLBACK_MODEL_DIR = Path(os.getenv("AVL_MODEL_DIR", r"C:\Users\Admin\Contacts\Documents\hack\MODEL"))
STATIC_DIR = BASE_DIR / "frontend" / "static"
TEMPLATES_DIR = BASE_DIR / "frontend" / "templates"

DB_PATH = DATA_DIR / "bitcoin.db"
DATASET_PATH = DATA_DIR / "dataset.csv"
MODEL_PATH = MODELS_DIR / "model.pkl"
SCALER_PATH = MODELS_DIR / "scaler.pkl"

GOLDEN_CASE_WALLET = "W-1042"

# Security settings
_default_origins = [
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]
_env_origins = os.getenv("AVL_ALLOWED_ORIGINS", "")
ALLOWED_ORIGINS: List[str] = (
    [o.strip() for o in _env_origins.split(",") if o.strip()]
    if _env_origins.strip()
    else _default_origins
)

RATE_LIMIT_REQUESTS_PER_MIN = int(os.getenv("AVL_RATE_LIMIT_RPM", "600"))
MEMPOOL_RATE_LIMIT_RPM = int(os.getenv("AVL_MEMPOOL_RATE_LIMIT_RPM", "120"))

# Hardcoded allowlisted Mempool-compatible HTTPS API providers (prevents SSRF)
# Ordered explicitly by priority: 1 = mempool.emzy.de, 2 = blockstream.info, 3 = mempool.space
MEMPOOL_PROVIDERS = [
    {
        "priority": 1,
        "name": "mempool.emzy.de",
        "base_url": "https://mempool.emzy.de/api",
        "kind": "mempool",
        "timeout": 8.0,
    },
    {
        "priority": 2,
        "name": "blockstream.info",
        "base_url": "https://blockstream.info/api",
        "kind": "esplora",
        "timeout": 8.0,
    },
    {
        "priority": 3,
        "name": "mempool.space",
        "base_url": "https://mempool.space/api",
        "kind": "mempool",
        "timeout": 3.5,
    },
]
MEMPOOL_CACHE_TTL_SECONDS = 15
MEMPOOL_DETAIL_CACHE_TTL_SECONDS = 60
MEMPOOL_CIRCUIT_COOLDOWN_SECONDS = 120
MEMPOOL_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB safety cap
