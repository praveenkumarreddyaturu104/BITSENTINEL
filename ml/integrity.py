"""
Model artifact SHA-256 integrity verification (SEC-C01, SEC-C02, SEC-C03).
"""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("bitsentinel.ml.integrity")

MANIFEST_PATH = Path(__file__).resolve().parent.parent / "models" / "manifest.sha256"


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(manifest_path: Optional[Path] = None) -> Dict[str, str]:
    mpath = manifest_path or MANIFEST_PATH
    if not mpath.exists():
        return {}
    entries: Dict[str, str] = {}
    for line in mpath.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) == 2:
            digest, rel_path = parts
            entries[rel_path.replace("\\", "/").lstrip("./")] = digest.lower()
    return entries


def verify_artifact_sha256(path: Path, manifest_path: Optional[Path] = None) -> bool:
    """Verify artifact digest against models/manifest.sha256. Raises ValueError on mismatch."""
    mpath = manifest_path or MANIFEST_PATH
    entries = load_manifest(mpath)
    if not entries:
        return True

    models_root = mpath.parent.resolve()
    try:
        rel = path.resolve().relative_to(models_root).as_posix()
    except ValueError:
        return True

    expected = entries.get(rel)
    if expected is None:
        return True

    actual = compute_sha256(path)
    if actual != expected:
        logger.error("Model integrity check FAILED for %s (expected=%s actual=%s)", rel, expected[:12], actual[:12])
        raise ValueError(f"Model artifact integrity mismatch for {rel}")
    return True
