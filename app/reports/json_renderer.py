"""Deterministic JSON incident report exporter with SHA-256 integrity output."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def render_json_report(payload: dict[str, Any], destination: Path) -> tuple[int, str]:
    """Write canonical UTF-8 JSON report safely and return (size_bytes, sha256_hex)."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"
    raw_bytes = serialized.encode("utf-8")
    destination.write_bytes(raw_bytes)
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    return len(raw_bytes), sha256
