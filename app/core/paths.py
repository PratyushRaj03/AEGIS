"""Filesystem path resolution for AEGIS runtime directories and artifacts."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path


def resolve_project_root() -> Path:
    """Resolve the project root directory, honoring AEGIS_BASE_DIR when set."""
    override = os.environ.get("AEGIS_BASE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Centralized path registry for AEGIS data, logs, models, and static assets."""

    root_dir: Path
    data_dir: Path
    raw_datasets_dir: Path
    processed_datasets_dir: Path
    captures_dir: Path
    models_dir: Path
    experiments_dir: Path
    threat_intel_dir: Path
    reports_dir: Path
    logs_dir: Path
    assets_dir: Path
    database_file: Path

    @classmethod
    def from_root(
        cls,
        root_dir: Path | None = None,
        database_path: str | Path = "data/aegis.db",
    ) -> AppPaths:
        """Build an AppPaths instance relative to the supplied or detected root."""
        resolved_root = (root_dir or resolve_project_root()).resolve()
        db_candidate = Path(database_path)
        if not db_candidate.is_absolute():
            db_candidate = (resolved_root / db_candidate).resolve()

        data_dir = resolved_root / "data"
        return cls(
            root_dir=resolved_root,
            data_dir=data_dir,
            raw_datasets_dir=data_dir / "raw_datasets",
            processed_datasets_dir=data_dir / "processed_datasets",
            captures_dir=data_dir / "captures",
            models_dir=data_dir / "models",
            experiments_dir=data_dir / "experiments",
            threat_intel_dir=data_dir / "threat_intel",
            reports_dir=data_dir / "reports",
            logs_dir=resolved_root / "logs",
            assets_dir=resolved_root / "assets",
            database_file=db_candidate,
        )

    def ensure_directories(self) -> None:
        """Create required writable runtime directories if they do not exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.raw_datasets_dir.mkdir(parents=True, exist_ok=True)
        self.processed_datasets_dir.mkdir(parents=True, exist_ok=True)
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.experiments_dir.mkdir(parents=True, exist_ok=True)
        self.threat_intel_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.database_file.parent.mkdir(parents=True, exist_ok=True)


_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename_stem(raw_name: str, fallback: str = "artifact") -> str:
    """Sanitize a filename stem to safe ASCII characters without path traversal segments."""
    cleaned = _SAFE_STEM_RE.sub("_", raw_name.strip()).strip("._")
    return cleaned or fallback


def ensure_within_directory(
    candidate: Path | str,
    base_dir: Path,
    *,
    label: str = "path",
) -> Path:
    """Resolve candidate and verify it stays strictly within base_dir."""
    resolved_base = base_dir.expanduser().resolve()
    resolved_target = Path(candidate).expanduser().resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise ValueError(
            f"Security policy blocked {label} outside permitted directory '{resolved_base.name}'."
        )
    return resolved_target
