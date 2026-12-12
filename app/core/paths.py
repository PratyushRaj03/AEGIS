"""Filesystem path resolution for AEGIS runtime directories and artifacts."""

from __future__ import annotations

import os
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
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.database_file.parent.mkdir(parents=True, exist_ok=True)
