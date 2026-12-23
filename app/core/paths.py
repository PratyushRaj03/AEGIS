"""Filesystem path resolution for AEGIS runtime directories and artifacts."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path


def is_frozen_bundle() -> bool:
    """Return True when running from a frozen PyInstaller/packaged executable."""
    return bool(getattr(sys, "frozen", False))


def resolve_bundle_root() -> Path:
    """Resolve the read-only application bundle root containing assets and defaults."""
    if is_frozen_bundle():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def resolve_user_data_root() -> Path:
    """Resolve the per-user writable data directory, honoring AEGIS_BASE_DIR when set."""
    override = os.environ.get("AEGIS_BASE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return (Path(base) / "AEGIS").resolve()
        return (Path.home() / "AppData" / "Local" / "AEGIS").resolve()
    return (Path.home() / ".local" / "share" / "aegis").resolve()


def resolve_project_root() -> Path:
    """Resolve writable runtime root: AEGIS_BASE_DIR, user-data dir if frozen, or repo root."""
    override = os.environ.get("AEGIS_BASE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if is_frozen_bundle():
        return resolve_user_data_root()
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class AppPaths:
    """Centralized path registry for AEGIS data, logs, models, config, and static assets."""

    root_dir: Path
    data_dir: Path
    raw_datasets_dir: Path
    processed_datasets_dir: Path
    captures_dir: Path
    models_dir: Path
    experiments_dir: Path
    threat_intel_dir: Path
    reports_dir: Path
    cache_dir: Path
    config_dir: Path
    logs_dir: Path
    assets_dir: Path
    bundle_root_dir: Path
    builtin_models_dir: Path
    database_file: Path

    @classmethod
    def from_root(
        cls,
        root_dir: Path | None = None,
        database_path: str | Path = "data/aegis.db",
    ) -> AppPaths:
        """Build an AppPaths instance separating read-only bundle resources from writable data."""
        resolved_root = (root_dir or resolve_project_root()).resolve()
        bundle_root = resolve_bundle_root()
        db_candidate = Path(database_path)
        if not db_candidate.is_absolute():
            db_candidate = (resolved_root / db_candidate).resolve()

        data_dir = resolved_root / "data"
        assets_dir = (
            resolved_root / "assets"
            if root_dir is not None and (resolved_root / "assets").exists()
            else bundle_root / "assets"
        )
        builtin_models_dir = (
            resolved_root / "defaults" / "models"
            if root_dir is not None and (resolved_root / "defaults" / "models").exists()
            else bundle_root / "defaults" / "models"
        )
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
            cache_dir=data_dir / "cache",
            config_dir=resolved_root / "config",
            logs_dir=resolved_root / "logs",
            assets_dir=assets_dir,
            bundle_root_dir=bundle_root,
            builtin_models_dir=builtin_models_dir,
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
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)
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
