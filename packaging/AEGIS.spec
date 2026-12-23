# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build specification for AEGIS standalone Windows application."""

from __future__ import annotations

from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

SPEC_DIR = Path(SPECPATH).resolve()
REPO_ROOT = SPEC_DIR.parent

datas: list[tuple[str, str]] = [
    (str(REPO_ROOT / "assets"), "assets"),
    (str(SPEC_DIR / "builtin_models_manifest.json"), "defaults/models"),
]

models_dir = REPO_ROOT / "data" / "models"
for model_file in sorted(models_dir.glob("*.joblib")):
    datas.append((str(model_file), "defaults/models"))
for meta_file in sorted(models_dir.glob("*.meta.json")):
    datas.append((str(meta_file), "defaults/models"))

hiddenimports = [
    "app",
    "app.config.settings",
    "app.config.logging_config",
    "app.core.security",
    "app.correlation",
    "app.correlation.engine",
    "app.database.models",
    "app.database.models.phase9",
    "app.database.models.phase10",
    "app.intel",
    "app.intel.feeds",
    "app.rules",
    "app.rules.engine",
    "app.risk",
    "app.risk.scorer",
    "app.assets",
    "app.ml.advanced_evaluation",
    "app.telemetry.live_monitor",
    "app.services.asset_service",
    "app.services.correlation_service",
    "app.services.live_monitor_service",
    "app.services.risk_service",
    "app.services.rules_service",
    "app.ui.components.relationship_graph",
    "sqlalchemy.sql.default_comparator",
    "pydantic_settings",
    "reportlab.graphics.barcode",
    "pyqtgraph",
    "scapy.all",
    "scapy.arch",
    "scapy.arch.windows",
    "scapy.arch.libpcap",
    "scapy.sendrecv",
    "scapy.layers.inet",
    "scapy.layers.l2",
    "scipy.special._cdflib",
    "scipy._cyutility",
    *collect_submodules("sklearn.ensemble"),
    *collect_submodules("sklearn.tree"),
    *collect_submodules("sklearn.neighbors"),
    *collect_submodules("sklearn.impute"),
    *collect_submodules("sklearn.preprocessing"),
    *collect_submodules("langgraph"),
]

excludes = [
    "pytest",
    "_pytest",
    "ruff",
    "pip",
    "tkinter",
]

block_cipher = None

a = Analysis(
    [str(REPO_ROOT / "app" / "main.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AEGIS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(REPO_ROOT / "assets" / "icons" / "aegis.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="AEGIS",
)
