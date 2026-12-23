"""Desktop application entrypoint configuring Qt, Liquid Glass theme, and lifecycle hooks."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import sys
import traceback
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from app.config.logging_config import get_logger
from app.core.application import ApplicationContext, bootstrap_application, shutdown_application
from app.core.paths import is_frozen_bundle, resolve_bundle_root, resolve_user_data_root
from app.ui.main_window import MainWindow
from app.ui.themes.dark_theme import (
    apply_windows_dark_frame,
    build_dark_palette,
    build_dark_stylesheet,
)


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse desktop startup and diagnostic flags safely without breaking Qt arguments."""
    parser = argparse.ArgumentParser(
        prog="AEGIS",
        description="AEGIS Autonomous Cyber Threat Investigation Workstation",
        add_help=True,
    )
    parser.add_argument(
        "--diagnostic",
        action="store_true",
        help="Launch with DEBUG logging and diagnostic health notification.",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Run headless startup, SQLite, agent, and SHA-256 model self-check and exit.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print AEGIS application version and exit.",
    )
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    known, _unknown = parser.parse_known_args(raw_args)
    return known


def _set_windows_app_user_model_id() -> None:
    """Ensure Windows taskbar groups and pins AEGIS with its crisp bundle icon."""
    if os.name != "nt":
        return
    with contextlib.suppress(Exception):
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("AEGIS.Security.Workstation")


def _resolve_app_icon_path(assets_dir: Path | None = None) -> Path | None:
    """Locate the bundled .ico asset without failing if missing."""
    base = assets_dir or (resolve_bundle_root() / "assets")
    candidate = base / "icons" / "aegis.ico"
    return candidate if candidate.is_file() else None


def _write_startup_crash_log(exc: BaseException) -> Path | None:
    """Persist startup failure diagnostics inside user data logs cleanly."""
    try:
        logs_dir = resolve_user_data_root() / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        crash_log = logs_dir / "startup_error.log"
        stamp = datetime.now(UTC).isoformat()
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        crash_log.write_text(f"[{stamp}] Startup Failure\n{tb}\n", encoding="utf-8")
        return crash_log
    except Exception:
        return None


def create_qt_application(
    argv: Sequence[str] | None = None,
    *,
    icon_path: Path | None = None,
) -> QApplication:
    """Instantiate or reuse a QApplication styled with the AEGIS Liquid Glass theme."""
    _set_windows_app_user_model_id()
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        app = existing
    else:
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
        )
        app = QApplication(list(argv) if argv is not None else sys.argv)

    app.setApplicationName("AEGIS")
    app.setOrganizationName("AEGIS Security")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI Variable Text", 10))
    app.setPalette(build_dark_palette())
    app.setStyleSheet(build_dark_stylesheet())
    resolved_icon = icon_path or _resolve_app_icon_path()
    if resolved_icon is not None:
        app.setWindowIcon(QIcon(str(resolved_icon)))
    return app


def run_self_check() -> int:
    """Execute a headless packaged health check covering DB, agents, modules, and models."""
    context: ApplicationContext | None = None
    try:
        context = bootstrap_application(enable_console_logging=False)
        models = context.ml_service.list_models(limit=200)
        audit = context.ml_service.audit_persisted_models()
        snapshot = context.status_service.build_snapshot()
        modules = context.status_service.list_modules()
        agents = context.agent_service.list_agents()
        capture_diag = context.live_monitor_service.get_diagnostics_summary()
        is_ok = audit["incompatible"] == 0 and snapshot.database_connected
        report = {
            "status": "ok" if is_ok else "warn",
            "frozen": is_frozen_bundle(),
            "app_version": context.settings.app_version,
            "schema_version": snapshot.metadata_map.get("schema_version", ""),
            "root_dir": str(context.paths.root_dir),
            "bundle_root_dir": str(context.paths.bundle_root_dir),
            "database_file": str(context.paths.database_file),
            "models_total": len(models),
            "models_validated": audit["validated"],
            "models_incompatible": audit["incompatible"],
            "agents_count": len(agents),
            "modules_count": len(modules),
            "capture_capabilities": {
                "npcap_available": bool(capture_diag.get("npcap_available", False)),
                "npcap_service_state": str(capture_diag.get("npcap_service_state", "unknown")),
                "scapy_use_pcap": bool(capture_diag.get("scapy_use_pcap", False)),
                "adapters_count": int(capture_diag.get("adapters_count", 0)),
            },
            "model_issues": audit["issues"],
        }
        report_text = json.dumps(report, indent=2)
        report_file = context.paths.logs_dir / "self_check.json"
        report_file.write_text(report_text, encoding="utf-8")
        if sys.stdout is not None:
            print(report_text)
        return 0 if audit["incompatible"] == 0 and snapshot.database_connected else 1
    except Exception as exc:
        crash_log = _write_startup_crash_log(exc)
        err_text = json.dumps(
            {
                "status": "error",
                "error": str(exc),
                "crash_log": str(crash_log) if crash_log else None,
            },
            indent=2,
        )
        if sys.stderr is not None:
            print(err_text, file=sys.stderr)
        return 1
    finally:
        if context is not None:
            shutdown_application(context)


def run_desktop_app(argv: Sequence[str] | None = None) -> int:
    """Bootstrap core services, launch the PySide6 desktop window, and run event loop."""
    args = parse_cli_args(argv)
    if args.version:
        from app.config.settings import load_settings

        settings = load_settings()
        print(f"{settings.app_name} {settings.app_version} ({settings.phase_label})")
        return 0

    if args.self_check:
        return run_self_check()

    if args.diagnostic:
        os.environ["AEGIS_LOG_LEVEL"] = "DEBUG"

    qt_app = create_qt_application(argv)
    context: ApplicationContext | None = None
    try:
        context = bootstrap_application(enable_console_logging=True)
    except Exception as exc:
        crash_log = _write_startup_crash_log(exc)
        detail = (
            f"AEGIS could not initialize its workspace services.\n\n"
            f"Reason: {exc}\n\n"
            f"Check write permissions in {resolve_user_data_root()} "
            f"or launch AEGIS Diagnostic Mode."
        )
        if crash_log is not None:
            detail += f"\n\nCrash log saved to:\n{crash_log}"
        QMessageBox.critical(None, "AEGIS Startup Error", detail)
        return 1

    logger = get_logger("main")
    icon_path = _resolve_app_icon_path(context.paths.assets_dir)
    if icon_path is not None:
        qt_app.setWindowIcon(QIcon(str(icon_path)))

    window = MainWindow(context)
    window.show()
    apply_windows_dark_frame(window)
    logger.info("AEGIS main desktop window displayed (diagnostic=%s)", bool(args.diagnostic))
    if args.diagnostic:
        snapshot = context.status_service.build_snapshot()
        schema_ver = snapshot.metadata_map.get("schema_version", "unknown")
        window.toast.show_message(
            f"Diagnostic Mode active | Schema {schema_ver} | Log: {context.log_file.name}",
            level="info",
            duration_ms=5200,
        )

    try:
        exit_code = qt_app.exec()
    finally:
        shutdown_application(context)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(run_desktop_app())
