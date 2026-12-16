"""Desktop application entrypoint configuring Qt, Liquid Glass theme, and lifecycle hooks."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from app.config.logging_config import get_logger
from app.core.application import ApplicationContext, bootstrap_application, shutdown_application
from app.ui.main_window import MainWindow
from app.ui.themes.dark_theme import (
    FONT_TEXT_FAMILY,
    apply_windows_dark_frame,
    build_dark_palette,
    build_dark_stylesheet,
)


def create_qt_application(argv: Sequence[str] | None = None) -> QApplication:
    """Instantiate or reuse a QApplication styled with the AEGIS Liquid Glass theme."""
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
    app.setFont(QFont(FONT_TEXT_FAMILY, 10))
    app.setPalette(build_dark_palette())
    app.setStyleSheet(build_dark_stylesheet())
    return app


def run_desktop_app(argv: Sequence[str] | None = None) -> int:
    """Bootstrap core services, launch the PySide6 desktop window, and run event loop."""
    context: ApplicationContext = bootstrap_application()
    logger = get_logger("main")
    qt_app = create_qt_application(argv)

    window = MainWindow(context)
    window.show()
    apply_windows_dark_frame(window)
    logger.info("AEGIS main desktop window displayed")

    try:
        exit_code = qt_app.exec()
    finally:
        shutdown_application(context)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(run_desktop_app())
