"""Abstract base page widget for AEGIS stacked navigation views."""

from __future__ import annotations

from PySide6.QtWidgets import QWidget

from app.services.system_status import SystemStatusSnapshot


class BasePage(QWidget):
    """Base class providing a uniform refresh contract for workstation pages."""

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Update page controls with the latest workstation status snapshot."""
        _ = snapshot
