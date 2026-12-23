"""Lightweight native QPainter Liquid Glass entity & incident relationship canvas."""

from __future__ import annotations

import math
from typing import Any

from PySide6.QtCore import QPointF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import QWidget

from app.ui.themes.dark_theme import COLORS

_KIND_COLORS = {
    "entity": COLORS["accent_cyan"],
    "ioc": COLORS["accent_red"],
    "flow": COLORS["accent_apple_blue"],
    "log": COLORS["accent_amber"],
    "investigation": COLORS["accent_emerald"],
    "incident": "#A855F7",
    "cluster": COLORS["accent_blue"],
}


class RelationshipGraphWidget(QWidget):
    """Renders evidence, entity, correlation, investigation, and incident relationships cleanly."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(270)
        self._nodes: list[dict[str, Any]] = []
        self._edges: list[tuple[str, str, str]] = []
        self._empty_text = "No correlated entities or relationship links available yet."

    def set_graph(
        self,
        nodes: list[dict[str, Any]],
        edges: list[tuple[str, str, str]],
        *,
        empty_text: str = "No correlated entities or relationship links available yet.",
    ) -> None:
        """Update displayed graph nodes and edges safely."""
        self._nodes = list(nodes[:24])
        self._edges = list(edges[:48])
        self._empty_text = empty_text
        self.update()

    def clear_graph(self, message: str = "No relationships to display.") -> None:
        self._nodes = []
        self._edges = []
        self._empty_text = message
        self.update()

    def paintEvent(self, event: QPaintEvent) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        rect = self.rect()

        # Translucent dark glass backdrop
        painter.fillRect(rect, QColor(COLORS["bg_surface"]))
        painter.setPen(QPen(QColor(COLORS["border_subtle"]), 1))
        painter.drawRoundedRect(rect.adjusted(1, 1, -2, -2), 12, 12)

        if not self._nodes:
            painter.setPen(QColor(COLORS["text_muted"]))
            painter.setFont(QFont("Segoe UI Variable Text", 10))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._empty_text)
            return

        cx = rect.width() / 2.0
        cy = rect.height() / 2.0
        rx = max(90.0, rect.width() * 0.36)
        ry = max(65.0, rect.height() * 0.34)

        positions: dict[str, QPointF] = {}
        # Place root/primary center node at center if <=1 center item
        center_nodes = [n for n in self._nodes if n.get("center")]
        outer_nodes = [n for n in self._nodes if not n.get("center")]

        for idx, node in enumerate(center_nodes):
            offset_x = (idx - (len(center_nodes) - 1) / 2.0) * 140.0
            positions[str(node["id"])] = QPointF(cx + offset_x, cy)

        n_outer = max(1, len(outer_nodes))
        for idx, node in enumerate(outer_nodes):
            angle = (2.0 * math.pi * idx) / n_outer - math.pi / 2.0
            px = cx + rx * math.cos(angle)
            py = cy + ry * math.sin(angle)
            positions[str(node["id"])] = QPointF(px, py)

        # Draw connecting edges first
        edge_pen = QPen(QColor(148, 163, 184, 105), 1.4)
        painter.setPen(edge_pen)
        for src_id, dst_id, label in self._edges:
            p1 = positions.get(src_id)
            p2 = positions.get(dst_id)
            if p1 is None or p2 is None:
                continue
            painter.drawLine(p1, p2)
            if label:
                mid = QPointF((p1.x() + p2.x()) / 2.0, (p1.y() + p2.y()) / 2.0)
                painter.setPen(QColor(COLORS["text_muted"]))
                painter.setFont(QFont("Segoe UI Variable Text", 8))
                painter.drawText(mid, str(label)[:20])
                painter.setPen(edge_pen)

        # Draw nodes cleanly
        painter.setFont(QFont("Segoe UI Variable Text", 9))
        for node in self._nodes:
            nid = str(node["id"])
            pt = positions.get(nid)
            if pt is None:
                continue
            kind = str(node.get("kind", "entity")).lower()
            color_hex = _KIND_COLORS.get(kind, COLORS["accent_cyan"])
            accent = QColor(color_hex)

            fill = QColor(15, 23, 34, 230)
            painter.setBrush(fill)
            painter.setPen(QPen(accent, 1.8))
            radius = 18 if node.get("center") else 13
            painter.drawEllipse(pt, radius, radius)

            label = str(node.get("label", nid))[:28]
            painter.setPen(QColor(COLORS["text_primary"]))
            painter.drawText(
                int(pt.x() - 75),
                int(pt.y() + radius + 3),
                150,
                22,
                Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop,
                label,
            )
