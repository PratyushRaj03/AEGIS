"""Crisp inline SVG icon rendering helpers for PySide6 desktop controls."""

from __future__ import annotations

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_SVG_PATHS: dict[str, str] = {
    "shield": (
        '<path d="M12 2L4 5v6c0 5.25 3.4 10.15 8 11.5 4.6-1.35 8-6.25 8-11.5V5l-8-3z" '
        'fill="none" stroke="{color}" stroke-width="1.8" stroke-linejoin="round"/>'
        '<path d="M9.5 12l1.8 1.8L15 10" fill="none" stroke="#10B981" '
        'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "command_center": (
        '<rect x="3" y="3" width="8" height="8" rx="1.2" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
        '<rect x="13" y="3" width="8" height="5" rx="1.2" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
        '<rect x="13" y="10" width="8" height="11" rx="1.2" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
        '<rect x="3" y="13" width="8" height="8" rx="1.2" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
    ),
    "network_monitor": (
        '<path d="M3 12h4l2.5-6 4 12 2.5-6h5" fill="none" stroke="{color}" '
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "threat_detection": (
        '<circle cx="12" cy="12" r="8.5" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<circle cx="12" cy="12" r="4" fill="none" stroke="{color}" stroke-width="1.5"/>'
        '<path d="M12 3.5V6M12 18v2.5M3.5 12H6M18 12h2.5" stroke="{color}" '
        'stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "investigation_lab": (
        '<circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<path d="M15.5 15.5L20.5 20.5" stroke="{color}" '
        'stroke-width="1.8" stroke-linecap="round"/>'
    ),
    "threat_intelligence": (
        '<circle cx="12" cy="12" r="9" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<path d="M3.5 9h17M3.5 15h17M12 3a13 13 0 0 1 0 18M12 3a13 13 0 0 0 0 18" '
        'fill="none" stroke="{color}" stroke-width="1.4"/>'
    ),
    "ai_agents": (
        '<rect x="5" y="6" width="14" height="12" rx="2" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
        '<path d="M12 3v3M9 11h.01M15 11h.01M9 14.5h6" stroke="{color}" '
        'stroke-width="1.8" stroke-linecap="round"/>'
    ),
    "incident_reports": (
        '<path d="M6 3h8l4 4v14H6V3z" fill="none" stroke="{color}" '
        'stroke-width="1.7" stroke-linejoin="round"/>'
        '<path d="M14 3v4h4M9 12h6M9 16h4" fill="none" stroke="{color}" '
        'stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "model_laboratory": (
        '<path d="M9 3h6M10 3v5.5L5.2 18a2 2 0 0 0 1.8 2.9h10a2 2 0 0 0 1.8-2.9L14 8.5V3" '
        'fill="none" stroke="{color}" stroke-width="1.7" stroke-linejoin="round"/>'
    ),
    "system_logs": (
        '<rect x="3" y="4" width="18" height="16" rx="1.5" fill="none" '
        'stroke="{color}" stroke-width="1.7"/>'
        '<path d="M7 9l3 3-3 3M12 15h5" fill="none" stroke="{color}" '
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "settings": (
        '<circle cx="12" cy="12" r="3.2" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<path d="M12 2.8v2.2M12 19v2.2M4.8 4.8l1.6 1.6M17.6 17.6l1.6 1.6M2.8 12H5M19 12h2.2'
        'M4.8 19.2l1.6-1.6M17.6 6.4l1.6-1.6" stroke="{color}" stroke-width="1.7" '
        'stroke-linecap="round"/>'
    ),
    "bell": (
        '<path d="M6 16h12l-1.5-2.5V10a4.5 4.5 0 0 0-9 0v3.5L6 16z" fill="none" '
        'stroke="{color}" stroke-width="1.7" stroke-linejoin="round"/>'
        '<path d="M10 18.5a2 2 0 0 0 4 0" fill="none" stroke="{color}" stroke-width="1.7" '
        'stroke-linecap="round"/>'
    ),
    "user": (
        '<circle cx="12" cy="8.5" r="3.5" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<path d="M5 20a7 7 0 0 1 14 0" fill="none" stroke="{color}" stroke-width="1.7" '
        'stroke-linecap="round"/>'
    ),
    "refresh": (
        '<path d="M20 11a8 8 0 0 0-14.5-4.5M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5M20 20v-4h-4" '
        'fill="none" stroke="{color}" stroke-width="1.7" stroke-linecap="round" '
        'stroke-linejoin="round"/>'
    ),
}


def render_svg_icon(name: str, color: str = "#9AA8B8", size: int = 18) -> QIcon:
    """Render an inline SVG icon into a crisp high-DPI QIcon."""
    body = _SVG_PATHS.get(name, _SVG_PATHS["command_center"]).format(color=color)
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{body}</svg>'
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(2.0)
    return QIcon(pixmap)
