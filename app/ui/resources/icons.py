"""Crisp SF-Symbol-inspired inline SVG icon rendering helpers for PySide6 controls."""

from __future__ import annotations

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_SVG_PATHS: dict[str, str] = {
    "shield": (
        '<path d="M12 2.4L4.5 5.4v5.7c0 4.95 3.2 9.55 7.5 10.9 '
        '4.3-1.35 7.5-5.95 7.5-10.9V5.4L12 2.4z" '
        'fill="none" stroke="{color}" stroke-width="1.75" stroke-linejoin="round"/>'
        '<path d="M9.4 12.1l1.8 1.8 3.6-3.7" fill="none" stroke="#10B981" '
        'stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "command_center": (
        '<rect x="3.5" y="3.5" width="7.5" height="7.5" rx="2" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
        '<rect x="13" y="3.5" width="7.5" height="5" rx="1.8" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
        '<rect x="13" y="10.5" width="7.5" height="10" rx="2" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
        '<rect x="3.5" y="13" width="7.5" height="7.5" rx="2" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
    ),
    "network_monitor": (
        '<path d="M3 12h4l2.4-6.2 4.1 12.4 2.4-6.2h5.1" fill="none" stroke="{color}" '
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "threat_detection": (
        '<circle cx="12" cy="12" r="8.2" fill="none" stroke="{color}" stroke-width="1.65"/>'
        '<circle cx="12" cy="12" r="3.6" fill="none" stroke="{color}" stroke-width="1.5"/>'
        '<path d="M12 3.8V6M12 18v2.2M3.8 12H6M18 12h2.2" stroke="{color}" '
        'stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "investigation_lab": (
        '<circle cx="10.5" cy="10.5" r="6.2" fill="none" stroke="{color}" stroke-width="1.7"/>'
        '<path d="M15.2 15.2L20 20" stroke="{color}" '
        'stroke-width="1.8" stroke-linecap="round"/>'
    ),
    "threat_intelligence": (
        '<circle cx="12" cy="12" r="8.5" fill="none" stroke="{color}" stroke-width="1.65"/>'
        '<path d="M3.8 9.2h16.4M3.8 14.8h16.4M12 3.5a12.5 12.5 0 0 1 0 17'
        'M12 3.5a12.5 12.5 0 0 0 0 17" '
        'fill="none" stroke="{color}" stroke-width="1.4"/>'
    ),
    "ai_agents": (
        '<rect x="5" y="6.2" width="14" height="11.6" rx="3" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
        '<path d="M12 3.2v3M9.2 11h.01M14.8 11h.01M9.2 14.3h5.6" stroke="{color}" '
        'stroke-width="1.75" stroke-linecap="round"/>'
    ),
    "incident_reports": (
        '<path d="M6.2 3.4h7.8l3.8 3.8v13.4a1 1 0 0 1-1 1H6.2a1 1 0 0 1-1-1V4.4a1 1 0 0 1 1-1z" '
        'fill="none" stroke="{color}" stroke-width="1.65" stroke-linejoin="round"/>'
        '<path d="M14 3.5v4h3.8M9 12h6M9 15.8h4.2" fill="none" stroke="{color}" '
        'stroke-width="1.6" stroke-linecap="round"/>'
    ),
    "model_laboratory": (
        '<path d="M9 3.4h6M10.2 3.4v5.2L5.5 17.6a2 2 0 0 0 1.8 2.9h9.4'
        'a2 2 0 0 0 1.8-2.9l-4.7-9V3.4" '
        'fill="none" stroke="{color}" stroke-width="1.65" stroke-linejoin="round"/>'
    ),
    "system_logs": (
        '<rect x="3.5" y="4.2" width="17" height="15.6" rx="2.6" fill="none" '
        'stroke="{color}" stroke-width="1.65"/>'
        '<path d="M7.5 9.2l2.8 2.8-2.8 2.8M12.2 14.8h4.5" fill="none" stroke="{color}" '
        'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "settings": (
        '<circle cx="12" cy="12" r="3.2" fill="none" stroke="{color}" stroke-width="1.65"/>'
        '<path d="M12 3.2v2M12 18.8v2M5.2 5.2l1.5 1.5M17.3 17.3l1.5 1.5M3.2 12h2M18.8 12h2'
        'M5.2 18.8l1.5-1.5M17.3 6.7l1.5-1.5" stroke="{color}" stroke-width="1.65" '
        'stroke-linecap="round"/>'
    ),
    "bell": (
        '<path d="M6.4 16h11.2l-1.4-2.4V10a4.2 4.2 0 0 0-8.4 0v3.6L6.4 16z" fill="none" '
        'stroke="{color}" stroke-width="1.65" stroke-linejoin="round"/>'
        '<path d="M10.2 18.4a2 2 0 0 0 3.6 0" fill="none" stroke="{color}" stroke-width="1.65" '
        'stroke-linecap="round"/>'
    ),
    "user": (
        '<circle cx="12" cy="8.5" r="3.4" fill="none" stroke="{color}" stroke-width="1.65"/>'
        '<path d="M5.4 19.6a6.6 6.6 0 0 1 13.2 0" fill="none" stroke="{color}" stroke-width="1.65" '
        'stroke-linecap="round"/>'
    ),
    "refresh": (
        '<path d="M19.8 11.2a7.8 7.8 0 0 0-14.2-4.4M4.2 4.2v3.8H8'
        'M4.2 12.8a7.8 7.8 0 0 0 14.2 4.4M19.8 19.8V16H16" '
        'fill="none" stroke="{color}" stroke-width="1.65" stroke-linecap="round" '
        'stroke-linejoin="round"/>'
    ),
    "arrow_right": (
        '<path d="M5 12h13M13.5 7.5L18.5 12l-5 4.5" fill="none" stroke="{color}" '
        'stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
    "check": (
        '<path d="M5.5 12.5l4.2 4.2L18.5 8" fill="none" stroke="{color}" '
        'stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"/>'
    ),
}

# Semantic aliases used across workstation pages
_SVG_PATHS["agents"] = _SVG_PATHS["ai_agents"]
_SVG_PATHS["logs"] = _SVG_PATHS["system_logs"]
_SVG_PATHS["investigation"] = _SVG_PATHS["investigation_lab"]
_SVG_PATHS["reports"] = _SVG_PATHS["incident_reports"]


def render_svg_icon(name: str, color: str = "#9CA7B8", size: int = 18) -> QIcon:
    """Render an inline SVG icon into a crisp high-DPI QIcon."""
    body = _SVG_PATHS.get(name, _SVG_PATHS["command_center"]).format(color=color)
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{body}</svg>'
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(2.0)
    return QIcon(pixmap)
