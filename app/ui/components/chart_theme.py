"""Shared PyQtGraph chart styling aligned with the AEGIS Apple-inspired dark theme."""

from __future__ import annotations

import pyqtgraph as pg

from app.ui.themes.dark_theme import COLORS

CHART_PALETTE: dict[str, str] = {
    "blue": COLORS["accent_blue"],
    "cyan": COLORS["accent_cyan"],
    "emerald": COLORS["accent_emerald"],
    "amber": COLORS["accent_amber"],
    "purple": COLORS["accent_purple"],
    "red": COLORS["accent_red"],
}


def style_plot_widget(
    plot: pg.PlotWidget,
    *,
    title: str,
    y_label: str,
    x_label: str | None = None,
    min_height: int = 200,
) -> pg.PlotWidget:
    """Apply cohesive dark-glass surfaces, subtle grid lines, and crisp typography to PyQtGraph."""
    plot.setBackground("#0B0E14")
    plot.showGrid(x=True, y=True, alpha=0.12)
    plot.setTitle(title, color=COLORS["text_primary"], size="10pt")
    plot.setLabel("left", y_label, color=COLORS["text_secondary"])
    if x_label is not None:
        plot.setLabel("bottom", x_label, color=COLORS["text_secondary"])

    for axis_name in ("left", "bottom"):
        axis = plot.getAxis(axis_name)
        axis.setPen(pg.mkPen(color="#283140", width=1))
        axis.setTextPen(COLORS["text_secondary"])

    plot.setMinimumHeight(min_height)
    return plot
