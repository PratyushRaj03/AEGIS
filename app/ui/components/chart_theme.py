"""Consistent Liquid Glass PyQtGraph chart theming for native desktop telemetry."""

from __future__ import annotations

import pyqtgraph as pg

from app.ui.themes.dark_theme import COLORS


def style_plot_widget(
    plot: pg.PlotWidget,
    *,
    title: str = "",
    y_label: str = "",
    x_label: str = "",
) -> None:
    """Apply deep translucent obsidian background, subtle grid lines, and crisp typography."""
    plot.setBackground("#0B1018")
    plot.setMinimumHeight(200)
    plot.showGrid(x=True, y=True, alpha=0.14)

    plot_item = plot.getPlotItem()
    if title:
        plot_item.setTitle(title, color=COLORS["text_primary"], size="10.5pt")
    if y_label:
        plot_item.setLabel("left", y_label, color=COLORS["text_secondary"])
    if x_label:
        plot_item.setLabel("bottom", x_label, color=COLORS["text_secondary"])

    axis_pen = pg.mkPen(color="#243247", width=1)
    text_pen = pg.mkPen(color=COLORS["text_secondary"])
    for axis_name in ("bottom", "left"):
        axis = plot_item.getAxis(axis_name)
        axis.setPen(axis_pen)
        axis.setTextPen(text_pen)
