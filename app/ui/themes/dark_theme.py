"""Dark cybersecurity workstation palette and QSS stylesheet for PySide6."""

from __future__ import annotations

COLORS: dict[str, str] = {
    "bg_window": "#090C10",
    "bg_sidebar": "#0C1016",
    "bg_header": "#0E131B",
    "bg_surface": "#121821",
    "bg_surface_elevated": "#171F2B",
    "bg_surface_hover": "#1D2736",
    "bg_input": "#0B0F15",
    "border_subtle": "#1E2836",
    "border_default": "#273345",
    "border_focus": "#38BDF8",
    "text_primary": "#E6EDF3",
    "text_secondary": "#9AA8B8",
    "text_muted": "#64748B",
    "accent_emerald": "#10B981",
    "accent_emerald_dim": "#0D3329",
    "accent_blue": "#38BDF8",
    "accent_blue_dim": "#102A3D",
    "accent_amber": "#F59E0B",
    "accent_amber_dim": "#33250B",
    "accent_red": "#EF4444",
    "accent_red_dim": "#381519",
}


def build_dark_stylesheet() -> str:
    """Return the master Qt Style Sheet for the AEGIS workstation."""
    c = COLORS
    return f"""
    QMainWindow, QDialog {{
        background-color: {c['bg_window']};
        color: {c['text_primary']};
        font-family: "Segoe UI", "Inter", sans-serif;
        font-size: 13px;
    }}

    QWidget {{
        color: {c['text_primary']};
        font-family: "Segoe UI", "Inter", sans-serif;
    }}

    QFrame#SidebarPanel {{
        background-color: {c['bg_sidebar']};
        border-right: 1px solid {c['border_subtle']};
    }}

    QFrame#TopHeader {{
        background-color: {c['bg_header']};
        border-bottom: 1px solid {c['border_subtle']};
    }}

    QFrame#StatusStrip {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 5px;
    }}

    QFrame#MetricCard {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 5px;
    }}

    QFrame#MetricCard:hover {{
        border: 1px solid {c['border_default']};
        background-color: {c['bg_surface_elevated']};
    }}

    QFrame#SectionPanel {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 5px;
    }}

    QFrame#SectionHeader {{
        background-color: transparent;
        border-bottom: 1px solid {c['border_subtle']};
    }}

    QFrame#EmptyStateBox {{
        background-color: {c['bg_input']};
        border: 1px dashed {c['border_default']};
        border-radius: 4px;
    }}

    QLabel#BrandTitle {{
        font-size: 16px;
        font-weight: 700;
        letter-spacing: 1.5px;
        color: {c['text_primary']};
    }}

    QLabel#BrandTag {{
        font-size: 10px;
        font-weight: 600;
        color: {c['accent_emerald']};
        letter-spacing: 0.8px;
    }}

    QLabel#PageTitle {{
        font-size: 16px;
        font-weight: 600;
        color: {c['text_primary']};
    }}

    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {c['text_secondary']};
    }}

    QLabel#SectionLabel {{
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1.1px;
        color: {c['text_muted']};
    }}

    QLabel#PanelTitle {{
        font-size: 13px;
        font-weight: 600;
        color: {c['text_primary']};
    }}

    QLabel#MutedText {{
        color: {c['text_secondary']};
        font-size: 12px;
    }}

    QLabel#MonoText {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 12px;
        color: {c['text_secondary']};
    }}

    QPushButton#NavButton {{
        text-align: left;
        padding: 9px 12px;
        border: 1px solid transparent;
        border-left: 3px solid transparent;
        border-radius: 4px;
        background-color: transparent;
        color: {c['text_secondary']};
        font-size: 13px;
        font-weight: 500;
    }}

    QPushButton#NavButton:hover {{
        background-color: {c['bg_surface_elevated']};
        color: {c['text_primary']};
    }}

    QPushButton#NavButton[active="true"] {{
        background-color: {c['bg_surface_elevated']};
        border: 1px solid {c['border_subtle']};
        border-left: 3px solid {c['accent_blue']};
        color: {c['text_primary']};
        font-weight: 600;
    }}

    QPushButton#HeaderIconButton {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 4px;
        padding: 5px 10px;
        color: {c['text_secondary']};
        font-size: 12px;
    }}

    QPushButton#HeaderIconButton:hover {{
        background-color: {c['bg_surface_hover']};
        border: 1px solid {c['border_default']};
        color: {c['text_primary']};
    }}

    QPushButton#ActionButton {{
        background-color: {c['bg_surface_elevated']};
        border: 1px solid {c['border_default']};
        border-radius: 4px;
        padding: 6px 12px;
        color: {c['text_primary']};
        font-size: 12px;
        font-weight: 500;
    }}

    QPushButton#ActionButton:hover {{
        border-color: {c['accent_blue']};
        background-color: {c['bg_surface_hover']};
    }}

    QComboBox {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_default']};
        border-radius: 4px;
        padding: 5px 10px;
        color: {c['text_primary']};
        min-width: 120px;
    }}

    QComboBox::drop-down {{
        border: none;
        width: 20px;
    }}

    QComboBox QAbstractItemView {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_default']};
        selection-background-color: {c['bg_surface_hover']};
        color: {c['text_primary']};
    }}

    QPlainTextEdit#LogViewer {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 4px;
        padding: 8px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 12px;
        color: {c['text_secondary']};
        selection-background-color: {c['accent_blue_dim']};
    }}

    QTableWidget {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 4px;
        gridline-color: {c['border_subtle']};
        color: {c['text_primary']};
        font-size: 12px;
        selection-background-color: {c['bg_surface_hover']};
    }}

    QHeaderView::section {{
        background-color: {c['bg_surface_elevated']};
        color: {c['text_secondary']};
        border: none;
        border-bottom: 1px solid {c['border_default']};
        border-right: 1px solid {c['border_subtle']};
        padding: 6px 8px;
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
    }}

    QScrollArea {{
        border: none;
        background-color: transparent;
    }}

    QScrollBar:vertical {{
        background: {c['bg_window']};
        width: 8px;
        margin: 0px;
    }}

    QScrollBar::handle:vertical {{
        background: {c['border_default']};
        min-height: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: {c['text_muted']};
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}

    QScrollBar:horizontal {{
        background: {c['bg_window']};
        height: 8px;
        margin: 0px;
    }}

    QScrollBar::handle:horizontal {{
        background: {c['border_default']};
        min-width: 28px;
        border-radius: 4px;
    }}

    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}

    QFrame#Divider {{
        background-color: {c['border_subtle']};
        max-height: 1px;
        min-height: 1px;
    }}

    QLineEdit {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_default']};
        border-radius: 4px;
        padding: 5px 10px;
        color: {c['text_primary']};
        font-size: 12px;
    }}

    QLineEdit:focus {{
        border: 1px solid {c['border_focus']};
    }}

    QCheckBox {{
        color: {c['text_secondary']};
        spacing: 6px;
        font-size: 12px;
    }}

    QCheckBox::indicator {{
        width: 14px;
        height: 14px;
        border: 1px solid {c['border_default']};
        border-radius: 3px;
        background-color: {c['bg_input']};
    }}

    QCheckBox::indicator:checked {{
        background-color: {c['accent_blue']};
        border-color: {c['accent_blue']};
    }}

    QProgressBar {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_default']};
        border-radius: 4px;
        text-align: center;
        color: {c['text_primary']};
        font-size: 11px;
        min-height: 18px;
        max-height: 18px;
    }}

    QProgressBar::chunk {{
        background-color: {c['accent_blue']};
        border-radius: 3px;
    }}

    QTabWidget::pane {{
        border: 1px solid {c['border_subtle']};
        background-color: {c['bg_window']};
        border-radius: 4px;
        top: -1px;
    }}

    QTabBar::tab {{
        background-color: {c['bg_surface']};
        color: {c['text_secondary']};
        border: 1px solid {c['border_subtle']};
        border-bottom: none;
        padding: 7px 14px;
        margin-right: 4px;
        border-top-left-radius: 4px;
        border-top-right-radius: 4px;
        font-size: 12px;
        font-weight: 500;
    }}

    QTabBar::tab:hover {{
        color: {c['text_primary']};
        background-color: {c['bg_surface_elevated']};
    }}

    QTabBar::tab:selected {{
        background-color: {c['bg_surface_elevated']};
        color: {c['accent_blue']};
        border-color: {c['border_default']};
        font-weight: 600;
    }}

    QPlainTextEdit#DetailViewer {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 4px;
        padding: 8px;
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11px;
        color: {c['text_secondary']};
    }}
    """
