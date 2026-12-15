"""Apple-inspired dark workstation palette, typography tokens, and master QSS stylesheet."""

from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

FONT_UI = '"Segoe UI Variable Text", "Inter 18pt", "Segoe UI", sans-serif'
FONT_DISPLAY = '"Segoe UI Variable Display", "Inter 18pt", "Segoe UI", sans-serif'
FONT_MONO = '"Consolas", "Courier New", monospace'

COLORS: dict[str, str] = {
    "bg_window": "#090C10",
    "bg_window_alt": "#0D1117",
    "bg_sidebar": "#10141C",
    "bg_header": "#0D1118",
    "bg_surface": "#141A24",
    "bg_surface_solid": "#141A24",
    "bg_surface_elevated": "#1B2331",
    "bg_surface_hover": "#232D3F",
    "bg_glass": "#18202C",
    "bg_input": "#0B0E14",
    "bg_input_solid": "#0B0E14",
    "border_subtle": "#202837",
    "border_default": "#2A3548",
    "border_highlight": "#394862",
    "border_focus": "#0A84FF",
    "text_primary": "#F5F7FA",
    "text_secondary": "#9CA7B8",
    "text_muted": "#6D7888",
    "accent_emerald": "#10B981",
    "accent_emerald_dim": "#0E2D24",
    "accent_blue": "#0A84FF",
    "accent_cyan": "#38BDF8",
    "accent_blue_dim": "#102845",
    "accent_cyan_dim": "#102B3D",
    "accent_amber": "#F59E0B",
    "accent_amber_dim": "#2D210B",
    "accent_red": "#FF453A",
    "accent_red_dim": "#35161B",
    "accent_purple": "#BF5AF2",
}


def build_dark_palette() -> QPalette:
    """Build a complete dark QPalette so Fusion never paints light-grey defaults."""
    palette = QPalette()
    bg_win = QColor(COLORS["bg_window"])
    bg_base = QColor(COLORS["bg_input"])
    bg_alt = QColor(COLORS["bg_surface"])
    bg_btn = QColor(COLORS["bg_surface_elevated"])
    fg_main = QColor(COLORS["text_primary"])
    fg_muted = QColor(COLORS["text_muted"])
    accent = QColor(COLORS["accent_blue"])

    palette.setColor(QPalette.ColorRole.Window, bg_win)
    palette.setColor(QPalette.ColorRole.WindowText, fg_main)
    palette.setColor(QPalette.ColorRole.Base, bg_base)
    palette.setColor(QPalette.ColorRole.AlternateBase, bg_alt)
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor("#1A212D"))
    palette.setColor(QPalette.ColorRole.ToolTipText, fg_main)
    palette.setColor(QPalette.ColorRole.Text, fg_main)
    palette.setColor(QPalette.ColorRole.PlaceholderText, fg_muted)
    palette.setColor(QPalette.ColorRole.Button, bg_btn)
    palette.setColor(QPalette.ColorRole.ButtonText, fg_main)
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.Highlight, accent)
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.Mid, QColor(COLORS["border_subtle"]))
    palette.setColor(QPalette.ColorRole.Dark, bg_win)
    palette.setColor(QPalette.ColorRole.Light, QColor(COLORS["border_default"]))
    palette.setColor(
        QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, fg_muted
    )
    palette.setColor(
        QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, fg_muted
    )
    return palette


def build_dark_stylesheet() -> str:
    """Return the master Apple-inspired dark workstation Qt Style Sheet."""
    c = COLORS
    return f"""
    QMainWindow, QDialog, QMessageBox {{
        background-color: {c['bg_window']};
        color: {c['text_primary']};
        font-family: {FONT_UI};
        font-size: 13px;
    }}

    QWidget {{
        color: {c['text_primary']};
        font-family: {FONT_UI};
    }}

    QToolTip {{
        background-color: #1A212D;
        color: {c['text_primary']};
        border: 1px solid {c['border_default']};
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12px;
    }}

    QFrame#SidebarPanel {{
        background-color: {c['bg_sidebar']};
        border-right: 1px solid {c['border_subtle']};
    }}

    QFrame#TopHeader {{
        background-color: {c['bg_header']};
        border-bottom: 1px solid {c['border_subtle']};
    }}

    QFrame#StatusStrip, QFrame#HeaderStrip {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 12px;
    }}

    QFrame#MetricCard {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 12px;
    }}

    QFrame#MetricCard:hover {{
        border: 1px solid {c['border_highlight']};
        background-color: {c['bg_surface_elevated']};
    }}

    QFrame#SectionPanel {{
        background-color: {c['bg_surface']};
        border: 1px solid {c['border_subtle']};
        border-radius: 12px;
    }}

    QFrame#SectionHeader {{
        background-color: #171E29;
        border-top-left-radius: 12px;
        border-top-right-radius: 12px;
        border-bottom: 1px solid {c['border_subtle']};
    }}

    QFrame#EmptyStateBox {{
        background-color: #0E131B;
        border: 1px dashed {c['border_default']};
        border-radius: 12px;
    }}

    QFrame#NotificationToast {{
        background-color: #18202C;
        border: 1px solid {c['border_highlight']};
        border-radius: 12px;
    }}

    QFrame#GlassPill {{
        background-color: {c['bg_glass']};
        border: 1px solid {c['border_subtle']};
        border-radius: 9px;
    }}

    QLabel#BrandTitle {{
        font-family: {FONT_DISPLAY};
        font-size: 16px;
        font-weight: 700;
        letter-spacing: 1.4px;
        color: {c['text_primary']};
    }}

    QLabel#BrandTag {{
        font-size: 10px;
        font-weight: 600;
        color: {c['accent_cyan']};
        letter-spacing: 0.7px;
    }}

    QLabel#PageTitle {{
        font-family: {FONT_DISPLAY};
        font-size: 17px;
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
        letter-spacing: 0.9px;
        color: {c['text_muted']};
    }}

    QLabel#PanelTitle {{
        font-family: {FONT_DISPLAY};
        font-size: 13px;
        font-weight: 600;
        color: {c['text_primary']};
    }}

    QLabel#MutedText {{
        color: {c['text_secondary']};
        font-size: 12px;
    }}

    QLabel#MonoText {{
        font-family: {FONT_MONO};
        font-size: 12px;
        color: {c['text_secondary']};
    }}

    QLabel#SuccessText {{
        color: {c['accent_emerald']};
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton {{
        background-color: {c['bg_surface_elevated']};
        border: 1px solid {c['border_default']};
        border-radius: 8px;
        padding: 7px 14px;
        color: {c['text_primary']};
        font-size: 12px;
        font-weight: 500;
    }}

    QPushButton:hover {{
        background-color: {c['bg_surface_hover']};
        border: 1px solid {c['border_highlight']};
    }}

    QPushButton:pressed {{
        background-color: #2A3548;
    }}

    QPushButton:disabled {{
        background-color: #121720;
        border: 1px solid #1C2330;
        color: {c['text_muted']};
    }}

    QPushButton#NavButton {{
        text-align: left;
        padding: 8px 12px;
        border: 1px solid transparent;
        border-radius: 9px;
        background-color: transparent;
        color: {c['text_secondary']};
        font-size: 13px;
        font-weight: 500;
    }}

    QPushButton#NavButton:hover {{
        background-color: #19212E;
        color: {c['text_primary']};
    }}

    QPushButton#NavButton[active="true"] {{
        background-color: {c['accent_blue_dim']};
        border: 1px solid #24578F;
        color: {c['text_primary']};
        font-weight: 600;
    }}

    QPushButton#HeaderIconButton {{
        background-color: {c['bg_glass']};
        border: 1px solid {c['border_subtle']};
        border-radius: 8px;
        padding: 6px 12px;
        color: {c['text_secondary']};
        font-size: 12px;
        font-weight: 500;
    }}

    QPushButton#HeaderIconButton:hover {{
        background-color: {c['bg_surface_hover']};
        border: 1px solid {c['border_default']};
        color: {c['text_primary']};
    }}

    QPushButton#PrimaryButton {{
        background-color: {c['accent_blue']};
        border: 1px solid #3A9EFF;
        border-radius: 8px;
        padding: 7px 14px;
        color: #FFFFFF;
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton#PrimaryButton:hover {{
        background-color: #1F8FFF;
        border-color: #67B4FF;
    }}

    QPushButton#ActionButton, QPushButton#SecondaryButton {{
        background-color: {c['bg_surface_elevated']};
        border: 1px solid {c['border_default']};
        border-radius: 8px;
        padding: 6px 13px;
        color: {c['text_primary']};
        font-size: 12px;
        font-weight: 500;
    }}

    QPushButton#ActionButton:hover, QPushButton#SecondaryButton:hover {{
        border-color: {c['accent_cyan']};
        background-color: {c['bg_surface_hover']};
    }}

    QPushButton#DangerButton {{
        background-color: {c['accent_red_dim']};
        border: 1px solid #6E2730;
        border-radius: 8px;
        padding: 6px 13px;
        color: #FF8A80;
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton#DangerButton:hover:enabled {{
        background-color: #511E25;
        border-color: {c['accent_red']};
        color: #FFFFFF;
    }}

    QComboBox, QSpinBox, QDoubleSpinBox {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_default']};
        border-radius: 8px;
        padding: 5px 10px;
        color: {c['text_primary']};
        font-size: 12px;
        min-width: 110px;
    }}

    QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
        border: 1px solid {c['border_focus']};
    }}

    QComboBox::drop-down {{
        border: none;
        width: 22px;
    }}

    QComboBox QAbstractItemView {{
        background-color: #161C26;
        border: 1px solid {c['border_default']};
        border-radius: 8px;
        padding: 4px;
        selection-background-color: {c['accent_blue_dim']};
        selection-color: {c['text_primary']};
        color: {c['text_primary']};
        outline: 0;
    }}

    QPlainTextEdit, QTextEdit {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 10px;
        padding: 8px;
        font-size: 12px;
        color: {c['text_primary']};
        selection-background-color: {c['accent_blue_dim']};
    }}

    QPlainTextEdit#LogViewer {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 10px;
        padding: 10px;
        font-family: {FONT_MONO};
        font-size: 12px;
        color: {c['text_secondary']};
        selection-background-color: {c['accent_blue_dim']};
    }}

    QPlainTextEdit#DetailViewer {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 10px;
        padding: 10px;
        font-family: {FONT_MONO};
        font-size: 11px;
        color: {c['text_secondary']};
        selection-background-color: {c['accent_blue_dim']};
    }}

    QTableWidget {{
        background-color: {c['bg_input']};
        border: 1px solid {c['border_subtle']};
        border-radius: 10px;
        gridline-color: #1A212D;
        color: {c['text_primary']};
        font-size: 12px;
        selection-background-color: {c['accent_blue_dim']};
        selection-color: {c['text_primary']};
        outline: 0;
    }}

    QTableWidget::item {{
        padding: 6px 8px;
        border-bottom: 1px solid #161C26;
    }}

    QTableWidget::item:selected {{
        background-color: {c['accent_blue_dim']};
        color: {c['text_primary']};
    }}

    QHeaderView {{
        background-color: #141923;
    }}

    QHeaderView::section {{
        background-color: #141923;
        color: {c['text_secondary']};
        border: none;
        border-bottom: 1px solid {c['border_default']};
        border-right: 1px solid #1C2330;
        padding: 7px 10px;
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }}

    QTableCornerButton::section {{
        background-color: #141923;
        border: none;
    }}

    QScrollArea {{
        border: none;
        background-color: transparent;
    }}

    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 4px 1px 4px 1px;
    }}

    QScrollBar::handle:vertical {{
        background: #2C3648;
        min-height: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: #42516B;
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}

    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 1px 4px 1px 4px;
    }}

    QScrollBar::handle:horizontal {{
        background: #2C3648;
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
        border-radius: 8px;
        padding: 6px 11px;
        color: {c['text_primary']};
        font-size: 12px;
    }}

    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
        border: 1px solid {c['border_focus']};
    }}

    QCheckBox {{
        color: {c['text_secondary']};
        spacing: 7px;
        font-size: 12px;
    }}

    QCheckBox::indicator {{
        width: 15px;
        height: 15px;
        border: 1px solid {c['border_default']};
        border-radius: 5px;
        background-color: {c['bg_input']};
    }}

    QCheckBox::indicator:checked {{
        background-color: {c['accent_blue']};
        border-color: {c['accent_blue']};
    }}

    QProgressBar {{
        background-color: #121720;
        border: 1px solid {c['border_subtle']};
        border-radius: 7px;
        text-align: center;
        color: {c['text_primary']};
        font-size: 10px;
        font-weight: 600;
        min-height: 14px;
        max-height: 14px;
    }}

    QProgressBar::chunk {{
        background-color: qlineargradient(
            x1:0, y1:0, x2:1, y2:0,
            stop:0 {c['accent_blue']},
            stop:1 {c['accent_cyan']}
        );
        border-radius: 6px;
    }}

    QTabWidget::pane {{
        border: 1px solid {c['border_subtle']};
        background-color: #10151E;
        border-radius: 12px;
        top: 6px;
        padding: 4px;
    }}

    QTabWidget::tab-bar {{
        background: transparent;
    }}

    QTabBar {{
        background-color: transparent;
    }}

    QTabBar::tab {{
        background-color: #131822;
        color: {c['text_secondary']};
        border: 1px solid {c['border_subtle']};
        padding: 7px 14px;
        margin-right: 6px;
        border-radius: 8px;
        font-size: 12px;
        font-weight: 500;
    }}

    QTabBar::tab:hover {{
        color: {c['text_primary']};
        background-color: #1B2331;
    }}

    QTabBar::tab:selected {{
        background-color: {c['accent_blue_dim']};
        color: {c['text_primary']};
        border: 1px solid #2C67A8;
        font-weight: 600;
    }}

    QSplitter::handle {{
        background-color: {c['border_subtle']};
        border-radius: 2px;
        margin: 4px 0px;
    }}

    QSplitter::handle:hover {{
        background-color: {c['accent_blue']};
    }}
    """
