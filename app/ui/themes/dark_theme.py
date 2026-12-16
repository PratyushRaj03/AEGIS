"""Centralized Apple-inspired Liquid Glass design tokens, palette, QSS, and Win11 helpers."""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Any

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QWidget

FONT_DISPLAY = '"SF Pro Display", "Segoe UI Variable Display", "Segoe UI", "Inter", sans-serif'
FONT_TEXT = '"SF Pro Text", "Segoe UI Variable Text", "Segoe UI", "Inter", sans-serif'
FONT_MONO = '"Cascadia Mono", "Consolas", "SF Mono", monospace'

RADII: dict[str, int] = {
    "sidebar": 18,
    "toolbar": 16,
    "panel": 16,
    "card": 14,
    "dialog": 18,
    "button": 10,
    "input": 10,
    "pill": 12,
    "tab": 9,
}

SPACING: dict[str, int] = {
    "xs": 4,
    "sm": 8,
    "md": 12,
    "lg": 16,
    "xl": 20,
}

SHADOWS: dict[str, tuple[int, int, int]] = {
    "floating": (24, 0, 6),  # blur_radius, x_offset, y_offset
    "card": (16, 0, 4),
    "toast": (28, 0, 10),
}

COLORS: dict[str, str] = {
    "bg_window": "#090C10",
    "bg_canvas": "#0B0F16",
    "bg_sidebar": "#0E141E",
    "bg_header": "#101723",
    "bg_surface": "#121A26",
    "bg_surface_elevated": "#182232",
    "bg_surface_hover": "#202D42",
    "bg_input": "#0A0F17",
    "border_subtle": "#1E2A3B",
    "border_default": "#2A3950",
    "border_glass": "#2B3A4E",
    "border_focus": "#38BDF8",
    "text_primary": "#F1F5F9",
    "text_secondary": "#A5B4C6",
    "text_muted": "#6F8096",
    "accent_apple_blue": "#0A84FF",
    "accent_emerald": "#10B981",
    "accent_emerald_dim": "#0D3329",
    "accent_blue": "#38BDF8",
    "accent_cyan": "#38BDF8",
    "accent_blue_dim": "#102A3D",
    "accent_amber": "#F59E0B",
    "accent_amber_dim": "#33250B",
    "accent_red": "#FB7185",
    "accent_red_dim": "#3B141E",
}


def prefers_reduced_motion(settings: Any | None = None) -> bool:
    """Detect whether reduced motion is requested via AEGIS settings, env, or Windows OS."""
    if os.environ.get("AEGIS_REDUCED_MOTION", "").strip().lower() in {"1", "true", "yes"}:
        return True
    if os.environ.get("QT_QPA_PLATFORM", "").strip().lower() == "offscreen":
        return True
    if settings is not None and bool(getattr(settings, "reduced_motion", False)):
        return True
    if sys.platform == "win32":
        try:
            enabled = ctypes.c_int(1)
            # SPI_GETCLIENTAREAANIMATION (0x1042): False means user disabled OS UI animations
            ok = ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0)
            if ok and enabled.value == 0:
                return True
        except Exception:
            pass
    return False


def apply_windows_dark_frame(widget: QWidget) -> None:
    """Apply native Windows 11 dark titlebar chrome gently when running on Win32."""
    if sys.platform != "win32":
        return
    if os.environ.get("QT_QPA_PLATFORM", "").strip().lower() == "offscreen":
        return
    try:
        hwnd = int(widget.winId())
        dwmapi = ctypes.windll.dwmapi
        use_dark = ctypes.c_int(1)
        # DWMWA_USE_IMMUTABLE_DARK_MODE = 20 (Windows 11 / Win10 20H1+)
        dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(use_dark), ctypes.sizeof(use_dark))
        # DWMWA_WINDOW_CORNER_PREFERENCE = 33 (2 = DWMWCP_ROUND)
        corner_round = ctypes.c_int(2)
        dwmapi.DwmSetWindowAttribute(
            hwnd, 33, ctypes.byref(corner_round), ctypes.sizeof(corner_round)
        )
    except Exception:
        pass


def build_dark_palette() -> QPalette:
    """Construct a complete dark Fusion QPalette so native controls never render light defaults."""
    c = COLORS
    pal = QPalette()
    window = QColor(c["bg_window"])
    surface = QColor(c["bg_surface"])
    elevated = QColor(c["bg_surface_elevated"])
    input_bg = QColor(c["bg_input"])
    text = QColor(c["text_primary"])
    muted = QColor(c["text_secondary"])
    disabled = QColor(c["text_muted"])
    accent = QColor(c["accent_apple_blue"])

    for group in (QPalette.ColorGroup.Active, QPalette.ColorGroup.Inactive):
        pal.setColor(group, QPalette.ColorRole.Window, window)
        pal.setColor(group, QPalette.ColorRole.WindowText, text)
        pal.setColor(group, QPalette.ColorRole.Base, input_bg)
        pal.setColor(group, QPalette.ColorRole.AlternateBase, surface)
        pal.setColor(group, QPalette.ColorRole.ToolTipBase, elevated)
        pal.setColor(group, QPalette.ColorRole.ToolTipText, text)
        pal.setColor(group, QPalette.ColorRole.Text, text)
        pal.setColor(group, QPalette.ColorRole.Button, elevated)
        pal.setColor(group, QPalette.ColorRole.ButtonText, text)
        pal.setColor(group, QPalette.ColorRole.BrightText, QColor("#FFFFFF"))
        pal.setColor(group, QPalette.ColorRole.Highlight, accent)
        pal.setColor(group, QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
        pal.setColor(group, QPalette.ColorRole.PlaceholderText, disabled)
        pal.setColor(group, QPalette.ColorRole.Light, QColor(c["border_default"]))
        pal.setColor(group, QPalette.ColorRole.Mid, QColor(c["border_subtle"]))
        pal.setColor(group, QPalette.ColorRole.Dark, window)

    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, disabled)
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, disabled)
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, muted)
    return pal


def build_dark_stylesheet() -> str:
    """Build the master Liquid Glass Qt Style Sheet for AEGIS."""
    c = COLORS
    r = RADII
    return f"""
    QMainWindow, QDialog, QDialog#GlassDialog {{
        background-color: {c['bg_window']};
        color: {c['text_primary']};
        font-family: {FONT_TEXT};
        font-size: 13px;
    }}

    QWidget {{
        color: {c['text_primary']};
        font-family: {FONT_TEXT};
        selection-background-color: rgba(10, 132, 255, 0.35);
        selection-color: #FFFFFF;
    }}

    /* Scroll Areas remain transparent so the Liquid Glass ambient mesh breathes through */
    QScrollArea, QScrollArea > QWidget > QWidget {{
        background-color: transparent;
        border: none;
    }}

    /* Floating Liquid Glass Chrome */
    QFrame#SidebarPanel, QFrame#GlassSidebar {{
        background-color: rgba(15, 22, 33, 0.78);
        border: 1px solid rgba(255, 255, 255, 0.085);
        border-radius: {r['sidebar']}px;
    }}

    QFrame#TopHeader {{
        background-color: rgba(16, 23, 35, 0.76);
        border: 1px solid rgba(255, 255, 255, 0.085);
        border-radius: {r['toolbar']}px;
    }}

    QFrame#StatusStrip, QFrame#HeaderStrip {{
        background-color: rgba(19, 27, 40, 0.72);
        border: 1px solid rgba(255, 255, 255, 0.09);
        border-radius: {r['panel']}px;
    }}

    QFrame#MetricCard, QFrame#GlassCard {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(27, 37, 54, 0.78),
            stop: 1 rgba(16, 23, 35, 0.72)
        );
        border: 1px solid rgba(255, 255, 255, 0.095);
        border-radius: {r['card']}px;
    }}

    QFrame#MetricCard:hover, QFrame#GlassCard:hover {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(34, 47, 68, 0.86),
            stop: 1 rgba(21, 30, 45, 0.80)
        );
        border: 1px solid rgba(56, 189, 248, 0.36);
    }}

    QFrame#SectionPanel, QFrame#GlassPanel {{
        background-color: rgba(17, 24, 36, 0.74);
        border: 1px solid rgba(255, 255, 255, 0.085);
        border-radius: {r['panel']}px;
    }}

    QFrame#SectionHeader {{
        background-color: rgba(255, 255, 255, 0.025);
        border-top-left-radius: {r['panel']}px;
        border-top-right-radius: {r['panel']}px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.07);
    }}

    QFrame#EmptyStateBox {{
        background-color: rgba(12, 18, 27, 0.62);
        border: 1px dashed rgba(148, 163, 184, 0.25);
        border-radius: {r['card']}px;
    }}

    QFrame#ToastNotification, QFrame#GlassNotification {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(28, 39, 58, 0.94),
            stop: 1 rgba(15, 22, 34, 0.94)
        );
        border: 1px solid rgba(56, 189, 248, 0.42);
        border-radius: {r['panel']}px;
    }}

    QFrame#Divider {{
        background-color: rgba(255, 255, 255, 0.07);
        max-height: 1px;
        min-height: 1px;
    }}

    /* Typography Hierarchy */
    QLabel#BrandTitle {{
        font-family: {FONT_DISPLAY};
        font-size: 16px;
        font-weight: 700;
        letter-spacing: 1.4px;
        color: {c['text_primary']};
    }}

    QLabel#BrandTag {{
        font-size: 10px;
        font-weight: 700;
        color: {c['accent_cyan']};
        letter-spacing: 0.9px;
    }}

    QLabel#PageTitle {{
        font-family: {FONT_DISPLAY};
        font-size: 17px;
        font-weight: 700;
        letter-spacing: -0.2px;
        color: {c['text_primary']};
    }}

    QLabel#PageSubtitle {{
        font-size: 12px;
        color: {c['text_secondary']};
    }}

    QLabel#SectionLabel {{
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 0.8px;
        color: {c['text_muted']};
    }}

    QLabel#PanelTitle, QLabel#SubHeading {{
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

    QLabel#LiveAccent {{
        color: {c['accent_emerald']};
        font-weight: 700;
    }}

    /* Floating Sidebar Navigation Pills */
    QPushButton#NavButton {{
        text-align: left;
        padding: 9px 12px;
        border: 1px solid transparent;
        border-radius: 11px;
        background-color: transparent;
        color: {c['text_secondary']};
        font-size: 13px;
        font-weight: 500;
    }}

    QPushButton#NavButton:hover {{
        background-color: rgba(255, 255, 255, 0.06);
        border: 1px solid rgba(255, 255, 255, 0.06);
        color: {c['text_primary']};
    }}

    QPushButton#NavButton:focus {{
        border: 1.5px solid {c['border_focus']};
        color: {c['text_primary']};
    }}

    QPushButton#NavButton[active="true"] {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 1, y2: 0,
            stop: 0 rgba(10, 132, 255, 0.24),
            stop: 1 rgba(56, 189, 248, 0.10)
        );
        border: 1px solid rgba(56, 189, 248, 0.38);
        color: #FFFFFF;
        font-weight: 600;
    }}

    /* Translucent Liquid Glass Buttons */
    QPushButton, QPushButton#ActionButton, QPushButton#SecondaryButton,
    QPushButton#GlassButton, QDialogButtonBox QPushButton {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(255, 255, 255, 0.12),
            stop: 1 rgba(255, 255, 255, 0.05)
        );
        border: 1px solid rgba(255, 255, 255, 0.16);
        border-radius: {r['button']}px;
        padding: 7px 14px;
        color: {c['text_primary']};
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton:hover, QPushButton#ActionButton:hover,
    QPushButton#SecondaryButton:hover, QPushButton#GlassButton:hover {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(255, 255, 255, 0.14),
            stop: 1 rgba(255, 255, 255, 0.07)
        );
        border: 1px solid rgba(56, 189, 248, 0.45);
        color: #FFFFFF;
    }}

    QPushButton:pressed, QPushButton#GlassButton:pressed {{
        background-color: rgba(10, 132, 255, 0.18);
        border: 1px solid {c['accent_cyan']};
    }}

    QPushButton:focus, QPushButton#GlassButton:focus {{
        border: 1.5px solid {c['border_focus']};
    }}

    QPushButton:disabled {{
        background-color: rgba(255, 255, 255, 0.02);
        border: 1px solid rgba(255, 255, 255, 0.05);
        color: {c['text_muted']};
    }}

    QPushButton#PrimaryButton {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(36, 150, 255, 0.92),
            stop: 1 rgba(10, 120, 235, 0.88)
        );
        border: 1px solid rgba(125, 211, 252, 0.45);
        border-radius: {r['button']}px;
        padding: 7px 16px;
        color: #FFFFFF;
        font-weight: 600;
    }}

    QPushButton#PrimaryButton:hover {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(56, 165, 255, 0.98),
            stop: 1 rgba(10, 132, 255, 0.95)
        );
        border: 1px solid rgba(186, 230, 253, 0.65);
    }}

    QPushButton#PrimaryButton:pressed {{
        background-color: rgba(10, 110, 215, 0.92);
        border: 1px solid {c['accent_cyan']};
    }}

    QPushButton#PrimaryButton:disabled {{
        background-color: rgba(10, 132, 255, 0.25);
        border: 1px solid rgba(56, 189, 248, 0.15);
        color: rgba(255, 255, 255, 0.45);
    }}

    QPushButton#DangerButton {{
        background-color: rgba(251, 113, 133, 0.14);
        border: 1px solid rgba(251, 113, 133, 0.40);
        border-radius: {r['button']}px;
        padding: 7px 14px;
        color: #FDA4AF;
        font-weight: 600;
    }}

    QPushButton#DangerButton:hover {{
        background-color: rgba(251, 113, 133, 0.24);
        border: 1px solid #FB7185;
        color: #FFFFFF;
    }}

    QPushButton#DangerButton:pressed {{
        background-color: rgba(225, 29, 72, 0.30);
        border: 1px solid #FDA4AF;
    }}

    QPushButton#HeaderIconButton, QPushButton#GlassIconButton {{
        background-color: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.10);
        border-radius: 10px;
        padding: 6px 11px;
        color: {c['text_secondary']};
        font-size: 12px;
        font-weight: 600;
    }}

    QPushButton#HeaderIconButton:hover, QPushButton#GlassIconButton:hover {{
        background-color: rgba(255, 255, 255, 0.11);
        border: 1px solid rgba(56, 189, 248, 0.38);
        color: {c['text_primary']};
    }}

    /* Translucent Glass Inputs & Selectors */
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox, QDateEdit {{
        background-color: rgba(10, 15, 23, 0.84);
        border: 1px solid rgba(255, 255, 255, 0.10);
        border-radius: {r['input']}px;
        padding: 6px 10px;
        color: {c['text_primary']};
        font-size: 12px;
    }}

    QLineEdit#GlassSearchBar {{
        border-radius: 15px;
        padding: 7px 14px;
        background-color: rgba(12, 18, 28, 0.88);
        border: 1px solid rgba(255, 255, 255, 0.11);
    }}

    QLineEdit:focus, QLineEdit#GlassSearchBar:focus,
    QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus,
    QDoubleSpinBox:focus, QComboBox:focus, QDateEdit:focus {{
        border: 1.5px solid {c['border_focus']};
        background-color: rgba(13, 20, 31, 0.94);
    }}

    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: top right;
        width: 24px;
        border-left: 1px solid rgba(255, 255, 255, 0.08);
    }}

    QComboBox QAbstractItemView {{
        background-color: #111926;
        border: 1px solid rgba(56, 189, 248, 0.35);
        border-radius: 10px;
        padding: 4px;
        color: {c['text_primary']};
        selection-background-color: rgba(10, 132, 255, 0.32);
        outline: none;
    }}

    QCheckBox {{
        spacing: 7px;
        color: {c['text_secondary']};
        font-size: 12px;
    }}

    QCheckBox::indicator {{
        width: 16px;
        height: 16px;
        border-radius: 5px;
        border: 1px solid rgba(255, 255, 255, 0.22);
        background-color: rgba(10, 15, 23, 0.85);
    }}

    QCheckBox::indicator:checked {{
        background-color: {c['accent_apple_blue']};
        border: 1px solid {c['accent_cyan']};
    }}

    /* Segmented Liquid Glass Tabs */
    QTabWidget::pane {{
        background-color: rgba(16, 23, 35, 0.68);
        border: 1px solid rgba(255, 255, 255, 0.085);
        border-radius: {r['panel']}px;
        padding: 8px;
        top: 6px;
    }}

    QTabBar {{
        background-color: rgba(12, 18, 27, 0.72);
        border: 1px solid rgba(255, 255, 255, 0.075);
        border-radius: 12px;
        padding: 3px;
    }}

    QTabBar::tab {{
        background-color: transparent;
        border: 1px solid transparent;
        border-radius: {r['tab']}px;
        padding: 7px 14px;
        margin-right: 4px;
        color: {c['text_secondary']};
        font-size: 12px;
        font-weight: 600;
    }}

    QTabBar::tab:hover {{
        background-color: rgba(255, 255, 255, 0.05);
        color: {c['text_primary']};
    }}

    QTabBar::tab:selected {{
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 0, y2: 1,
            stop: 0 rgba(42, 58, 84, 0.86),
            stop: 1 rgba(25, 36, 54, 0.84)
        );
        border: 1px solid rgba(56, 189, 248, 0.35);
        color: #FFFFFF;
    }}

    QTabBar::tab:focus {{
        border: 1.5px solid {c['border_focus']};
    }}

    /* Liquid Glass Tables */
    QTableWidget, QTableView, QTreeWidget {{
        background-color: rgba(11, 16, 25, 0.72);
        alternate-background-color: rgba(18, 26, 39, 0.56);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        gridline-color: rgba(255, 255, 255, 0.045);
        color: {c['text_primary']};
        font-size: 12px;
        outline: none;
    }}

    QTableWidget::item, QTableView::item {{
        padding: 6px 8px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.04);
    }}

    QTableWidget::item:hover, QTableView::item:hover {{
        background-color: rgba(56, 189, 248, 0.09);
    }}

    QTableWidget::item:selected, QTableView::item:selected {{
        background-color: rgba(10, 132, 255, 0.25);
        color: #FFFFFF;
    }}

    QHeaderView::section {{
        background-color: rgba(17, 25, 38, 0.90);
        color: {c['text_muted']};
        border: none;
        border-bottom: 1px solid rgba(255, 255, 255, 0.09);
        padding: 7px 10px;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.7px;
    }}

    QTableCornerButton::section {{
        background-color: rgba(17, 25, 38, 0.90);
        border: none;
    }}

    /* Progress Bars */
    QProgressBar {{
        background-color: rgba(10, 15, 23, 0.85);
        border: 1px solid rgba(255, 255, 255, 0.09);
        border-radius: 7px;
        text-align: center;
        color: {c['text_primary']};
        font-size: 11px;
        font-weight: 600;
        min-height: 16px;
    }}

    QProgressBar::chunk {{
        border-radius: 6px;
        background-color: qlineargradient(
            x1: 0, y1: 0, x2: 1, y2: 0,
            stop: 0 #0A84FF,
            stop: 1 #38BDF8
        );
    }}

    /* Minimal Scrollbars */
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 4px 1px 4px 1px;
    }}

    QScrollBar::handle:vertical {{
        background: rgba(148, 163, 184, 0.26);
        border-radius: 4px;
        min-height: 28px;
    }}

    QScrollBar::handle:vertical:hover {{
        background: rgba(56, 189, 248, 0.45);
    }}

    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 1px 4px 1px 4px;
    }}

    QScrollBar::handle:horizontal {{
        background: rgba(148, 163, 184, 0.26);
        border-radius: 4px;
        min-width: 28px;
    }}

    QScrollBar::add-line, QScrollBar::sub-line,
    QScrollBar::add-page, QScrollBar::sub-page {{
        background: none;
        border: none;
    }}

    QPlainTextEdit#LogViewer {{
        background-color: rgba(9, 13, 20, 0.88);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        font-family: {FONT_MONO};
        font-size: 12px;
        padding: 10px;
    }}

    QSplitter::handle {{
        background-color: rgba(255, 255, 255, 0.06);
        border-radius: 2px;
    }}

    QSplitter::handle:hover {{
        background-color: rgba(56, 189, 248, 0.35);
    }}
    """
