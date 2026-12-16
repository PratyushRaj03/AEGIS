"""Core Liquid Glass controls: buttons, toggles, search bars, inputs, tables, tabs & dialogs."""

from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QRectF,
    QSize,
    Qt,
    QVariantAnimation,
)
from PySide6.QtGui import QColor, QLinearGradient, QPainter, QPaintEvent, QPen
from PySide6.QtWidgets import (
    QAbstractButton,
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QTabBar,
    QTableWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS, prefers_reduced_motion


def paint_glass_surface(
    widget: QWidget,
    painter: QPainter,
    *,
    radius: float = 14.0,
    highlight_alpha: int = 28,
    accent_hex: str | None = None,
) -> None:
    """Paint a translucent specular top highlight and subtle side reflection onto a frame."""
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    rect = QRectF(widget.rect()).adjusted(0.5, 0.5, -0.5, -0.5)

    # Top luminous specular edge (Liquid Glass signature rim)
    grad = QLinearGradient(rect.left() + radius, rect.top(), rect.right() - radius, rect.top())
    grad.setColorAt(0.0, QColor(255, 255, 255, 4))
    grad.setColorAt(0.25, QColor(255, 255, 255, highlight_alpha))
    if accent_hex:
        accent_c = QColor(accent_hex)
        accent_c.setAlpha(48)
        grad.setColorAt(0.5, accent_c)
    else:
        grad.setColorAt(0.5, QColor(255, 255, 255, highlight_alpha + 10))
    grad.setColorAt(0.75, QColor(255, 255, 255, highlight_alpha))
    grad.setColorAt(1.0, QColor(255, 255, 255, 4))

    pen = QPen(grad, 1.0)
    painter.setPen(pen)
    painter.drawLine(
        int(rect.left() + radius),
        int(rect.top() + 1),
        int(rect.right() - radius),
        int(rect.top() + 1),
    )
    painter.restore()


class GlassButton(QPushButton):
    """Translucent rounded Liquid Glass button supporting primary, glass, and danger variants."""

    def __init__(
        self,
        text: str = "",
        *,
        variant: str = "glass",
        icon_name: str | None = None,
        icon_color: str | None = None,
        parent=None,
    ) -> None:
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        role_map = {
            "primary": "PrimaryButton",
            "danger": "DangerButton",
            "secondary": "SecondaryButton",
            "glass": "GlassButton",
        }
        self.setObjectName(role_map.get(variant, "GlassButton"))
        self._variant = variant
        if icon_name:
            fg = icon_color or ("#FFFFFF" if variant == "primary" else COLORS["text_primary"])
            self.setIcon(render_svg_icon(icon_name, fg, size=14))
            self.setIconSize(QSize(14, 14))

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        if not self.isEnabled():
            return
        painter = QPainter(self)
        alpha = 46 if self._variant == "primary" else 28
        accent = "#FB7185" if self._variant == "danger" else None
        paint_glass_surface(
            self,
            painter,
            radius=10.0,
            highlight_alpha=alpha,
            accent_hex=accent,
        )


class GlassIconButton(QPushButton):
    """Compact Liquid Glass icon button with accessible tooltip and hover sheen."""

    def __init__(
        self,
        icon_name: str,
        *,
        tooltip: str = "",
        text: str = "",
        icon_color: str | None = None,
        icon_size: int = 15,
        parent=None,
    ) -> None:
        super().__init__(text, parent)
        self.setObjectName("GlassIconButton")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        icon = render_svg_icon(icon_name, icon_color or COLORS["text_secondary"], size=icon_size)
        self.setIcon(icon)
        self.setIconSize(QSize(icon_size, icon_size))
        if tooltip:
            self.setToolTip(tooltip)
            self.setAccessibleName(tooltip)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        if self.isEnabled():
            painter = QPainter(self)
            paint_glass_surface(self, painter, radius=10.0, highlight_alpha=24)


class GlassToggle(QAbstractButton):
    """Animated macOS/iOS-style Liquid Glass pill switch respecting reduced motion."""

    def __init__(self, text: str = "", *, checked: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(checked)
        self.setText(text)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._track_w = 40
        self._track_h = 22
        self._knob_pos = 1.0 if checked else 0.0
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(0 if prefers_reduced_motion() else 140)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_value)
        self.toggled.connect(self._start_toggle_anim)

    def sizeHint(self) -> QSize:
        fm = self.fontMetrics()
        text_w = fm.horizontalAdvance(self.text()) + (10 if self.text() else 0)
        return QSize(self._track_w + text_w + 4, max(self._track_h + 4, fm.height() + 6))

    def _on_anim_value(self, value: object) -> None:
        self._knob_pos = float(value)  # type: ignore[arg-type]
        self.update()

    def _start_toggle_anim(self, checked: bool) -> None:
        target = 1.0 if checked else 0.0
        if prefers_reduced_motion():
            self._knob_pos = target
            self.update()
            return
        self._anim.stop()
        self._anim.setStartValue(self._knob_pos)
        self._anim.setEndValue(target)
        self._anim.start()

    def paintEvent(self, event: QPaintEvent) -> None:
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        cy = self.height() / 2.0
        track_rect = QRectF(1.0, cy - self._track_h / 2.0, self._track_w, self._track_h)

        if self.isChecked():
            track_bg = QColor("#0A84FF") if self.isEnabled() else QColor(10, 132, 255, 95)
            border_c = QColor(125, 211, 252, 160)
        else:
            track_bg = QColor(24, 34, 49, 215)
            border_c = QColor(255, 255, 255, 45)

        if self.hasFocus():
            border_c = QColor("#38BDF8")

        painter.setBrush(track_bg)
        painter.setPen(QPen(border_c, 1.3 if self.hasFocus() else 1.0))
        painter.drawRoundedRect(track_rect, self._track_h / 2.0, self._track_h / 2.0)

        # Thumb knob with specular highlight
        margin = 3.0
        knob_d = self._track_h - margin * 2.0
        travel = self._track_w - margin * 2.0 - knob_d
        knob_x = track_rect.left() + margin + travel * self._knob_pos
        knob_rect = QRectF(knob_x, track_rect.top() + margin, knob_d, knob_d)

        painter.setBrush(QColor("#F8FAFC") if self.isEnabled() else QColor("#94A3B8"))
        painter.setPen(QPen(QColor(255, 255, 255, 190), 0.8))
        painter.drawEllipse(knob_rect)

        if self.text():
            painter.setPen(
                QColor(COLORS["text_primary"] if self.isEnabled() else COLORS["text_muted"])
            )
            text_rect = QRectF(
                track_rect.right() + 9.0,
                0.0,
                self.width() - track_rect.right() - 10.0,
                self.height(),
            )
            painter.drawText(
                text_rect,
                int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
                self.text(),
            )


class GlassInput(QLineEdit):
    """Frosted translucent single-line text input with subtle cyan focus highlight."""

    def __init__(self, placeholder: str = "", *, text: str = "", parent=None) -> None:
        super().__init__(text, parent)
        if placeholder:
            self.setPlaceholderText(placeholder)
        self.setMinimumWidth(0)


class GlassSearchBar(QLineEdit):
    """Capsule Liquid Glass search input with embedded search glyph and clear action."""

    def __init__(self, placeholder: str = "Search...", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("GlassSearchBar")
        self.setPlaceholderText(placeholder)
        self.setClearButtonEnabled(True)
        self.setMinimumWidth(0)
        icon = render_svg_icon("search", COLORS["text_muted"], size=14)
        self.addAction(icon, QLineEdit.ActionPosition.LeadingPosition)


class GlassTabBar(QTabBar):
    """Segmented Liquid Glass tab bar with expanding capsule pills."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setDrawBase(False)
        self.setExpanding(False)
        self.setUsesScrollButtons(True)


class GlassTable(QTableWidget):
    """Pre-styled translucent Liquid Glass table supporting smooth scrolling & sorting."""

    def __init__(
        self,
        rows: int = 0,
        cols: int = 0,
        *,
        headers: list[str] | None = None,
        parent=None,
    ) -> None:
        super().__init__(rows, cols, parent)
        if headers is not None:
            self.setColumnCount(len(headers))
            self.setHorizontalHeaderLabels(headers)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.verticalHeader().setVisible(False)
        self.setShowGrid(False)
        hdr = self.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)


class GlassDialog(QDialog):
    """Dark translucent Liquid Glass dialog base with specular rim and branded header."""

    def __init__(
        self,
        title: str,
        *,
        subtitle: str = "",
        icon_name: str = "shield",
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("GlassDialog")
        self.setWindowTitle(title)
        self._root = QVBoxLayout(self)
        self._root.setContentsMargins(20, 18, 20, 18)
        self._root.setSpacing(12)

        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        icon_lbl = QLabel()
        pixmap = render_svg_icon(icon_name, COLORS["accent_cyan"], size=24).pixmap(24, 24)
        icon_lbl.setPixmap(pixmap)
        hdr.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        t_lbl = QLabel(title)
        t_lbl.setObjectName("PageTitle")
        t_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        title_col.addWidget(t_lbl)
        if subtitle:
            s_lbl = QLabel(subtitle)
            s_lbl.setObjectName("MutedText")
            s_lbl.setWordWrap(True)
            title_col.addWidget(s_lbl)
        hdr.addLayout(title_col, 1)
        self._root.addLayout(hdr)

        self.body_layout = QVBoxLayout()
        self.body_layout.setSpacing(10)
        self._root.addLayout(self.body_layout, 1)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        paint_glass_surface(self, painter, radius=16.0, highlight_alpha=24)


def apply_glass_tabs(tabs: QTabWidget) -> None:
    """Attach a segmented GlassTabBar onto any existing QTabWidget cleanly."""
    bar = GlassTabBar(tabs)
    tabs.setTabBar(bar)
