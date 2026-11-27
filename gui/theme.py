"""Light and dark themes: one set of colour tokens drives the palette and the stylesheet."""

from __future__ import annotations

import atexit
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Theme:
    name: str
    window: str
    surface: str
    border: str
    text: str
    muted: str
    disabled: str
    hover: str
    pressed: str
    track: str
    selection: str
    accent: str
    accent_hover: str
    accent_off: str
    on_accent: str
    danger: str
    success: str
    warning: str


LIGHT = Theme(
    name="light",
    window="#f4f4f6",
    surface="#ffffff",
    border="#d8d8dd",
    text="#1c1c1e",
    muted="#6b6b70",
    disabled="#a9a9ae",
    hover="#f1f1f4",
    pressed="#e6e6ea",
    track="#e4e4e8",
    selection="#e3ecff",
    accent="#2f5fe0",
    accent_hover="#2452cc",
    accent_off="#b4c4ee",
    on_accent="#ffffff",
    danger="#c0392b",
    success="#1e8449",
    warning="#a8650a",
)

DARK = Theme(
    name="dark",
    window="#1c1c1e",
    surface="#28282b",
    border="#3c3c41",
    text="#f2f2f4",
    muted="#a0a0a6",
    disabled="#66666b",
    hover="#323236",
    pressed="#3a3a3f",
    track="#3a3a3f",
    selection="#2b3a5c",
    accent="#3f6ff0",
    accent_hover="#5582f5",
    accent_off="#2c3f73",
    on_accent="#ffffff",
    danger="#ff7b72",
    success="#56d364",
    warning="#e3b341",
)

_current = LIGHT
_assets: Path | None = None


def current() -> Theme:
    return _current


def _icon(name: str, path_data: str, colour: str) -> str:
    """Write a small stroked SVG icon to disk so the stylesheet can reference it."""
    global _assets
    if _assets is None:
        _assets = Path(tempfile.mkdtemp(prefix="filecrypt-ui-"))
        atexit.register(shutil.rmtree, _assets, ignore_errors=True)
    path = _assets / f"{name}-{colour.lstrip('#')}.svg"
    if not path.exists():
        path.write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 12 12">'
            f'<path d="{path_data}" fill="none" stroke="{colour}" '
            'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>'
        )
    return path.as_posix()


def _palette(t: Theme) -> QPalette:
    palette = QPalette()
    roles = {
        QPalette.ColorRole.Window: t.window,
        QPalette.ColorRole.WindowText: t.text,
        QPalette.ColorRole.Base: t.surface,
        QPalette.ColorRole.AlternateBase: t.hover,
        QPalette.ColorRole.Text: t.text,
        QPalette.ColorRole.Button: t.surface,
        QPalette.ColorRole.ButtonText: t.text,
        QPalette.ColorRole.ToolTipBase: t.surface,
        QPalette.ColorRole.ToolTipText: t.text,
        QPalette.ColorRole.PlaceholderText: t.disabled,
        QPalette.ColorRole.Highlight: t.accent,
        QPalette.ColorRole.HighlightedText: t.on_accent,
        QPalette.ColorRole.Mid: t.border,
        QPalette.ColorRole.Dark: t.border,
        QPalette.ColorRole.Light: t.surface,
    }
    for role, colour in roles.items():
        palette.setColor(role, QColor(colour))
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(t.disabled))
    return palette


def _stylesheet(t: Theme) -> str:
    chevron = _icon("chevron", "M2.5 4.5 6 8l3.5-3.5", t.muted)
    check = _icon("check", "M2.6 6.3 5 8.6 9.4 3.6", t.on_accent)
    return f"""
    QWidget {{ font-size: 13px; color: {t.text}; }}
    QMainWindow, QWidget#root {{ background: {t.window}; }}
    QToolTip {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border}; padding: 4px 6px; }}

    QFrame#card {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 10px; }}
    QFrame#card[dropTarget="true"] {{ border: 2px solid {t.accent}; }}
    QFrame#rule {{ background: {t.border}; border: none; max-height: 1px; min-height: 1px; }}

    QLabel#fieldLabel {{ color: {t.muted}; }}
    QLabel#muted, QLabel#formatDetails {{ color: {t.muted}; }}
    QLabel#formatSummary {{ font-weight: 600; }}
    QLabel#formatWarning {{ color: {t.warning}; font-weight: 600; }}
    QLabel#command {{ color: {t.muted}; font-family: Menlo, Consolas, "DejaVu Sans Mono", monospace; font-size: 12px; }}
    QLabel#emptyTitle {{ font-size: 16px; font-weight: 600; color: {t.text}; }}
    QLabel#emptyHint {{ color: {t.muted}; }}
    QLabel#error {{ color: {t.danger}; }}
    QLabel#sectionTitle {{ font-weight: 600; }}

    QPushButton {{
        background: {t.surface}; border: 1px solid {t.border}; border-radius: 6px;
        padding: 5px 12px; min-height: 18px;
    }}
    QPushButton:hover {{ background: {t.hover}; }}
    QPushButton:pressed {{ background: {t.pressed}; }}
    QPushButton:focus {{ border-color: {t.accent}; }}
    QPushButton:checked {{ background: {t.pressed}; }}
    QPushButton:disabled {{ color: {t.disabled}; background: {t.surface}; }}

    QPushButton#primary {{
        background: {t.accent}; border: 1px solid {t.accent}; color: {t.on_accent};
        font-weight: 600; padding: 7px 20px; min-width: 130px;
    }}
    QPushButton#primary:hover {{ background: {t.accent_hover}; border-color: {t.accent_hover}; }}
    QPushButton#primary:focus {{ border-color: {t.text}; }}
    QPushButton#primary:disabled {{
        background: {t.accent_off}; border-color: {t.accent_off}; color: {t.on_accent};
    }}

    QFrame#segment {{ background: {t.track}; border-radius: 8px; }}
    QPushButton#segmentButton {{
        background: transparent; border: 1px solid transparent; border-radius: 6px;
        padding: 5px 22px; color: {t.muted}; font-weight: 600;
    }}
    QPushButton#segmentButton:hover {{ color: {t.text}; }}
    QPushButton#segmentButton:checked {{
        background: {t.surface}; border-color: {t.border}; color: {t.text};
    }}
    QPushButton#segmentButton:focus {{ border-color: {t.accent}; }}
    QPushButton#segmentButton:disabled {{ color: {t.disabled}; }}

    QLineEdit, QComboBox {{
        background: {t.surface}; border: 1px solid {t.border}; border-radius: 6px;
        padding: 5px 8px; min-height: 18px;
        selection-background-color: {t.accent}; selection-color: {t.on_accent};
    }}
    QLineEdit:focus, QComboBox:focus {{ border-color: {t.accent}; }}
    QLineEdit:disabled, QComboBox:disabled {{ color: {t.disabled}; background: {t.window}; }}
    QComboBox {{ padding-right: 26px; }}
    QComboBox::drop-down {{ border: none; width: 26px; }}
    QComboBox::down-arrow {{ image: url("{chevron}"); width: 12px; height: 12px; }}
    QComboBox QAbstractItemView {{
        background: {t.surface}; border: 1px solid {t.border}; outline: 0; padding: 4px;
        selection-background-color: {t.accent}; selection-color: {t.on_accent};
    }}
    QComboBox QAbstractItemView::item {{ min-height: 24px; padding: 2px 8px; }}

    QTreeWidget {{ background: transparent; border: none; outline: 0; }}
    QTreeWidget::item {{ padding: 5px 6px; border: none; }}
    QTreeWidget::item:selected {{ background: {t.selection}; color: {t.text}; }}
    QHeaderView {{ background: transparent; }}
    QHeaderView::section {{
        background: transparent; color: {t.muted}; border: none;
        border-bottom: 1px solid {t.border}; padding: 6px 8px; font-size: 12px;
    }}

    QProgressBar {{ background: {t.track}; border: none; border-radius: 3px; min-height: 6px; max-height: 6px; }}
    QProgressBar::chunk {{ background: {t.accent}; border-radius: 3px; }}

    QCheckBox {{ spacing: 8px; }}
    QCheckBox::indicator {{
        width: 14px; height: 14px; border: 1px solid {t.muted}; border-radius: 4px;
        background: {t.surface};
    }}
    QCheckBox::indicator:hover, QCheckBox:focus::indicator {{ border-color: {t.accent}; }}
    QCheckBox::indicator:checked {{
        background: {t.accent}; border-color: {t.accent}; image: url("{check}");
    }}
    QCheckBox::indicator:disabled {{ border-color: {t.disabled}; background: {t.window}; }}
    QCheckBox::indicator:checked:disabled {{ background: {t.accent_off}; border-color: {t.accent_off}; }}
    QCheckBox:disabled {{ color: {t.disabled}; }}

    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {t.border}; border-radius: 3px; min-height: 28px; }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
    QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
    """


def apply(app: QApplication, dark: bool | None = None) -> Theme:
    """Apply the theme matching the system appearance (or the one forced by `dark`)."""
    global _current
    if dark is None:
        dark = app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    _current = DARK if dark else LIGHT
    app.setPalette(_palette(_current))
    app.setStyleSheet(_stylesheet(_current))
    return _current
