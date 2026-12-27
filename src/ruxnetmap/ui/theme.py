"""Appearance of the interface: fonts, palette and style sheet built from the brand colours."""
from __future__ import annotations

from functools import cache

from PySide6.QtCore import QObject, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

from ruxnetmap.brand import DARK, LIGHT, THEMES, Theme
from ruxnetmap.config import DATA

SANS, MONO = "B612", "B612 Mono"


class _State(QObject):
    changed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.theme: Theme = DARK
        self.choice = "system"
        self.points = 9


state = _State()


def theme() -> Theme:
    return state.theme


@cache
def color(value: str, alpha: int = 255) -> QColor:
    found = QColor(value)
    found.setAlpha(alpha)
    return found


def mix(a: str, b: str, part: float) -> str:
    """Colour between two others: 0 gives the first one."""
    one, two = QColor(a), QColor(b)
    return QColor(*(round(x + (y - x) * part) for x, y in ((one.red(), two.red()), (one.green(), two.green()),
                                                           (one.blue(), two.blue())))).name()


def font(size: float = 0, *, mono: bool = False, bold: bool = False) -> QFont:
    """The interface font, with a difference of size in points."""
    found = QFont(MONO if mono else SANS)
    found.setPointSizeF(state.points + size)
    found.setBold(bold)
    return found


def load_fonts() -> bool:
    """Register the fonts delivered with the program. Without them the system fonts are used."""
    loaded = [QFontDatabase.addApplicationFont(str(f)) for f in sorted((DATA / "fonts").glob("*.ttf"))]
    return bool(loaded) and min(loaded) >= 0


def apply(app: QApplication, choice: str = "", points: int = 0) -> None:
    """`choice` is "dark", "light" or "system"."""
    state.choice = choice or state.choice
    state.points = points or state.points
    hints = app.styleHints()
    wanted = {"dark": Qt.ColorScheme.Dark, "light": Qt.ColorScheme.Light}.get(state.choice, Qt.ColorScheme.Unknown)
    if hasattr(hints, "setColorScheme"):
        hints.setColorScheme(wanted)
    dark = hints.colorScheme() != Qt.ColorScheme.Light
    state.theme = THEMES.get(state.choice, DARK if dark else LIGHT)
    if app.style().objectName().lower() != "fusion":
        app.setStyle("Fusion")
    app.setFont(font())
    app.setPalette(_palette(state.theme))
    app.setStyleSheet(_sheet(state.theme))
    state.changed.emit()


def _palette(t: Theme) -> QPalette:
    found = QPalette()
    role = QPalette.ColorRole
    field = t.window if t is DARK else "#ffffff"
    for name, value in ((role.Window, t.window), (role.WindowText, t.text), (role.Base, field),
                        (role.AlternateBase, t.panel), (role.Text, t.text), (role.Button, t.raised),
                        (role.ButtonText, t.text), (role.BrightText, t.text), (role.ToolTipBase, t.raised),
                        (role.ToolTipText, t.text), (role.PlaceholderText, t.faint), (role.Highlight, t.accent),
                        (role.HighlightedText, t.on_accent), (role.Link, t.accent), (role.LinkVisited, t.accent),
                        (role.Light, t.raised), (role.Midlight, t.raised), (role.Mid, t.line), (role.Dark, t.line),
                        (role.Shadow, t.window), (role.Accent, t.accent)):
        found.setColor(name, QColor(value))
    for name in (role.WindowText, role.Text, role.ButtonText):
        found.setColor(QPalette.ColorGroup.Disabled, name, QColor(t.faint))
    found.setColor(QPalette.ColorGroup.Disabled, role.Highlight, QColor(t.line))
    return found


def _sheet(t: Theme) -> str:
    field = t.window if t is DARK else "#ffffff"
    hover = mix(t.raised, t.text, 0.10)
    icon = (DATA / "ui").as_posix()
    return f"""
QToolTip {{ background: {t.raised}; color: {t.text}; border: 1px solid {t.line}; padding: 5px 7px; }}
QMainWindow, QDialog {{ background: {t.window}; }}
QMainWindow::separator {{ background: {t.line}; width: 1px; height: 1px; }}
QSplitter::handle {{ background: {t.line}; }}
QSplitter::handle:hover {{ background: {t.accent}; }}
QFrame[pane="true"] {{ background: {t.panel}; }}
QFrame[line="true"], QWidget[rules="true"] {{ background: {t.line}; border: none; }}
QLabel[tone="muted"] {{ color: {t.muted}; }}
QLabel[tone="accent"] {{ color: {t.accent}; }}
QLabel[tone="alert"] {{ color: {t.critical}; }}
QLabel[tone="warn"] {{ color: {t.high}; }}

QMenuBar {{ background: {t.window}; border-bottom: 1px solid {t.line}; padding: 1px 6px; }}
QMenuBar::item {{ padding: 5px 9px; background: transparent; }}
QMenuBar::item:selected, QMenuBar::item:pressed {{ background: {t.raised}; }}
QMenu {{ background: {t.panel}; border: 1px solid {t.line}; padding: 4px 0; }}
QMenu::item {{ padding: 5px 26px 5px 26px; }}
QMenu::item:selected {{ background: {t.selection}; }}
QMenu::item:disabled {{ color: {t.faint}; }}
QMenu::separator {{ height: 1px; background: {t.line}; margin: 4px 0; }}
QMenu::indicator {{ width: 12px; height: 12px; left: 8px; }}
QMenu::indicator:checked {{ image: url({icon}/check-{t.name}.svg); }}

QPushButton, QToolButton {{ background: {t.raised}; border: 1px solid {t.line}; border-radius: 3px;
  padding: 4px 11px; }}
QPushButton:hover, QToolButton:hover {{ background: {hover}; }}
QPushButton:pressed, QToolButton:pressed {{ background: {t.selection}; }}
QPushButton:focus, QToolButton:focus {{ border: 1px solid {t.accent}; }}
QPushButton:disabled, QToolButton:disabled {{ color: {t.faint}; background: {t.window}; }}
QPushButton:checked, QToolButton:checked {{ background: {t.selection}; border-color: {t.accent}; }}
QPushButton[kind="primary"] {{ background: {t.accent}; color: {t.on_accent}; border-color: {t.accent};
  font-weight: bold; }}
QPushButton[kind="primary"]:hover {{ background: {mix(t.accent, t.text, 0.18)}; }}
QPushButton[kind="primary"]:focus {{ border: 2px solid {t.text}; padding: 3px 10px; }}
QPushButton[kind="primary"]:disabled {{ background: {t.raised}; color: {t.faint}; border-color: {t.line}; }}
QPushButton[kind="danger"] {{ color: {t.critical}; }}
QPushButton[kind="link"] {{ background: transparent; border: 1px solid transparent; color: {t.accent};
  padding: 2px 3px; text-align: left; }}
QPushButton[kind="link"]:hover {{ text-decoration: underline; }}
QPushButton[kind="link"]:focus {{ border: 1px dotted {t.accent}; }}
QPushButton[segment="true"] {{ padding: 4px 8px; }}
QToolButton[flat="true"] {{ background: transparent; border: 1px solid transparent; padding: 4px; }}
QToolButton[flat="true"]:hover {{ background: {t.raised}; }}
QToolButton[flat="true"]:checked {{ background: {t.selection}; }}
QToolButton[flat="true"]:focus {{ border: 1px solid {t.accent}; }}
QToolButton::menu-indicator {{ image: none; }}

QLineEdit, QPlainTextEdit, QTextEdit, QAbstractSpinBox, QComboBox {{ background: {field};
  border: 1px solid {t.line}; border-radius: 3px; padding: 4px 7px; selection-background-color: {t.accent};
  selection-color: {t.on_accent}; }}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QAbstractSpinBox:focus, QComboBox:focus {{
  border: 1px solid {t.accent}; }}
QLineEdit[state="error"] {{ border: 1px solid {t.critical}; }}
QLineEdit:disabled, QPlainTextEdit:disabled, QAbstractSpinBox:disabled, QComboBox:disabled {{ color: {t.faint}; }}
QComboBox {{ padding-right: 22px; }}
QComboBox::drop-down {{ border: none; width: 20px; }}
QComboBox::down-arrow {{ image: url({icon}/down-{t.name}.svg); width: 10px; height: 10px; }}
QComboBox QAbstractItemView {{ background: {t.panel}; border: 1px solid {t.line}; outline: none;
  selection-background-color: {t.selection}; selection-color: {t.text}; }}
QAbstractSpinBox::up-button, QAbstractSpinBox::down-button {{
  border: none; background: transparent; width: 16px; }}
QAbstractSpinBox::up-arrow {{ image: url({icon}/up-{t.name}.svg); width: 8px; height: 8px; }}
QAbstractSpinBox::down-arrow {{ image: url({icon}/down-{t.name}.svg); width: 8px; height: 8px; }}
QDateTimeEdit::drop-down {{ border: none; width: 20px; }}
QDateTimeEdit::down-arrow {{ image: url({icon}/down-{t.name}.svg); width: 10px; height: 10px; }}
QCheckBox, QRadioButton {{ spacing: 7px; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 14px; height: 14px; border: 1px solid {t.faint};
  background: {field}; }}
QCheckBox::indicator {{ border-radius: 2px; }}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:hover, QRadioButton::indicator:hover, QCheckBox::indicator:focus,
QRadioButton::indicator:focus {{ border-color: {t.accent}; }}
QCheckBox:focus, QRadioButton:focus {{ color: {t.accent}; }}
QCheckBox::indicator:checked {{ background: {t.accent}; border-color: {t.accent};
  image: url({icon}/tick-{t.name}.svg); }}
QRadioButton::indicator:checked {{ background: {field}; border: 5px solid {t.accent}; width: 6px; height: 6px;
  border-radius: 8px; }}
QCheckBox::indicator:disabled, QRadioButton::indicator:disabled {{ border-color: {t.line};
  background: {t.window}; }}

QAbstractItemView {{ background: {t.panel}; border: none; outline: none; }}
QTableView, QTreeView, QListView {{ selection-background-color: {t.selection}; selection-color: {t.text};
  gridline-color: {t.line}; }}
QTreeView::item, QListView::item {{ padding: 3px 4px; }}
QListWidget[menu="true"]::item {{ padding: 7px 14px; border: none; }}
QTreeView::item:selected, QListView::item:selected {{ background: {t.selection}; color: {t.text}; }}
QTreeView::item:hover, QListView::item:hover {{ background: {t.raised}; }}
QHeaderView {{ background: {t.panel}; border: none; }}
QHeaderView::section {{ background: {t.panel}; color: {t.muted}; border: none; border-bottom: 1px solid {t.line};
  padding: 5px 8px; font-weight: normal; }}
QHeaderView::section:hover {{ color: {t.text}; }}
QHeaderView::up-arrow {{ image: url({icon}/up-{t.name}.svg); width: 8px; height: 8px; }}
QHeaderView::down-arrow {{ image: url({icon}/down-{t.name}.svg); width: 8px; height: 8px; }}
QTableCornerButton::section {{ background: {t.panel}; border: none; }}

QTabWidget::pane {{ border: none; border-top: 1px solid {t.line}; }}
QTabBar {{ qproperty-drawBase: 0; }}
QTabBar::tab {{ background: transparent; color: {t.muted}; padding: 7px 12px 6px 12px; border: none;
  border-bottom: 2px solid transparent; }}
QTabBar::tab:hover {{ color: {t.text}; }}
QTabBar::tab:selected {{ color: {t.text}; border-bottom: 2px solid {t.accent}; }}
QTabBar::tab:focus {{ color: {t.accent}; }}

QScrollArea {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: transparent; width: 11px; margin: 0; }}
QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 0; }}
QScrollBar::handle {{ background: {t.line}; border: 2px solid {t.panel}; border-radius: 5px; }}
QScrollBar::handle:hover {{ background: {t.faint}; }}
QScrollBar::handle:vertical {{ min-height: 28px; }}
QScrollBar::handle:horizontal {{ min-width: 28px; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent;
  border: none; width: 0; height: 0; }}
QProgressBar {{ background: {t.raised}; border: none; border-radius: 2px; max-height: 4px; min-height: 4px; }}
QProgressBar::chunk {{ background: {t.accent}; border-radius: 2px; }}
QGroupBox {{ border: none; margin-top: 20px; padding: 0; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 0; color: {t.text}; font-weight: bold; }}
"""
