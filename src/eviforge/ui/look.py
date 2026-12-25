"""Colours, fonts and the yellow markers. The web pages use the same ones, see api/static/app.css."""
from __future__ import annotations

from pathlib import Path
from string import Template

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPalette, QPixmap, QPolygonF
from PySide6.QtWidgets import QApplication

from eviforge.modules.names import visible

THEMES = Path(__file__).parent / "themes"
LIGHT = {"wall": "#eef1f2", "floor": "#d6dde0", "sheet": "#fcfdfd", "hover": "#f0f3f4", "ink": "#15191c", "pencil": "#55616a", "rule": "#cdd5d9", "edge": "#87939b", "link": "#14608f", "marker": "#ffc400", "side": "#c79600",
         "critical": "#a50f24", "high": "#cf2338", "medium": "#a35d00", "low": "#14608f", "good": "#1d7044", "glow": "#73ffc400"}
DARK = {"wall": "#18222e", "floor": "#0f1720", "sheet": "#1c2836", "hover": "#243243", "ink": "#e8eef4", "pencil": "#9db0c2", "rule": "#31425a", "edge": "#6b8199", "link": "#6fcdff", "marker": "#ffc400", "side": "#a87f00",
        "critical": "#ff8494", "high": "#ff6b7e", "medium": "#ffb45c", "low": "#6fcdff", "good": "#6fd6a0", "glow": "#805cc8ff"}
colour = dict(LIGHT)


def safe(text: object) -> str:
    """Evidence decides about names and titles, so hidden characters are written out."""
    return "\n".join(visible(line) for line in str(text or "").splitlines())


def font(size: int, weight: int = 400, family: str = "Barlow") -> QFont:
    chosen = QFont(family)
    chosen.setPixelSize(size)
    chosen.setWeight(QFont.Weight(weight))
    return chosen


def turn_light(on: bool) -> None:
    colour.update(LIGHT if on else DARK)
    app, palette = QApplication.instance(), QPalette()
    for role, name in (("Window", "wall"), ("Base", "sheet"), ("AlternateBase", "hover"), ("Button", "sheet"), ("Text", "ink"), ("WindowText", "ink"), ("ButtonText", "ink"), ("PlaceholderText", "pencil"), ("Highlight", "link"), ("HighlightedText", "sheet"), ("ToolTipBase", "sheet"), ("ToolTipText", "ink")):
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(colour[name]))
    app.setPalette(palette)
    app.setStyleSheet(Template((THEMES / "bench.qss").read_text(encoding="utf-8")).substitute(colour))


def set_up(app: QApplication) -> None:
    app.setStyle("Fusion")
    for path in THEMES.glob("*.ttf"):
        QFontDatabase.addApplicationFont(str(path))
    app.setFont(font(15))
    app.setWindowIcon(icon())
    turn_light(app.styleHints().colorScheme() != Qt.ColorScheme.Dark)


def shape(*points: tuple[float, float]) -> QPolygonF:
    return QPolygonF([QPointF(x, y) for x, y in points])


def draw_tent(painter: QPainter, label: str, size: int = 34) -> None:
    """The evidence marker, 80 by 70."""
    painter.setPen(Qt.PenStyle.NoPen)
    for points, paint in ((((2, 63), (76, 63), (79, 68), (9, 68)), QColor(0, 0, 0, 56)), (((57, 8), (64, 11), (77, 63), (71, 66)), QColor(colour["side"])), (((17, 8), (57, 8), (71, 66), (3, 66)), QColor(colour["marker"]))):
        painter.setBrush(paint)
        painter.drawPolygon(shape(*points))
    painter.setPen(QColor("#15191c"))
    painter.setFont(font(size, 600, "Barlow Condensed"))
    painter.drawText(QRectF(3, 8, 68, 58), Qt.AlignmentFlag.AlignCenter, label)


def icon() -> QIcon:
    picture = QPixmap(80, 80)
    picture.fill(Qt.GlobalColor.transparent)
    painter = QPainter(picture)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    draw_tent(painter, "E", 44)
    painter.end()
    return QIcon(picture)
