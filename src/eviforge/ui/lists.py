"""The lists of a case, and the sheet beside them that shows the chosen row in full."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QTextCharFormat
from PySide6.QtWidgets import QListWidget, QListWidgetItem, QStyle, QStyledItemDelegate, QTextEdit

from eviforge.modules.reports import clock
from eviforge.ui.look import colour, font, safe

KEY = Qt.ItemDataRole.UserRole


class Rows(QListWidget):
    """A list that is filled again and again while somebody reads it. The chosen row stays chosen, and the first visible one stays where it is.

    Only who stands at the very beginning stays there, and sees what comes in before the rest.
    """

    def __init__(self, name: str) -> None:
        super().__init__()
        self.setAccessibleName(name)
        self.rows: list[dict[str, Any]] = []

    def fill(self, rows: list[dict[str, Any]], key: str, text: Callable[[dict[str, Any]], str], rest: str = "") -> None:
        """key names the entry that tells rows apart. rest stands below them, for what the list does not show."""
        top, chosen = (item.data(KEY) if item else None for item in (self.itemAt(4, 4) if self.verticalScrollBar().value() else None, self.currentItem()))
        self.blockSignals(True)
        self.clear()
        self.rows, places = rows, {}
        for number, row in enumerate(rows):
            item = QListWidgetItem(text(row))
            item.setData(KEY, row[key])
            self.addItem(item)
            places[row[key]] = number
        if rest:
            self.addItem(rest)
            self.item(len(rows)).setFlags(Qt.ItemFlag.NoItemFlags)
        self.setCurrentRow(places.get(chosen, -1))
        self.doItemsLayout()
        if top in places:
            self.scrollToItem(self.item(places[top]), QListWidget.ScrollHint.PositionAtTop)
        self.blockSignals(False)

    def chosen(self) -> dict[str, Any] | None:
        return self.rows[self.currentRow()] if 0 <= self.currentRow() < len(self.rows) else None


class FindingRow(QStyledItemDelegate):
    """A finding on two lines: what it is, then how serious, where and when."""

    def sizeHint(self, option, index) -> QSize:
        return QSize(200, 56)

    def paint(self, painter, option, index) -> None:
        self.initStyleOption(option, index)
        option.text = ""
        option.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, option, painter, option.widget)
        row, room = option.widget.rows[index.row()], option.rect.adjusted(16, 8, -8, -8)
        gone, level = row["status"] == "dismissed", QColor(colour["pencil" if row["status"] == "dismissed" else row["severity"]])
        painter.save()
        inset = 0 if option.state & QStyle.StateFlag.State_Selected else 8
        painter.fillRect(option.rect.x() + 4, option.rect.y() + inset, 4, option.rect.height() - 2 * inset, level)
        painter.setPen(QColor(colour["pencil" if gone else "ink"]))
        painter.setFont(font(15, 500 if gone else 600))
        painter.drawText(room, Qt.AlignmentFlag.AlignTop, painter.fontMetrics().elidedText(" ".join(safe(row["title"]).split()), Qt.TextElideMode.ElideRight, room.width()))
        painter.setPen(level)
        painter.setFont(font(13, 600))
        said = row["severity"].capitalize() if row["status"] == "open" else f"{row['severity'].capitalize()}, {row['status']}"
        painter.drawText(room, Qt.AlignmentFlag.AlignBottom, said)
        room.setLeft(room.left() + painter.fontMetrics().horizontalAdvance(said) + 10)
        painter.setPen(QColor(colour["pencil"]))
        painter.setFont(font(13))
        where = ", ".join(part for part in (f"exhibit {row['number']}" if row["number"] else "", clock(row["time"]) if row["time"] else "", "with a note" if row["note"] else "") if part)
        painter.drawText(room, Qt.AlignmentFlag.AlignBottom, painter.fontMetrics().elidedText(where, Qt.TextElideMode.ElideRight, room.width()))
        painter.restore()


class Sheet(QTextEdit):
    """What was found, to read, mark and copy. It is inserted as plain text, so nothing in the evidence can act as HTML."""

    def __init__(self, hint: str) -> None:
        super().__init__(readOnly=True, placeholderText=hint, tabChangesFocus=True)

    def write(self, *parts: tuple[object, str]) -> None:
        """Each part has a text and a look. The empty ones are left out."""
        self.clear()
        cursor = self.textCursor()
        for text, look in parts:
            if not text:
                continue
            style = QTextCharFormat()
            style.setFont(font({"title": 19, "quiet": 14}.get(look, 15), 400 if look in {"", "quiet"} else 600))
            style.setForeground(QColor(colour[{"title": "ink", "strong": "ink", "quiet": "pencil", "": "ink"}.get(look, look)]))
            if cursor.position():
                cursor.insertBlock()
            cursor.insertText(safe(text), style)
            space = cursor.blockFormat()
            space.setBottomMargin(9)
            cursor.setBlockFormat(space)
        self.verticalScrollBar().setValue(0)
