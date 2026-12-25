"""The window: all cases, or one case with its exhibits, a time scale, findings, timeline and files."""
from __future__ import annotations

import ctypes
import threading
import time
from collections.abc import Callable
from functools import partial
from html import escape
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, QRectF, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices, QPainter, QPen, QRadialGradient, QTextLayout, QTextOption
from PySide6.QtWidgets import (QAbstractButton, QFileDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea,
                               QSizePolicy, QSplitter, QStackedWidget, QStyledItemDelegate, QTabWidget, QVBoxLayout, QWidget)

from eviforge.config import ACK_TEXT
from eviforge.core.problem import Problem
from eviforge.desktop_backend import DesktopBackend
from eviforge.modules.base import count
from eviforge.modules.names import safe_name
from eviforge.modules.reports import LEVELS, bytes_in_words, clock
from eviforge.ui.lists import FindingRow, Rows, Sheet
from eviforge.ui.look import DARK, colour, draw_tent, font, safe, shape, turn_light
from eviforge.ui.rule import dates, in_words, parts


class Errands(QObject):
    """Asks the backend in other threads and brings the answers back, so the window never stands still."""

    arrived = Signal(object)
    trouble = Signal(str)

    def __init__(self, parent: QObject) -> None:
        super().__init__(parent)
        self.under_way: list[threading.Thread] = []
        self.arrived.connect(self._arrive)

    def ask(self, question: Callable[[], Any], then: Callable[[Any], None] = lambda answer: None) -> None:
        def run() -> None:
            try:
                answer, error = question(), None
            except Exception as problem:
                answer, error = None, problem
            except SystemExit:
                return
            self.arrived.emit((then, answer, error))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.under_way = [*(other for other in self.under_way if other.is_alive()), thread]

    def stop(self, patience: float = 2) -> None:
        """Short errands finish. Long ones are interrupted where they are, and whoever does the work cleans up on the way out."""
        end = time.monotonic() + patience
        for thread in self.under_way:
            thread.join(max(0, end - time.monotonic()))
        for thread in self.under_way:
            if thread.is_alive():
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(thread.ident), ctypes.py_object(SystemExit))
                thread.join(60)

    @Slot(object)
    def _arrive(self, packed: tuple) -> None:
        then, answer, error = packed
        self.trouble.emit(safe(error) or type(error).__name__) if error else then(answer)


def words(text: object, look: str = "", wrap: bool = False) -> QLabel:
    label = QLabel(safe(text))
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(wrap)
    label.setProperty("look", look)
    return label


def button(text: str, action: Callable[[], None], look: str = "") -> QPushButton:
    made = QPushButton(text)
    made.setProperty("look", look)
    made.setFocusPolicy(Qt.FocusPolicy.TabFocus)
    made.clicked.connect(lambda: action())
    return made


def hint(text: str) -> str:
    """Qt reads a tooltip as HTML when it looks like HTML, and names come out of the evidence."""
    return f"<p>{escape(text)}</p>" if text else ""


class Brief(QLabel):
    """A name or a note on a few lines, however long it is. An ellipsis stands for the rest, and the tooltip has all of it."""

    def __init__(self, look: str, lines: int = 1) -> None:
        super().__init__()
        self.lines, self.whole = lines, ""
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setProperty("look", look)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)

    def tell(self, text: object) -> None:
        self.whole = " ".join(safe(text).split())
        self.setAccessibleName(self.whole)
        self.setVisible(bool(self.whole))
        self._fit()

    def resizeEvent(self, _) -> None:
        self._fit()

    def _fit(self) -> None:
        self.ensurePolished()
        layout, rows, letters = QTextLayout(self.whole, self.font()), [], self.whole.encode("utf-16-le")
        layout.setTextOption(QTextOption(Qt.AlignmentFlag.AlignLeft))
        layout.beginLayout()
        while len(rows) < self.lines and (line := layout.createLine()).isValid():
            line.setLineWidth(max(1, self.width()))
            # Qt counts in UTF-16, where some letters take two places.
            start, end = 2 * line.textStart(), 2 * (line.textStart() + line.textLength())
            rows.append(letters[start:end if len(rows) + 1 < self.lines else None].decode("utf-16-le", "replace").rstrip())
        layout.endLayout()
        rows[-1:] = [self.fontMetrics().elidedText(row, Qt.TextElideMode.ElideRight, self.width()) for row in rows[-1:]]
        self.setText("\n".join(rows))
        self.setToolTip(hint(self.whole) if "".join(rows).replace(" ", "") != self.whole.replace(" ", "") else "")


class Slim(QStyledItemDelegate):
    """A long row ends in an ellipsis. It does not push the list sideways."""

    def sizeHint(self, option, index) -> QSize:
        return QSize(80, super().sizeHint(option, index).height())


class Shelf(QScrollArea):
    """The markers stand in one row, so the wheel moves them sideways."""

    def wheelEvent(self, event) -> None:
        turn, bar = event.angleDelta(), self.horizontalScrollBar()
        bar.setValue(bar.value() - (turn.x() or turn.y()))


def worst(item: dict[str, Any]) -> tuple[str, str]:
    if item["running"]:
        return f"{count(item['running'], 'module')} to go", "pencil"
    level = next((name for name in LEVELS if item["levels"].get(name)), None)
    if level:
        return f"{item['levels'][level]} {level}", level
    return ("not finished", "high") if item["unfinished"] else ("nothing found" if item["examined"] else "not examined", "pencil")


def about(case: dict[str, Any]) -> str:
    """The second line in the list of cases. It says "nothing found" only when everything was really examined."""
    said, rest = [f"{case['levels'][name]} {name}" for name in LEVELS if case["levels"].get(name)], case["exhibits"] - case["examined"]
    if case["running"]:
        said.append(f"{count(case['running'], 'module')} to go")
    if case["unfinished"]:
        said.append(f"{count(case['unfinished'], 'module')} did not finish")
    if rest:
        said.append(f"{rest} not examined" if case["examined"] else "not examined")
    return ", ".join([count(case["exhibits"], "exhibit"), *(said or (["nothing found"] if case["exhibits"] else [])), f"opened {case['opened'][:10]}"])


class Exhibit(QAbstractButton):
    """A numbered marker on the bench. Without an exhibit it is the dashed one that adds evidence."""

    def __init__(self) -> None:
        super().__init__()
        self.setFixedSize(136, 130)

    def take(self, item: dict[str, Any] | None, chosen: str | None) -> None:
        self.item, self.chosen, self.faded = item, bool(item) and item["id"] == chosen, bool(chosen and item and item["id"] != chosen)
        self.name = " ".join(safe(item["name"]).split()) if item else "Add evidence"
        self.setAccessibleName(f"Exhibit {item['number']}, {self.name}, {worst(item)[0]}" if item else self.name)
        self.setToolTip(hint(f"{self.name}, {item['kind']}, {bytes_in_words(item['size'])}") if item else "")
        self.update()

    def paintEvent(self, _) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.chosen:
            glow = QRadialGradient(68, 44, 66)
            glow.setColorAt(0, QColor(colour["glow"]))
            glow.setColorAt(1, Qt.GlobalColor.transparent)
            painter.fillRect(self.rect(), glow)
        painter.setOpacity(0.55 if self.faded else 1)
        painter.translate(28, 8)
        if self.item:
            draw_tent(painter, str(self.item["number"]))
        else:
            painter.setPen(QPen(QColor(colour["edge"]), 2, Qt.PenStyle.DashLine))
            painter.drawPolygon(shape((17, 8), (57, 8), (71, 64), (3, 64)))
            painter.setFont(font(30, 600))
            painter.drawText(QRectF(3, 8, 68, 56), Qt.AlignmentFlag.AlignCenter, "+")
        painter.resetTransform()
        painter.setOpacity(1)
        painter.setPen(QColor(colour["ink"]))
        painter.setFont(font(15, 500))
        name = painter.fontMetrics().elidedText(self.name, Qt.TextElideMode.ElideMiddle, 128)
        painter.drawText(QRectF(0, 84, 136, 20), Qt.AlignmentFlag.AlignCenter, name)
        if self.item:
            text, paint = worst(self.item)
            painter.setPen(QColor(colour[paint]))
            painter.setFont(font(13, 600))
            painter.drawText(QRectF(0, 104, 136, 18), Qt.AlignmentFlag.AlignCenter, text)
        if self.hasFocus():
            painter.setPen(QPen(QColor(colour["link"]), 2))
            painter.drawRect(2, 2, 132, 126)


class Bench(QWidget):
    """One floor for all markers. It goes on where they end."""

    def paintEvent(self, _) -> None:
        QPainter(self).fillRect(0, 56, self.width(), self.height() - 56, QColor(colour["floor"]))


class Scale(QWidget):
    """How many events happened when. The colour is the worst finding of that moment."""

    chosen = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.pieces: list[dict[str, Any]] = []
        self.rule: list[tuple[str, int]] = []
        self.setFixedHeight(78)
        self.setMouseTracking(True)

    def show_pieces(self, scale: dict[str, Any]) -> None:
        self.pieces = scale["pieces"]
        self.rule = parts(scale["unit"], [piece["at"] for piece in self.pieces]) if self.pieces else []
        self.setAccessibleName(f"Time scale with {count(sum(piece['count'] for piece in self.pieces), 'event')}")
        self.setVisible(bool(self.pieces))
        self.update()

    def _at(self, x: float) -> dict[str, Any] | None:
        number = int(x * len(self.pieces) / max(1, self.width()))
        return self.pieces[number] if 0 <= number < len(self.pieces) else None

    def mouseMoveEvent(self, event) -> None:
        piece = self._at(event.position().x())
        self.setToolTip(f"{in_words(piece['at'])}: {count(piece['count'], 'event')}" if piece else "")

    def mousePressEvent(self, event) -> None:
        if piece := self._at(event.position().x()):
            self.chosen.emit(piece["at"])

    def paintEvent(self, _) -> None:
        if not self.pieces:
            return
        painter, wide = QPainter(self), self.width() / len(self.pieces)
        most = max(piece["count"] for piece in self.pieces) or 1
        ink, at = QColor(colour["ink"]), 0
        for number, piece in enumerate(self.pieces):
            tall = 44 * max(0.12, (piece["count"] / most) ** 0.5) if piece["count"] else 0
            painter.fillRect(QRectF(number * wide, 46 - tall, max(1.0, wide - 2), tall), QColor(colour[piece["worst"] or "edge"]))
        for number, (_, span) in enumerate(self.rule):
            painter.fillRect(QRectF(at * wide, 46, span * wide + 1, 8), QColor(colour["sheet"]) if number % 2 else ink)
            at += span
        painter.setFont(font(13))
        painter.setPen(QColor(colour["pencil"]))
        for x, text in dates(self.rule, self.width(), painter.fontMetrics().horizontalAdvance):
            painter.drawText(round(x), 57 + painter.fontMetrics().ascent(), text)
        painter.setPen(ink)
        painter.drawRect(QRectF(0, 46, self.width() - 1, 8))


def emptied(layout) -> None:
    while part := layout.takeAt(0):
        if part.widget():
            part.widget().hide()
            part.widget().deleteLater()


class MainWindow(QMainWindow):
    last_asked = last_shown = 0

    def __init__(self, backend: DesktopBackend) -> None:
        super().__init__()
        self.backend, self.case, self.evidence, self.shown, self.leaving = backend, None, None, {}, False
        self.errands = Errands(self)
        self.errands.trouble.connect(self.tell_trouble)
        self.setWindowTitle("EviForge")
        self.setAcceptDrops(True)
        self.resize(1180, 860)
        page, column = QWidget(), QVBoxLayout()
        page.setObjectName("page")
        page.setLayout(column)
        column.setContentsMargins(28, 16, 28, 12)
        top = QHBoxLayout()
        self.light = button("Turn the light off", self.switch_light, "quiet")
        top.addWidget(button("All cases", self.show_cases, "quiet"))
        top.addStretch()
        top.addWidget(self.light)
        column.addLayout(top)
        self.pages = QStackedWidget()
        self.pages.addWidget(self._cases_page())
        self.pages.addWidget(self._case_page())
        column.addWidget(self.pages, 1)
        self.status = words(f"Cases are kept in {backend.settings.data_dir}", "quiet")
        column.addWidget(self.status)
        self.setCentralWidget(page)
        self.clock = QTimer(self, interval=900)
        self.clock.timeout.connect(lambda: self.last_asked > self.last_shown or self.refresh())
        self._name_light()
        self.errands.ask(backend.go_on)
        self.show_cases()

    def _cases_page(self) -> QWidget:
        page, column, head = QWidget(), QVBoxLayout(), QHBoxLayout()
        page.setLayout(column)
        column.setContentsMargins(0, 0, 0, 0)
        head.addWidget(words("Cases", "title"), 1)
        self.sample = button("Practise on the sample", self.open_sample)
        head.addWidget(self.sample)
        head.addWidget(button("Open a case", self.new_case, "main"))
        column.addLayout(head)
        self.none = words("The bench is empty. Open a case and add files, or practise on the sample.", "quiet")
        self.cases = QListWidget()
        self.cases.setAccessibleName("Cases")
        self.cases.itemActivated.connect(lambda item: self.open_case(item.data(Qt.ItemDataRole.UserRole)))
        self.cases.itemClicked.connect(lambda item: self.open_case(item.data(Qt.ItemDataRole.UserRole)))
        column.addWidget(self.none)
        column.addWidget(self.cases, 1)
        return page

    def _case_page(self) -> QWidget:
        page, column, head = QWidget(), QVBoxLayout(), QHBoxLayout()
        page.setLayout(column)
        column.setContentsMargins(0, 0, 0, 0)
        self.title = Brief("title")
        head.addWidget(self.title, 1)
        self.examine = button("Examine the rest", self.examine_rest)
        for part in (self.examine, button("Open the report", self.open_report, "main"), button("Export", self.export), button("Change the note", self.change_note, "quiet")):
            head.addWidget(part)
        column.addLayout(head)
        self.note = Brief("quiet", 2)
        column.addWidget(self.note)
        bench, self.bench = Bench(), QHBoxLayout()
        bench.setLayout(self.bench)
        self.bench.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.bench.setContentsMargins(0, 0, 0, 0)
        self.bench.setSpacing(0)
        self.scene = scene = Shelf(widgetResizable=True)
        scene.setFrameShape(QFrame.Shape.NoFrame)
        scene.setFixedHeight(148)
        scene.setWidget(bench)
        column.addWidget(scene)
        self.scale = Scale()
        self.scale.chosen.connect(lambda moment: (self.tabs.setCurrentIndex(1), self.jump_to(moment)))
        column.addWidget(self.scale)
        self.only = button("Show the whole case", lambda: self.choose(None), "quiet")
        column.addWidget(self.only, 0, Qt.AlignmentFlag.AlignLeft)
        self.gap, line, self.gap_told = QWidget(), QHBoxLayout(), words("", "high")
        self.gap.setLayout(line)
        line.setContentsMargins(0, 0, 0, 0)
        for part in (self.gap_told, button("Show why", self.show_why, "quiet"), button("Try again", self.try_again, "quiet")):
            line.addWidget(part)
        line.addStretch()
        column.addWidget(self.gap)
        self.tabs = QTabWidget()
        findings, beside, right, actions = QSplitter(), QWidget(), QVBoxLayout(), QHBoxLayout()
        beside.setLayout(right)
        right.setContentsMargins(6, 0, 0, 0)
        self.findings, self.finding_sheet = Rows("Findings"), Sheet("Choose a finding to read all about it.")
        self.findings.setItemDelegate(FindingRow(self.findings))
        self.findings.currentItemChanged.connect(self.show_finding)
        self.steps = {status: button(name, partial(self.judge, status)) for name, status in (("Confirm", "confirmed"), ("Dismiss", "dismissed"), ("Open again", "open"))}
        self.add_note = button("Add a note", lambda: self.write_note(self.findings.chosen()), "quiet")
        for step in (*self.steps.values(), self.add_note):
            actions.addWidget(step)
        actions.addStretch()
        right.addWidget(self.finding_sheet)
        right.addLayout(actions)
        findings.addWidget(self.findings)
        findings.addWidget(beside)
        findings.setSizes([540, 580])
        timeline, inside, above, both = QWidget(), QVBoxLayout(), QHBoxLayout(), QSplitter()
        timeline.setLayout(inside)
        inside.setContentsMargins(0, 0, 0, 0)
        self.search = QLineEdit(placeholderText="Only events with this text", clearButtonEnabled=True, acceptDrops=False)
        self.search.returnPressed.connect(self.refresh)
        self.events, self.event_sheet, self.since = Rows("Timeline"), Sheet("Choose an event to read all about it."), None
        self.events.currentItemChanged.connect(self.show_event)
        self.from_start = button("Show from the beginning", lambda: self.jump_to(None), "quiet")
        above.addWidget(self.search)
        above.addWidget(self.from_start)
        both.addWidget(self.events)
        both.addWidget(self.event_sheet)
        both.setSizes([700, 420])
        inside.addLayout(above)
        inside.addWidget(both, 1)
        files, beside, right = QSplitter(), QWidget(), QVBoxLayout()
        beside.setLayout(right)
        right.setContentsMargins(6, 0, 0, 0)
        self.files = Rows("Files")
        self.files.currentItemChanged.connect(self.look_inside)
        self.inside = QPlainTextEdit(readOnly=True, placeholderText="Choose a file to look inside.")
        self.inside.setFont(font(13, 400, "monospace"))
        right.addWidget(self.inside)
        below = QHBoxLayout()
        below.addWidget(button("Save a copy", self.save_copy))
        below.addWidget(words("Files that came out of evidence may be harmful. Do not start them on a computer that you need.", "quiet", wrap=True), 1)
        right.addLayout(below)
        files.addWidget(self.files)
        files.addWidget(beside)
        files.setSizes([380, 700])
        for part, name in ((findings, "Findings"), (timeline, "Timeline"), (files, "Files")):
            self.tabs.addTab(part, name)
        column.addWidget(self.tabs, 1)
        for rows in (self.cases, self.events, self.files):
            rows.setItemDelegate(Slim(rows))
        return page

    # What is shown

    def show_cases(self) -> None:
        self.case = self.evidence = None
        self.calm = f"Cases are kept in {self.backend.settings.data_dir}"
        self.status.setText(self.calm)
        self.clock.stop()
        self.pages.setCurrentIndex(0)
        self.errands.ask(lambda: self.backend.cases() if self.backend.exists() else [], self._fill_cases)

    def _fill_cases(self, cases: list[dict[str, Any]]) -> None:
        self.cases.clear()
        for case in cases:
            item = QListWidgetItem(f"{safe(case['name'])}\n{about(case)}")
            item.setData(Qt.ItemDataRole.UserRole, case["id"])
            self.cases.addItem(item)
        self.none.setVisible(not cases)
        self.cases.setVisible(bool(cases))
        self.cases.setFocus()

    def open_case(self, case_id: str) -> None:
        self.case, self.evidence, self.shown, self.since = case_id, None, {}, None
        self.pages.setCurrentIndex(1)
        self.tabs.tabBar().setFocus()
        self.refresh()

    def refresh(self) -> None:
        """Ask for the case as it is now. Answers may overtake each other, and an older one never replaces a newer one."""
        if not self.case:
            return
        self.last_asked += 1
        turn, case, evidence, text = self.last_asked, self.case, self.evidence, self.search.text().strip() or None

        def look() -> dict[str, Any] | Exception:
            try:
                return self.backend.stand(case, evidence, text)
            except Exception as problem:
                return problem

        def show(stand: dict[str, Any] | Exception) -> None:
            if turn < self.last_shown:
                return
            self.last_shown = turn
            if (case, evidence) != (self.case, self.evidence):
                return
            if isinstance(stand, Problem):
                self.show_cases()
                self.tell_trouble(str(stand))
            elif isinstance(stand, Exception):
                self.status.setText(f"The case cannot be read at the moment, but EviForge keeps trying: {safe(stand)}")
                self.clock.start()
            else:
                self._fill_case(stand)
        self.errands.ask(look, show)

    def _set_out(self, exhibits: list[dict[str, Any]], known: list[str]) -> None:
        """Markers that already stand on the bench stay there, and with them the place and the focus of the reader."""
        if not known or known != [item["id"] for item in exhibits][:len(known)]:
            emptied(self.bench)
            self.markers: dict[str | None, Exhibit] = {}
            self.bench.addStretch()
        for place, item in enumerate([*exhibits, None]):
            name = item and item["id"]
            if name not in self.markers:
                self.markers[name] = Exhibit()
                self.markers[name].clicked.connect(partial(self.choose, name) if item else self.choose_files)
                self.bench.insertWidget(place, self.markers[name])
            self.markers[name].take(item, self.evidence)
            self.markers[name].show()

    def _fill_case(self, stand: dict[str, Any]) -> None:
        running = sum(item["running"] for item in stand["exhibits"])
        self.clock.start() if running else self.clock.stop()
        self.calm = f"Examining, {count(running, 'module')} to go" if running else f"{count(len(stand['exhibits']), 'exhibit')}. All times are UTC. An asterisk marks a time that was stored without its time zone."
        self.status.setText(self.calm)
        if stand == self.shown:
            return
        before, self.shown = self.shown, stand
        self.title.tell(stand["case"]["name"])
        self.note.tell(stand["case"]["note"])
        self.examine.setVisible(any(not item["examined"] for item in stand["exhibits"]))
        self.only.setVisible(bool(self.evidence))
        self.gap.setVisible(bool(stand["unfinished"]))
        self.gap_told.setText(f"Not everything could be examined. {count(len(stand['unfinished']), 'module')} did not finish.")
        self.scale.show_pieces(stand["scale"])
        self._set_out(stand["exhibits"], [item["id"] for item in before.get("exhibits", [])])
        if before.get("findings") != stand["findings"]:
            self.findings.fill(stand["findings"], "id", lambda row: f"{safe(row['title'])}, {row['severity']}, {row['status']}")
        if not running and not self.findings.chosen():
            # While modules work, worse findings may still come in above this one.
            self.findings.setCurrentRow(0)
        self.show_finding()
        self.tabs.setTabText(0, f"Findings {len(stand['findings'])}")
        if before.get("timeline") != stand["timeline"]:
            self.jump_to(self.since) if self.since else self._fill_events(stand["timeline"])
        if before.get("files") != stand["files"]:
            self.files.fill(stand["files"], "path", lambda row: f"{row['number'] or ' '}   {safe(row['name'])}, {bytes_in_words(row['size'])}{', recovered' if row['recovered'] else ''}")
            if not self.files.chosen():
                self.inside.clear()

    def _fill_events(self, timeline: dict[str, Any]) -> None:
        rest = timeline["total"] - len(timeline["events"])
        self.events.fill(timeline["events"], "id", lambda row: f"{clock(row['time'])}{'' if row['zone_known'] else '*'}   {row['number'] or ' '}   {safe(row['what'])}",
                         f"There are {rest:,} later events. Choose a time on the scale above, or search." if rest else "")
        self.from_start.setVisible(bool(self.since))
        self.show_event()

    def show_finding(self, *_) -> None:
        row, exhibits = self.findings.chosen(), {item["id"]: item for item in self.shown["exhibits"]}
        self.findings.setVisible(bool(self.findings.rows))
        self.add_note.setVisible(bool(row))
        for status, step in self.steps.items():
            step.setVisible(bool(row) and (row["status"] == "open") == (status != "open"))
        if row:
            self.add_note.setText("Change the note" if row["note"] else "Add a note")
            judged = f", {row['status']}" if row["status"] != "open" else ""
            exhibit = f"Exhibit {row['number']}, {exhibits[row['evidence_id']]['name']}" if row["evidence_id"] in exhibits else ""
            self.finding_sheet.write((row["title"], "title"), (row["severity"].capitalize() + judged, row["severity"]), (row["why"], ""), (row["place"] and f"Place: {row['place']}", ""),
                               (exhibit, "quiet"), (row["time"] and f"{clock(row['time'])} UTC", "quiet"), (f"Found by {row['module'] or row['author']}", "quiet"), (row["note"] and f"Note: {row['note']}", "strong"))
            return
        if self.findings.rows:
            self.finding_sheet.clear()
            return
        here = [item for item in exhibits.values() if self.evidence in (None, item["id"])]
        self.finding_sheet.write(("Nothing found so far. The modules are still at work." if any(item["running"] for item in here)
                            else "Nothing suspicious. That is no proof that nothing happened, so look at the timeline and the files too." if here and all(item["examined"] for item in here)
                            else "Nobody has examined everything here yet." if here else "No evidence yet. Drop files here, or choose them with the dashed marker.", "quiet"))

    def show_event(self, *_) -> None:
        if row := self.events.chosen():
            zone = "UTC" if row["zone_known"] else "in an unknown time zone"
            self.event_sheet.write((row["what"], "title"), (f"{clock(row['time'])} {zone}", ""), (row["detail"], ""), (row["number"] and f"Exhibit {row['number']}", "quiet"), (f"Found by {row['module'] or row['author']}", "quiet"))
        else:
            self.event_sheet.clear()

    # What a person does

    def choose(self, evidence_id: str | None, *_) -> None:
        self.evidence, self.since = None if evidence_id == self.evidence else evidence_id, None
        self.refresh()

    def jump_to(self, moment: str | None) -> None:
        """Show the events from this moment on. The list never holds all events of a large case."""
        self.since, wanted = moment, (self.case, self.evidence, moment)
        text = self.search.text().strip() or None
        self.errands.ask(lambda: self.backend.timeline(wanted[0], evidence_id=wanted[1], words=text, start=moment, limit=1000), lambda timeline: self._fill_events(timeline) if wanted == (self.case, self.evidence, self.since) else None)

    def judge(self, status: str) -> None:
        if row := self.findings.chosen():
            if status == "dismissed":
                # It moves to the end of the list, but the reader stays here.
                self.findings.setCurrentRow(min(self.findings.currentRow() + 1, len(self.findings.rows) - 1))
            self.change(row["id"], status=status)

    def change(self, finding_id: str, **what: str) -> None:
        case = self.case
        self.errands.ask(lambda: self.backend.change_finding(case, finding_id, **what), lambda _: self.refresh())

    def ask_text(self, title: str, question: str, action: str, note: str | None = None) -> str | None:
        """Ask for a name, or for a note that may be long. None means that the person thought better of it."""
        asked = QInputDialog(self, windowTitle=title, labelText=question, okButtonText=action)
        asked.resize(460, 140)
        if note is not None:
            asked.setOption(QInputDialog.InputDialogOption.UsePlainTextEditForTextInput)
            asked.setTextValue(note)
            asked.resize(560, 340)
            field = asked.findChild(QPlainTextEdit)
            field.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)
            field.setTabChangesFocus(True)
            # Qt marks the whole note when the window opens, and the first letter would replace it.
            QTimer.singleShot(0, lambda: field.moveCursor(field.textCursor().MoveOperation.End))
        return asked.textValue() if asked.exec() else None

    def write_note(self, row: dict[str, Any]) -> None:
        text = self.ask_text("Note", "What should others know about this finding?", "Save the note", row["note"] or "")
        if text is not None:
            self.change(row["id"], note=text)

    def change_note(self) -> None:
        if not self.shown:
            return
        case, text = self.case, self.ask_text("Note", "What is this case about?", "Save the note", self.shown["case"]["note"] or "")
        if text is not None:
            self.errands.ask(lambda: self.backend.change_case(case, note=text), lambda _: self.refresh())

    def allowed(self) -> bool:
        """Before the first evidence somebody has to take responsibility."""
        if self.backend.exists() and self.backend.authorised():
            return True
        asked = QMessageBox(QMessageBox.Icon.Question, "Before you start", ACK_TEXT, QMessageBox.StandardButton.Cancel, self)
        yes = asked.addButton("I confirm this", QMessageBox.ButtonRole.AcceptRole)
        asked.exec()
        if asked.clickedButton() is yes:
            self.backend.authorise()
            return True
        return False

    def new_case(self, files: list[Path] | None = None) -> None:
        if not self.allowed():
            return
        name = self.ask_text("Open a case", "What is the case called?", "Open the case")
        if name is not None:
            self.errands.ask(lambda: self.backend.new_case(name), lambda case: (self.open_case(case["id"]), self.add(files or [])))

    def open_sample(self) -> None:
        if self.allowed():
            self.status.setText("Putting the sample on the bench")
            self.errands.ask(self.backend.open_sample, lambda case: (self.open_case(case["id"]), self.errands.ask(lambda: self._examine_all(case["id"]), lambda _: self.refresh())))

    def _examine_all(self, case_id: str) -> int:
        return self.backend.examine(case_id, [item["id"] for item in self.backend.exhibits(case_id)])

    def examine_rest(self) -> None:
        case = self.case
        self.errands.ask(lambda: self._examine_all(case), lambda _: self.refresh())

    def show_why(self) -> None:
        """Every reason once, with all exhibits it concerns."""
        reasons: dict[str, list[int]] = {}
        for job in self.shown["unfinished"]:
            reasons.setdefault(f"{job['module']}: {job['gap'] or job['error'] or 'It gave no reason.'}", []).append(job["number"])
        lines = [f"Exhibit {', '.join(map(str, sorted(numbers)))}, {safe(reason)}" for reason, numbers in reasons.items()]
        if len(lines) > 8:
            lines[8:] = [f"There are {len(lines) - 8} more. Choose an exhibit to see only its own."]
        box = QMessageBox(QMessageBox.Icon.Information, "What did not finish", "\n\n".join(lines), QMessageBox.StandardButton.Ok, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.open()

    def try_again(self) -> None:
        case, jobs = self.case, self.shown["unfinished"]
        self.errands.ask(lambda: self.backend.try_again(case, jobs), lambda _: self.refresh())

    def choose_files(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(self, "Add evidence")
        self.add([Path(name) for name in names])

    def add(self, files: list[Path]) -> None:
        case = self.case
        if not files or not case or not self.allowed():
            return
        self.status.setText(f"Copying and hashing {count(len(files), 'file')}")
        self.errands.ask(lambda: self.backend.add_all(case, files), self._added)

    def _added(self, problems: list[str]) -> None:
        self.refresh()
        if problems:
            more = [f"There are {len(problems) - 5} more."] if len(problems) > 5 else []
            self.tell(f"{count(len(problems), 'file')} not added", "\n\n".join([safe(problem) for problem in problems[:5]] + more), QMessageBox.Icon.Warning)

    def open_report(self) -> None:
        case = self.case
        self.status.setText("Writing the report")
        self.errands.ask(lambda: self.backend.report(case), self._show_report)

    def _show_report(self, path: Path) -> None:
        self.refresh()
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))):
            self.tell("The report is ready", f"No program here opens it by itself. It is in {path}")

    def export(self) -> None:
        from eviforge.core.export import file_name

        if not self.shown:
            return
        case, asked = self.case, QMessageBox(QMessageBox.Icon.Question, "Export the case", "The export is one ZIP with the report, all results and the custody log. Should it contain the copies of the evidence too?", QMessageBox.StandardButton.Cancel, self)
        whole, results = asked.addButton("With the evidence", QMessageBox.ButtonRole.YesRole), asked.addButton("Only the results", QMessageBox.ButtonRole.NoRole)
        asked.exec()
        if asked.clickedButton() not in (whole, results):
            return
        evidence = asked.clickedButton() is whole
        dialog = QFileDialog(self, "Export the case", file_name(self.shown["case"]["name"]), "ZIP (*.zip)")
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        dialog.setDefaultSuffix("zip")
        if dialog.exec():
            target = Path(dialog.selectedFiles()[0])
            self.status.setText("Writing the export")
            self.errands.ask(lambda: self.backend.export(case, target, evidence), self._exported)

    def _exported(self, made: dict[str, Any]) -> None:
        self.refresh()
        self.tell("The export is ready", f"It is in {made['path']}, {bytes_in_words(made['size'])}.\n\nThe command \"eviforge verify\" checks at any time that nobody has changed it.")

    def look_inside(self, item: QListWidgetItem | None, *_) -> None:
        if item:
            path = item.data(Qt.ItemDataRole.UserRole)
            self.errands.ask(lambda: self.backend.look_inside(path), lambda text: self.inside.setPlainText(text) if (now := self.files.currentItem()) and now.data(Qt.ItemDataRole.UserRole) == path else None)

    def save_copy(self) -> None:
        if item := self.files.currentItem():
            source = item.data(Qt.ItemDataRole.UserRole)
            row = next(row for row in self.shown["files"] if row["path"] == source)
            name = row["name"] if row["recovered"] or not row["number"] else f"exhibit-{row['number']}-{row['name']}"
            target, _ = QFileDialog.getSaveFileName(self, "Save a copy", safe_name(name))
            if target:
                self.errands.ask(lambda: self.backend.save_copy(source, target), lambda _: self.status.setText(f"Saved as {target}"))

    # The end

    def closeEvent(self, event) -> None:
        if (losses := self.backend.losses()) and not self.leaving:
            asked = QMessageBox(QMessageBox.Icon.Question, "Close EviForge?", " ".join(losses), QMessageBox.StandardButton.NoButton, self)
            close = asked.addButton("Close anyway", QMessageBox.ButtonRole.DestructiveRole)
            asked.setDefaultButton(asked.addButton("Keep working", QMessageBox.ButtonRole.RejectRole))
            asked.exec()
            if asked.clickedButton() is not close:
                event.ignore()

    def finish(self) -> None:
        """Called when the window is gone, and before the program ends."""
        self.clock.stop()
        self.errands.stop()
        self.backend.stop()

    def tell_trouble(self, text: str) -> None:
        self.refresh()
        box = QMessageBox(QMessageBox.Icon.Warning, "That did not work", text, QMessageBox.StandardButton.Ok, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.open()

    def tell(self, title: str, text: str, sign: QMessageBox.Icon = QMessageBox.Icon.Information) -> None:
        box = QMessageBox(sign, title, text, QMessageBox.StandardButton.Ok, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        box.open()

    def switch_light(self) -> None:
        turn_light(colour["wall"] == DARK["wall"])
        self._name_light()
        for part in self.findChildren(QWidget):
            part.update()
        if self.shown:
            self.show_finding()
            self.show_event()

    def _name_light(self) -> None:
        self.light.setText("Turn the light on" if colour["wall"] == DARK["wall"] else "Turn the light off")

    def dragEnterEvent(self, event) -> None:
        if any(url.isLocalFile() for url in event.mimeData().urls()):
            event.acceptProposedAction()
            self.status.setText("Let go to add this to the case" if self.case else "Let go to open a case with this")

    def dragLeaveEvent(self, event) -> None:
        self.status.setText(self.calm)

    def dropEvent(self, event) -> None:
        files = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        event.acceptProposedAction()
        self.status.setText(self.calm)
        QTimer.singleShot(0, lambda: self.add(files) if self.case else self.new_case(files))

    def sizeHint(self) -> QSize:
        return QSize(1180, 860)
