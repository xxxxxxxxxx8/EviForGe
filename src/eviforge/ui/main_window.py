"""The window: all cases, or one case with its exhibits, a time scale, findings, timeline and files."""
from __future__ import annotations

import threading
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, QRectF, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices, QPainter, QPen, QRadialGradient
from PySide6.QtWidgets import (QAbstractButton, QFileDialog, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea,
                               QSplitter, QStackedWidget, QTabWidget, QVBoxLayout, QWidget)

from eviforge.config import ACK_TEXT
from eviforge.desktop_backend import DesktopBackend
from eviforge.modules.base import count
from eviforge.modules.reports import LEVELS, bytes_in_words, clock
from eviforge.ui.lists import FindingRow, Rows, Sheet
from eviforge.ui.look import DARK, colour, draw_tent, font, safe, shape, turn_light


class Errands(QObject):
    """Asks the backend in other threads and brings the answers back, so the window never stands still."""

    arrived = Signal(object)
    trouble = Signal(str)

    def __init__(self, parent: QObject) -> None:
        super().__init__(parent)
        self.arrived.connect(self._arrive)

    def ask(self, question: Callable[[], Any], then: Callable[[Any], None] = lambda answer: None) -> None:
        def run() -> None:
            try:
                answer, error = question(), None
            except Exception as problem:
                answer, error = None, problem
            self.arrived.emit((then, answer, error))

        threading.Thread(target=run, daemon=True).start()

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


def worst(item: dict[str, Any]) -> tuple[str, str]:
    if item["running"]:
        return f"{count(item['running'], 'module')} to go", "pencil"
    level = next((name for name in LEVELS if item["levels"].get(name)), None)
    return (f"{item['levels'][level]} {level}", level) if level else ("nothing found" if item["examined"] else "not examined", "pencil")


class Exhibit(QAbstractButton):
    """A numbered marker on the bench. Without an exhibit it is the dashed one that adds evidence."""

    def __init__(self, item: dict[str, Any] | None, chosen: str | None) -> None:
        super().__init__()
        self.item, self.chosen, self.faded = item, bool(item) and item["id"] == chosen, bool(chosen and item and item["id"] != chosen)
        self.setFixedSize(136, 142)
        self.setAccessibleName(f"Exhibit {item['number']}, {safe(item['name'])}, {worst(item)[0]}" if item else "Add evidence")

    def paintEvent(self, _) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(0, 56, 136, 86, QColor(colour["floor"]))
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
        name = painter.fontMetrics().elidedText(safe(self.item["name"]) if self.item else "Add evidence", Qt.TextElideMode.ElideMiddle, 128)
        painter.drawText(QRectF(0, 84, 136, 20), Qt.AlignmentFlag.AlignCenter, name)
        if self.item:
            text, paint = worst(self.item)
            painter.setPen(QColor(colour[paint]))
            painter.setFont(font(13, 600))
            painter.drawText(QRectF(0, 104, 136, 18), Qt.AlignmentFlag.AlignCenter, text)
        if self.hasFocus():
            painter.setPen(QPen(QColor(colour["link"]), 2))
            painter.drawRect(2, 2, 132, 138)


class Scale(QWidget):
    """How many events happened when. The colour is the worst finding of that moment."""

    chosen = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.pieces: list[dict[str, Any]] = []
        self.setFixedHeight(78)
        self.setMouseTracking(True)

    def show_pieces(self, scale: dict[str, Any]) -> None:
        self.pieces = scale["pieces"]
        self.setAccessibleName(f"Time scale with {count(sum(piece['count'] for piece in self.pieces), 'event')}")
        self.setVisible(bool(self.pieces))
        self.update()

    def _at(self, x: float) -> dict[str, Any] | None:
        number = int(x * len(self.pieces) / max(1, self.width()))
        return self.pieces[number] if 0 <= number < len(self.pieces) else None

    def mouseMoveEvent(self, event) -> None:
        piece = self._at(event.position().x())
        self.setToolTip(f"{piece['at'].replace('T', ' ')}, {count(piece['count'], 'event')}" if piece else "")

    def mousePressEvent(self, event) -> None:
        if piece := self._at(event.position().x()):
            self.chosen.emit(piece["at"])

    def paintEvent(self, _) -> None:
        if not self.pieces:
            return
        painter, wide = QPainter(self), self.width() / len(self.pieces)
        most = max(piece["count"] for piece in self.pieces) or 1
        ink, free = QColor(colour["ink"]), 0.0
        painter.setFont(font(13))
        for number, piece in enumerate(self.pieces):
            x, tall = number * wide, 44 * max(0.12, (piece["count"] / most) ** 0.5) if piece["count"] else 0
            painter.fillRect(QRectF(x, 46 - tall, max(1.0, wide - 2), tall), QColor(colour[piece["worst"] or "edge"]))
            painter.fillRect(QRectF(x, 46, wide + 1, 8), ink if (number // 10) % 2 == 0 else QColor(colour["sheet"]))
            if number % 10 == 0 and x >= free:
                label = piece["at"].replace("T", " ")
                painter.setPen(QColor(colour["pencil"]))
                painter.drawText(QRectF(x, 56, 200, 18), Qt.AlignmentFlag.AlignLeft, label)
                free = x + painter.fontMetrics().horizontalAdvance(label) + 24
        painter.setPen(ink)
        painter.drawRect(QRectF(0, 46, self.width() - 1, 8))


def emptied(layout) -> None:
    while part := layout.takeAt(0):
        if part.widget():
            part.widget().hide()
            part.widget().deleteLater()


class MainWindow(QMainWindow):
    def __init__(self, backend: DesktopBackend) -> None:
        super().__init__()
        self.backend, self.case, self.evidence, self.shown = backend, None, None, {}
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
        self.clock.timeout.connect(self.refresh)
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
        self.title = words("", "title")
        head.addWidget(self.title, 1)
        self.examine = button("Examine the rest", self.examine_rest)
        for part in (self.examine, button("Open the report", self.open_report, "main"), button("Export", self.export), button("Change the note", self.change_note, "quiet")):
            head.addWidget(part)
        column.addLayout(head)
        self.note = words("", "quiet", wrap=True)
        column.addWidget(self.note)
        bench, self.bench = QWidget(), QHBoxLayout()
        bench.setLayout(self.bench)
        self.bench.setContentsMargins(0, 0, 0, 0)
        self.bench.setSpacing(0)
        scene = QScrollArea(widgetResizable=True)
        scene.setFrameShape(QFrame.Shape.NoFrame)
        scene.setFixedHeight(160)
        scene.setWidget(bench)
        bench.setObjectName("page")
        column.addWidget(scene)
        self.scale = Scale()
        self.scale.chosen.connect(lambda moment: (self.tabs.setCurrentIndex(1), self.jump_to(moment)))
        column.addWidget(self.scale)
        self.only = button("Show the whole case", lambda: self.choose(None), "quiet")
        column.addWidget(self.only, 0, Qt.AlignmentFlag.AlignLeft)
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
        self.search = QLineEdit(placeholderText="Only events with this text", clearButtonEnabled=True)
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
        right.addWidget(words("Files that came out of evidence may be harmful. Do not start them on a computer that you need.", "quiet", wrap=True))
        right.addWidget(button("Save a copy", self.save_copy), 0, Qt.AlignmentFlag.AlignLeft)
        files.addWidget(self.files)
        files.addWidget(beside)
        files.setSizes([380, 700])
        for part, name in ((findings, "Findings"), (timeline, "Timeline"), (files, "Files")):
            self.tabs.addTab(part, name)
        column.addWidget(self.tabs, 1)
        return page

    # What is shown

    def show_cases(self) -> None:
        self.case = self.evidence = None
        self.clock.stop()
        self.pages.setCurrentIndex(0)
        self.errands.ask(lambda: self.backend.cases() if self.backend.exists() else [], self._fill_cases)

    def _fill_cases(self, cases: list[dict[str, Any]]) -> None:
        self.cases.clear()
        for case in cases:
            levels = ", ".join(f"{case['levels'][name]} {name}" for name in LEVELS if case["levels"].get(name)) or ("nothing found" if case["examined"] else "not examined")
            item = QListWidgetItem(f"{safe(case['name'])}\n{count(case['exhibits'], 'exhibit')}, {levels}, opened {case['opened'][:10]}")
            item.setData(Qt.ItemDataRole.UserRole, case["id"])
            self.cases.addItem(item)
        self.none.setVisible(not cases)
        self.cases.setVisible(bool(cases))

    def open_case(self, case_id: str) -> None:
        self.case, self.evidence, self.shown, self.since = case_id, None, {}, None
        self.pages.setCurrentIndex(1)
        self.refresh()

    def refresh(self) -> None:
        if self.case:
            case, evidence, text = self.case, self.evidence, self.search.text().strip() or None
            self.errands.ask(lambda: self.backend.stand(case, evidence, text), lambda stand: self._fill_case(stand) if (case, evidence) == (self.case, self.evidence) else None)

    def _fill_case(self, stand: dict[str, Any]) -> None:
        running = sum(item["running"] for item in stand["exhibits"])
        self.clock.start() if running else self.clock.stop()
        self.status.setText(f"Examining, {count(running, 'module')} to go" if running else f"{count(len(stand['exhibits']), 'exhibit')}. All times are UTC. An asterisk marks a time that was stored without its time zone.")
        if stand == self.shown:
            return
        before, self.shown = self.shown, stand
        self.title.setText(safe(stand["case"]["name"]))
        self.note.setText(safe(stand["case"]["note"]))
        self.examine.setVisible(any(not item["examined"] for item in stand["exhibits"]))
        self.only.setVisible(bool(self.evidence))
        self.scale.show_pieces(stand["scale"])
        emptied(self.bench)
        for item in [*stand["exhibits"], None]:
            exhibit = Exhibit(item, self.evidence)
            exhibit.clicked.connect(partial(self.choose, item["id"]) if item else self.choose_files)
            self.bench.addWidget(exhibit)
            exhibit.show()
        self.bench.addStretch()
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

    def write_note(self, row: dict[str, Any]) -> None:
        text, fine = QInputDialog.getMultiLineText(self, "Note", "What should others know about this finding?", row["note"] or "")
        if fine:
            self.change(row["id"], note=text)

    def change_note(self) -> None:
        case = self.case
        text, fine = QInputDialog.getMultiLineText(self, "Note", "What is this case about?", self.shown["case"]["note"] or "")
        if fine:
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
        name, fine = QInputDialog.getText(self, "Open a case", "What is the case called?")
        if fine:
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

    def choose_files(self) -> None:
        names, _ = QFileDialog.getOpenFileNames(self, "Add evidence")
        self.add([Path(name) for name in names])

    def add(self, files: list[Path]) -> None:
        case = self.case
        if not files or not case or not self.allowed():
            return
        self.status.setText(f"Copying and hashing {count(len(files), 'file')}")

        def work() -> None:
            added = []
            try:
                for path in files:
                    added.append(self.backend.add(case, path)["id"])
            finally:
                self.backend.examine(case, added)
        self.errands.ask(work, lambda _: self.refresh())

    def open_report(self) -> None:
        case = self.case
        self.errands.ask(lambda: self.backend.report(case), lambda path: QDesktopServices.openUrl(QUrl.fromLocalFile(str(path))))

    def export(self) -> None:
        case = self.case
        name, _ = QFileDialog.getSaveFileName(self, "Export the case", "case.zip", "ZIP (*.zip)")
        if name:
            whole = QMessageBox.question(self, "Export the case", "Include the copies of the evidence?") == QMessageBox.StandardButton.Yes
            self.status.setText("Writing the export")
            self.errands.ask(lambda: self.backend.export(case, Path(name), whole), lambda made: self.status.setText(f"The export is in {made['path']}. Check it with: eviforge verify"))

    def look_inside(self, item: QListWidgetItem | None, *_) -> None:
        if item:
            path = item.data(Qt.ItemDataRole.UserRole)
            self.errands.ask(lambda: self.backend.look_inside(path), self.inside.setPlainText)

    def save_copy(self) -> None:
        if item := self.files.currentItem():
            source = item.data(Qt.ItemDataRole.UserRole)
            target, _ = QFileDialog.getSaveFileName(self, "Save a copy", Path(source).name)
            if target:
                self.errands.ask(lambda: self.backend.save_copy(source, target), lambda _: self.status.setText(f"Saved as {target}"))

    def tell_trouble(self, text: str) -> None:
        self.refresh()
        box = QMessageBox(QMessageBox.Icon.Warning, "That did not work", text, QMessageBox.StandardButton.Ok, self)
        box.setTextFormat(Qt.TextFormat.PlainText)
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
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
            self.status.setText("Let go to add this to the case" if self.case else "Let go to open a case with this")

    def dropEvent(self, event) -> None:
        files = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        QTimer.singleShot(0, lambda: self.add(files) if self.case else self.new_case(files))

    def sizeHint(self) -> QSize:
        return QSize(1180, 860)
