"""The application window."""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from PySide6.QtCore import QLocale, QSettings, QSize, QStandardPaths, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..formats import DEFAULT_FORMAT, FORMATS, by_id, detect_path
from ..keys import KeyEntry, Keyring, short_id
from . import theme
from .keys_dialog import KeysDialog
from .password import generate, strength
from .prompts import confirm_weak_password
from .worker import (
    CANCELLED,
    DECRYPT,
    DONE,
    ENCRYPT,
    FAILED,
    PENDING,
    WORKING,
    CryptoThread,
    Job,
    JobItem,
)

COL_NAME, COL_SIZE, COL_FORMAT, COL_STATUS = range(4)
SAME_FOLDER, CHOSEN_FOLDER = 0, 1
LOCK_PASSWORD, LOCK_KEY = 0, 1


@dataclass
class Entry:
    """One file in the list."""

    path: Path
    rel_dir: Path | None  # sub-folder to recreate when saving into a chosen folder
    size: int
    detected: str | None = None  # format label, filled in for the Decrypt list
    recipient: bytes | None = None  # fingerprint of the key a file is locked to
    state: str = PENDING
    fraction: float = 0.0
    message: str = ""
    outputs: list[Path] = field(default_factory=list)


def _expand(path: Path) -> Iterator[tuple[Path, Path | None]]:
    """Yield (file, relative folder) for a file, or for every visible file in a folder."""
    if path.is_file():
        yield path, None
        return
    if not path.is_dir():
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            file = Path(root, name)
            if name.startswith(".") or file.is_symlink() or not file.is_file():
                continue
            yield file, Path(root).relative_to(path.parent)


def _repolish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class ElidedLabel(QLabel):
    """A single-line label that shortens long text with an ellipsis instead of growing."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._full = ""
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def set_full_text(self, text: str) -> None:
        self._full = text
        self.setToolTip(text)
        self.update()

    def minimumSizeHint(self) -> QSize:
        return QSize(40, self.fontMetrics().height())

    def paintEvent(self, event) -> None:
        painter = QPainter(self)
        painter.setPen(QColor(theme.current().muted))
        text = self.fontMetrics().elidedText(self._full, Qt.TextElideMode.ElideMiddle, self.width())
        painter.drawText(self.rect(), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, text)


class StrengthBar(QWidget):
    """Four segments that fill up as the password gets harder to guess."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score = -1
        self.setFixedSize(132, 6)

    def set_score(self, score: int) -> None:
        self._score = score
        self.update()

    def paintEvent(self, event) -> None:
        t = theme.current()
        colour = (t.danger, t.danger, t.warning, t.success, t.success)[max(self._score, 0)]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        width = (self.width() - 3 * 4) / 4
        for segment in range(4):
            filled = segment < max(self._score, 1) and self._score >= 0
            painter.setBrush(QColor(colour if filled else t.track))
            painter.drawRoundedRect(int(segment * (width + 4)), 0, int(width), 6, 3, 3)


class FileTree(QTreeWidget):
    delete_pressed = Signal()

    def keyPressEvent(self, event) -> None:
        if event.key() in (Qt.Key.Key_Delete, Qt.Key.Key_Backspace):
            self.delete_pressed.emit()
        else:
            super().keyPressEvent(event)


class MainWindow(QMainWindow):
    def __init__(self, keyring_dir: Path | None = None) -> None:
        super().__init__()
        self.setWindowTitle("FileCrypt")
        self.setAcceptDrops(True)
        if keyring_dir is None:
            location = QStandardPaths.StandardLocation.AppDataLocation
            keyring_dir = Path(QStandardPaths.writableLocation(location)) / "keys"
        self._keyring = Keyring(keyring_dir)
        self._mode = ENCRYPT
        self._entries: dict[str, list[Entry]] = {ENCRYPT: [], DECRYPT: []}
        self._out_dir: Path | None = None
        self._thread: CryptoThread | None = None
        self._run_counts: dict[str, int] = {}
        self._summary_text = ""
        self._settings = QSettings("FileCrypt", "FileCrypt")

        self._strength_timer = QTimer(self)
        self._strength_timer.setSingleShot(True)
        self._strength_timer.setInterval(150)
        self._strength_timer.timeout.connect(self._update_strength)

        self._build()
        self._restore()
        self._reload_keys()
        self._rebuild_tree()
        self._on_format_changed()
        self._sync()

    # ------------------------------------------------------------------ construction

    def _build(self) -> None:
        root = QWidget(objectName="root")
        self.setCentralWidget(root)
        page = QVBoxLayout(root)
        page.setContentsMargins(20, 16, 20, 16)
        page.setSpacing(14)

        page.addLayout(self._build_mode_switch())
        page.addWidget(self._build_files_card(), 1)
        page.addWidget(self._build_options_card())
        page.addLayout(self._build_footer())

        QShortcut(QKeySequence.StandardKey.Open, self, activated=self._add_files)
        root.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        root.setFocus()
        self.resize(900, 800)
        self.setMinimumSize(760, 660)

    def _build_mode_switch(self) -> QHBoxLayout:
        segment = QFrame(objectName="segment")
        inner = QHBoxLayout(segment)
        inner.setContentsMargins(3, 3, 3, 3)
        inner.setSpacing(2)
        self._mode_group = QButtonGroup(self)
        self._mode_buttons: dict[str, QPushButton] = {}
        for mode, label in ((ENCRYPT, "Encrypt"), (DECRYPT, "Decrypt")):
            button = QPushButton(label, objectName="segmentButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked, m=mode: self._set_mode(m))
            self._mode_group.addButton(button)
            self._mode_buttons[mode] = button
            inner.addWidget(button)
        self._mode_buttons[ENCRYPT].setChecked(True)

        self._keys_button = QPushButton("Keys…")
        self._keys_button.setToolTip("Create, import and back up post-quantum key pairs")
        self._keys_button.clicked.connect(self._open_keys)

        row = QHBoxLayout()
        row.addWidget(segment)
        row.addStretch(1)
        row.addWidget(self._keys_button)
        return row

    def _build_files_card(self) -> QFrame:
        card = QFrame(objectName="card")
        self._files_card = card
        layout = QVBoxLayout(card)
        layout.setContentsMargins(1, 1, 1, 1)
        layout.setSpacing(0)

        bar = QHBoxLayout()
        bar.setContentsMargins(15, 10, 10, 10)
        bar.setSpacing(8)
        bar.addWidget(QLabel("Files", objectName="sectionTitle"))
        self._count_label = QLabel(objectName="muted")
        bar.addWidget(self._count_label)
        bar.addStretch(1)
        self._add_files_button = QPushButton("Add Files…")
        self._add_folder_button = QPushButton("Add Folder…")
        self._remove_button = QPushButton("Remove")
        self._clear_button = QPushButton("Clear")
        self._add_files_button.clicked.connect(self._add_files)
        self._add_folder_button.clicked.connect(self._add_folder)
        self._remove_button.clicked.connect(self._remove_selected)
        self._clear_button.clicked.connect(self._clear)
        for button in (
            self._add_files_button,
            self._add_folder_button,
            self._remove_button,
            self._clear_button,
        ):
            bar.addWidget(button)
        layout.addLayout(bar)
        layout.addWidget(QFrame(objectName="rule"))

        empty = QWidget()
        empty_layout = QVBoxLayout(empty)
        empty_layout.setSpacing(6)
        empty_layout.addStretch(1)
        title = QLabel("Drop files or folders here", objectName="emptyTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_hint = QLabel(objectName="emptyHint")
        self._empty_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_hint.setWordWrap(True)
        empty_layout.addWidget(title)
        empty_layout.addWidget(self._empty_hint)
        empty_layout.addStretch(1)

        tree = FileTree()
        self._tree = tree
        tree.setHeaderLabels(["Name", "Size", "Format", "Status"])
        tree.setRootIsDecorated(False)
        tree.setUniformRowHeights(True)
        tree.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        header = tree.header()
        header.setStretchLastSection(False)
        header.setSectionsMovable(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(COL_NAME, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(COL_SIZE, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(COL_FORMAT, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(COL_STATUS, QHeaderView.ResizeMode.Fixed)
        header.resizeSection(COL_SIZE, 90)
        header.resizeSection(COL_FORMAT, 190)
        header.resizeSection(COL_STATUS, 290)
        tree.itemSelectionChanged.connect(self._sync)
        tree.itemDoubleClicked.connect(self._on_row_activated)
        tree.delete_pressed.connect(self._remove_selected)

        self._stack = QStackedWidget()
        self._stack.addWidget(empty)
        self._stack.addWidget(tree)
        layout.addWidget(self._stack, 1)
        return card

    def _build_options_card(self) -> QFrame:
        card = QFrame(objectName="card")
        form = QFormLayout(card)
        self._form = form
        form.setContentsMargins(16, 14, 16, 14)
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(12)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        # Format
        self._format_combo = QComboBox()
        for fmt in FORMATS:
            self._format_combo.addItem(fmt.name, fmt.id)
        self._format_combo.currentIndexChanged.connect(self._on_format_changed)
        self._format_summary = QLabel(objectName="formatSummary")
        self._format_details = QLabel(objectName="formatDetails")
        self._format_details.setWordWrap(True)
        self._format_command = QLabel(objectName="command")
        self._format_command.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._format_command.setWordWrap(True)
        format_box = QVBoxLayout()
        format_box.setSpacing(5)
        format_box.addWidget(self._format_combo)
        format_box.addWidget(self._format_summary)
        format_box.addWidget(self._format_details)
        format_box.addWidget(self._format_command)
        self._format_field = QWidget()
        self._format_field.setLayout(format_box)
        format_box.setContentsMargins(0, 0, 0, 0)
        form.addRow(self._field_label("Format"), self._format_field)

        # Password
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Password")
        self._password.setAccessibleName("Password")
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm.setPlaceholderText("Type it again")
        self._confirm.setAccessibleName("Confirm password")
        self._show_button = QPushButton("Show")
        self._show_button.setCheckable(True)
        self._show_button.toggled.connect(self._on_show_toggled)
        self._generate_button = QPushButton("Generate")
        self._generate_button.setToolTip("Fill in a strong random password")
        self._generate_button.clicked.connect(self._on_generate)
        self._password.textChanged.connect(self._on_password_edited)
        self._confirm.textChanged.connect(self._sync)
        self._password.returnPressed.connect(self._on_password_return)
        self._confirm.returnPressed.connect(self._start_if_ready)

        self._strength_bar = StrengthBar()
        self._strength_label = QLabel(objectName="muted")
        self._password_note = QLabel(objectName="error")
        strength_row = QHBoxLayout()
        strength_row.setSpacing(10)
        strength_row.addWidget(self._strength_bar)
        strength_row.addWidget(self._strength_label, 1)
        self._strength_row = QWidget()
        self._strength_row.setLayout(strength_row)
        strength_row.setContentsMargins(0, 0, 0, 0)

        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        buttons.addWidget(self._show_button)
        buttons.addWidget(self._generate_button)
        grid.addWidget(self._password, 0, 0)
        grid.addLayout(buttons, 0, 1)
        grid.addWidget(self._confirm, 1, 0)
        grid.addWidget(self._strength_row, 2, 0, 1, 2)
        grid.addWidget(self._password_note, 3, 0, 1, 2)
        grid.setColumnStretch(0, 1)
        self._password_box = QWidget()
        self._password_box.setLayout(grid)

        # ...or a key pair instead of a password
        self._key_combo = QComboBox()
        self._key_combo.setPlaceholderText("No keys yet")
        self._key_combo.currentIndexChanged.connect(self._on_key_changed)
        self._manage_keys_button = QPushButton("Keys…")
        self._manage_keys_button.clicked.connect(self._open_keys)
        self._key_note = QLabel(objectName="formatDetails")
        self._key_note.setWordWrap(True)
        key_row = QHBoxLayout()
        key_row.setSpacing(8)
        key_row.addWidget(self._key_combo, 1)
        key_row.addWidget(self._manage_keys_button)
        key_box = QVBoxLayout()
        key_box.setContentsMargins(0, 0, 0, 0)
        key_box.setSpacing(6)
        key_box.addLayout(key_row)
        key_box.addWidget(self._key_note)
        self._key_box = QWidget()
        self._key_box.setLayout(key_box)

        self._lock_combo = QComboBox()
        self._lock_combo.addItem("Password")
        self._lock_combo.addItem("Post-quantum key")
        self._lock_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self._lock_combo.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._lock_combo.currentIndexChanged.connect(self._on_lock_changed)
        lock_row = QHBoxLayout()
        lock_row.setContentsMargins(0, 0, 0, 0)
        lock_row.setSpacing(8)
        lock_row.addWidget(self._lock_combo, 0, Qt.AlignmentFlag.AlignTop)
        lock_row.addWidget(self._password_box, 1)
        lock_row.addWidget(self._key_box, 1)
        lock_field = QWidget()
        lock_field.setLayout(lock_row)
        self._lock_label = self._field_label("Lock with")
        form.addRow(self._lock_label, lock_field)

        # Destination
        self._dest_combo = QComboBox()
        self._dest_combo.addItem("Next to each original file")
        self._dest_combo.addItem("In one folder")
        self._dest_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self._dest_combo.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._dest_combo.activated.connect(self._on_dest_activated)
        self._dest_button = QPushButton("Choose…")
        self._dest_button.clicked.connect(self._choose_folder)
        self._dest_label = ElidedLabel()
        dest_row = QHBoxLayout()
        dest_row.setContentsMargins(0, 0, 0, 0)
        dest_row.setSpacing(8)
        dest_row.addWidget(self._dest_combo)
        dest_row.addWidget(self._dest_button)
        dest_row.addWidget(self._dest_label, 1)
        dest_row.addStretch(0)
        dest_field = QWidget()
        dest_field.setLayout(dest_row)
        form.addRow(self._field_label("Save to"), dest_field)

        self._trash_check = QCheckBox()
        form.addRow(self._field_label(""), self._trash_check)
        return card

    def _build_footer(self) -> QHBoxLayout:
        self._summary = QLabel(objectName="muted")
        self._summary.setWordWrap(True)
        self._progress = QProgressBar()
        self._progress.setRange(0, 1000)
        self._progress.setTextVisible(False)
        status = QVBoxLayout()
        status.setSpacing(6)
        status.addWidget(self._summary)
        status.addWidget(self._progress)

        self._cancel_button = QPushButton("Cancel")
        self._cancel_button.clicked.connect(self._cancel)
        self._run_button = QPushButton(objectName="primary")
        self._run_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._run_button.clicked.connect(self._start_if_ready)

        row = QHBoxLayout()
        row.setSpacing(10)
        row.addLayout(status, 1)
        row.addSpacing(10)
        row.addWidget(self._cancel_button, 0, Qt.AlignmentFlag.AlignBottom)
        row.addWidget(self._run_button, 0, Qt.AlignmentFlag.AlignBottom)
        return row

    @staticmethod
    def _field_label(text: str) -> QLabel:
        label = QLabel(text, objectName="fieldLabel")
        label.setMinimumWidth(64)
        label.setContentsMargins(0, 6, 0, 0)
        return label

    # ------------------------------------------------------------------ state helpers

    @property
    def _running(self) -> bool:
        return self._thread is not None

    def _current_entries(self) -> list[Entry]:
        return self._entries[self._mode]

    def _runnable(self) -> list[int]:
        """Rows the next run would process: not yet done, and decryptable if decrypting."""
        return [
            index
            for index, entry in enumerate(self._current_entries())
            if entry.state != DONE and (self._mode == ENCRYPT or self._can_decrypt(entry))
        ]

    def _can_decrypt(self, entry: Entry) -> bool:
        if entry.detected is None:
            return False
        if entry.recipient is None:
            return True
        key = self._keyring.find(entry.recipient)
        return key is not None and key.has_private

    def _selected_recipient(self) -> KeyEntry | None:
        fingerprint = self._key_combo.currentData()
        return self._keyring.find(bytes.fromhex(fingerprint)) if fingerprint else None

    def _use_key(self) -> bool:
        return self._mode == ENCRYPT and self._lock_combo.currentIndex() == LOCK_KEY

    def _sync(self) -> None:
        """Bring every control's text, visibility and enabled state in line with the model."""
        encrypt = self._mode == ENCRYPT
        running = self._running
        entries = self._current_entries()
        runnable = self._runnable()
        password = self._password.text()
        mismatch = encrypt and bool(self._confirm.text()) and self._confirm.text() != password

        # Only the FileCrypt formats can be locked to a key.
        key_capable = by_id(self._format_combo.currentData()).supports_keys
        if not key_capable and self._lock_combo.currentIndex() == LOCK_KEY:
            self._lock_combo.blockSignals(True)
            self._lock_combo.setCurrentIndex(LOCK_PASSWORD)
            self._lock_combo.blockSignals(False)
        use_key = self._use_key()
        recipient = self._selected_recipient() if use_key else None
        self._lock_combo.setVisible(encrypt)
        self._lock_combo.setToolTip(
            "" if key_capable else "Locking to a key needs one of the FileCrypt formats."
        )
        self._lock_label.setText("Lock with" if encrypt else "Password")
        self._password_box.setVisible(not use_key)
        self._key_box.setVisible(use_key)
        self._password.setPlaceholderText(
            "Password" if encrypt else "Password — for key-locked files, your key's password"
        )
        self._key_combo.setEnabled(not running and self._key_combo.count() > 0)
        if use_key:
            self._key_note.setText(self._describe_recipient(recipient))

        self._form.setRowVisible(0, encrypt)
        self._confirm.setVisible(encrypt)
        self._generate_button.setVisible(encrypt)
        self._strength_row.setVisible(encrypt and bool(password))
        self._password_note.setVisible(mismatch)
        self._password_note.setText("The two passwords do not match." if mismatch else "")
        self._tree.setColumnHidden(COL_FORMAT, encrypt)
        self._stack.setCurrentIndex(1 if entries else 0)
        self._empty_hint.setText(
            "Originals are never changed. Encrypted copies are saved separately."
            if encrypt
            else "FileCrypt, age, encrypted ZIP and OpenSSL files are recognised automatically. "
            "For files locked to one of your keys, enter that key's password."
        )
        self._trash_check.setText(
            "Move the originals to the Trash after encrypting"
            if encrypt
            else "Move the encrypted files to the Trash after decrypting"
        )

        total = sum(entry.size for entry in entries)
        self._count_label.setText(
            f"{len(entries)} {'file' if len(entries) == 1 else 'files'} · "
            f"{QLocale().formattedDataSize(total, 1, QLocale.DataSizeFormat.DataSizeSIFormat)}"
            if entries
            else ""
        )

        folder_mode = self._dest_combo.currentIndex() == CHOSEN_FOLDER
        self._dest_button.setVisible(folder_mode)
        self._dest_label.setVisible(folder_mode)
        self._dest_label.set_full_text(
            str(self._out_dir).replace(str(Path.home()), "~", 1) if self._out_dir else ""
        )

        for widget in (
            *self._mode_buttons.values(),
            self._add_files_button,
            self._add_folder_button,
            self._keys_button,
            self._manage_keys_button,
            self._format_combo,
            self._password,
            self._confirm,
            self._show_button,
            self._generate_button,
            self._dest_combo,
            self._dest_button,
            self._trash_check,
        ):
            widget.setEnabled(not running)
        self._lock_combo.setEnabled(not running and key_capable)
        self._remove_button.setEnabled(not running and bool(self._tree.selectedItems()))
        self._clear_button.setEnabled(not running and bool(entries))

        verb = "Encrypt" if encrypt else "Decrypt"
        count = len(runnable)
        self._run_button.setText(
            f"{verb} {count} Files" if count > 1 else f"{verb} File" if count == 1 else verb
        )
        if use_key:
            ready = recipient is not None
        else:
            ready = bool(password) and (not encrypt or password == self._confirm.text())
        self._run_button.setEnabled(not running and count > 0 and ready)
        self._cancel_button.setVisible(running)
        self._progress.setVisible(running)
        self._summary.setText(self._summary_text)
        self._summary.setVisible(bool(self._summary_text))

    def _status(self, entry: Entry) -> tuple[str, str]:
        """Status text and colour for a row."""
        t = theme.current()
        if entry.state == WORKING:
            verb = "Encrypting" if self._mode == ENCRYPT else "Decrypting"
            return f"{verb}… {int(entry.fraction * 100)}%", t.text
        if entry.state == DONE:
            saved = f"Saved as {entry.outputs[0].name}" if entry.outputs else "Done"
            return (f"{saved} ({entry.message})" if entry.message else saved), t.success
        if entry.state == FAILED:
            return entry.message, t.danger
        if entry.state == CANCELLED:
            return "Cancelled", t.muted
        if self._mode == DECRYPT and entry.detected is None:
            return "Not an encrypted file", t.warning
        if self._mode == DECRYPT and entry.recipient is not None:
            key = self._keyring.find(entry.recipient)
            if key is None:
                return "Needs a key you do not have", t.warning
            if not key.has_private:
                return f"Needs the private half of “{key.public.name}”", t.warning
        return "", t.muted

    def _render_row(self, index: int) -> None:
        entry = self._current_entries()[index]
        item = self._tree.topLevelItem(index)
        text, colour = self._status(entry)
        item.setText(COL_STATUS, text)
        item.setForeground(COL_STATUS, QColor(colour))
        tooltip = text
        if entry.state == DONE and entry.outputs:
            tooltip = f"{entry.outputs[0]}\nDouble-click to show it."
        elif entry.state == PENDING and entry.recipient is not None and text:
            tooltip = (
                f"{text}.\nKey fingerprint: {short_id(entry.recipient)}\n"
                "Import the key pair with Keys… to decrypt this file."
            )
        item.setToolTip(COL_STATUS, tooltip)

    def _rebuild_tree(self) -> None:
        self._tree.clear()
        for entry in self._current_entries():
            self._append_row(entry)

    def _append_row(self, entry: Entry) -> None:
        item = QTreeWidgetItem(self._tree)
        item.setText(COL_NAME, entry.path.name)
        item.setToolTip(COL_NAME, str(entry.path))
        item.setText(
            COL_SIZE,
            QLocale().formattedDataSize(entry.size, 1, QLocale.DataSizeFormat.DataSizeSIFormat),
        )
        item.setForeground(COL_SIZE, QColor(theme.current().muted))
        item.setText(COL_FORMAT, entry.detected or "—")
        item.setForeground(COL_FORMAT, QColor(theme.current().muted))
        if entry.recipient is not None:
            key = self._keyring.find(entry.recipient)
            owner = f"“{key.public.name}”" if key else "an unknown key"
            item.setToolTip(COL_FORMAT, f"Locked to {owner} ({short_id(entry.recipient)})")
        self._render_row(self._tree.indexOfTopLevelItem(item))

    def refresh_theme(self) -> None:
        """Re-colour everything that is painted with explicit theme colours."""
        self._rebuild_tree()
        self._strength_bar.update()
        self._dest_label.update()

    # ------------------------------------------------------------------ files

    def add_paths(self, paths: list[Path]) -> None:
        entries = self._current_entries()
        known = {entry.path for entry in entries}
        for path in paths:
            for file, rel_dir in _expand(path):
                if file in known:
                    continue
                known.add(file)
                try:
                    size = file.stat().st_size
                except OSError:
                    continue
                found = detect_path(file) if self._mode == DECRYPT else None
                entry = Entry(
                    file,
                    rel_dir,
                    size,
                    found.label if found else None,
                    found.recipient if found else None,
                )
                entries.append(entry)
                self._append_row(entry)
        self._summary_text = ""
        self._sync()

    def _add_files(self) -> None:
        if self._running:
            return
        files, _ = QFileDialog.getOpenFileNames(self, "Add Files", self._last_dir())
        if files:
            self._settings.setValue("last_dir", str(Path(files[0]).parent))
            self.add_paths([Path(f) for f in files])

    def _add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Add Folder", self._last_dir())
        if folder:
            self._settings.setValue("last_dir", str(Path(folder).parent))
            self.add_paths([Path(folder)])

    def _last_dir(self) -> str:
        saved = self._settings.value("last_dir", "", str)
        return saved if saved and os.path.isdir(saved) else str(Path.home())

    def _remove_selected(self) -> None:
        if self._running:
            return
        rows = sorted(
            (self._tree.indexOfTopLevelItem(item) for item in self._tree.selectedItems()),
            reverse=True,
        )
        for row in rows:
            del self._current_entries()[row]
            self._tree.takeTopLevelItem(row)
        self._sync()

    def _clear(self) -> None:
        self._current_entries().clear()
        self._tree.clear()
        self._summary_text = ""
        self._sync()

    def _on_row_activated(self, item: QTreeWidgetItem, _column: int) -> None:
        entry = self._current_entries()[self._tree.indexOfTopLevelItem(item)]
        target = entry.outputs[0] if entry.outputs else entry.path
        if not target.exists():
            return
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(target)])
        elif sys.platform == "win32":
            subprocess.Popen(["explorer", "/select,", str(target)])
        else:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target.parent)))

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls() and not self._running:
            event.acceptProposedAction()
            self._set_drop_highlight(True)

    def dragLeaveEvent(self, event) -> None:
        self._set_drop_highlight(False)

    def dropEvent(self, event) -> None:
        self._set_drop_highlight(False)
        paths = [Path(url.toLocalFile()) for url in event.mimeData().urls() if url.isLocalFile()]
        if paths:
            event.acceptProposedAction()
            self.add_paths(paths)

    def _set_drop_highlight(self, on: bool) -> None:
        self._files_card.setProperty("dropTarget", on)
        _repolish(self._files_card)

    # ------------------------------------------------------------------ options

    def _set_mode(self, mode: str) -> None:
        if mode == self._mode or self._running:
            self._mode_buttons[self._mode].setChecked(True)
            return
        self._mode = mode
        self._mode_buttons[mode].setChecked(True)
        self._password.clear()
        self._confirm.clear()
        self._summary_text = ""
        self._rebuild_tree()
        self._sync()

    def _on_format_changed(self) -> None:
        fmt = by_id(self._format_combo.currentData())
        self._format_summary.setText(fmt.summary)
        self._format_summary.setObjectName("formatSummary" if fmt.authenticated else "formatWarning")
        _repolish(self._format_summary)
        self._format_details.setText(fmt.details)
        self._format_command.setText(fmt.opens_with)
        self._format_command.setVisible(bool(fmt.opens_with))
        self._format_command.setToolTip("How to decrypt the file without FileCrypt")
        self._settings.setValue("format", fmt.id)

    def _on_lock_changed(self) -> None:
        self._settings.setValue("lock", self._lock_combo.currentIndex())
        self._sync()

    def _on_key_changed(self) -> None:
        if self._key_combo.currentData():
            self._settings.setValue("recipient", self._key_combo.currentData())
        self._sync()

    def _reload_keys(self) -> None:
        """Refill the recipient picker from the keyring, keeping the selection."""
        self._keyring.reload()
        wanted = self._key_combo.currentData() or self._settings.value("recipient", "", str)
        self._key_combo.blockSignals(True)
        self._key_combo.clear()
        for entry in self._keyring.entries():
            self._key_combo.addItem(
                f"{entry.public.name}  ·  {entry.public.kind.label}", entry.public.fingerprint.hex()
            )
        index = self._key_combo.findData(wanted)
        self._key_combo.setCurrentIndex(index if index >= 0 else (0 if self._key_combo.count() else -1))
        self._key_combo.blockSignals(False)

    @staticmethod
    def _describe_recipient(entry: KeyEntry | None) -> str:
        if entry is None:
            return "Create a key pair, or import someone's public key, with Keys…"
        kind = entry.public.kind
        access = (
            "Its private half is on this computer, so you can decrypt these files."
            if entry.has_private
            else "You only have the public half: only its owner can decrypt these files, not you."
        )
        return f"{kind.algorithms}. {kind.summary} {access} Fingerprint {entry.public.short_id}."

    def _open_keys(self) -> None:
        if self._running:
            return
        KeysDialog(self._keyring, self).exec()
        self._reload_keys()
        self._rebuild_tree()  # key-locked rows may have become decryptable
        self._sync()

    def _on_show_toggled(self, shown: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        self._password.setEchoMode(mode)
        self._confirm.setEchoMode(mode)
        self._show_button.setText("Hide" if shown else "Show")

    def _on_generate(self) -> None:
        password = generate()
        self._password.setText(password)
        self._confirm.setText(password)
        self._show_button.setChecked(True)
        self._password.selectAll()
        self._password.setFocus()
        self._summary_text = "Save the generated password somewhere safe. It cannot be recovered."
        self._sync()

    def _on_password_edited(self) -> None:
        self._strength_timer.start()
        self._sync()

    def _update_strength(self) -> None:
        password = self._password.text()
        if not password or self._mode != ENCRYPT:
            return
        result = strength(password)
        self._strength_bar.set_score(result.score)
        self._strength_label.setText(
            f"{result.label} — {result.advice.rstrip('.')}" if result.advice else result.label
        )

    def _on_password_return(self) -> None:
        if self._mode == ENCRYPT:
            self._confirm.setFocus()
        else:
            self._start_if_ready()

    def _on_dest_activated(self, index: int) -> None:
        if index == CHOSEN_FOLDER and self._out_dir is None:
            self._choose_folder()
            if self._out_dir is None:
                self._dest_combo.setCurrentIndex(SAME_FOLDER)
        self._sync()

    def _choose_folder(self) -> None:
        start = str(self._out_dir) if self._out_dir else self._last_dir()
        folder = QFileDialog.getExistingDirectory(self, "Save Into", start)
        if folder:
            self._out_dir = Path(folder)
        self._sync()

    # ------------------------------------------------------------------ running

    def _start_if_ready(self) -> None:
        if self._run_button.isEnabled():
            self._start()

    def _start(self) -> None:
        encrypt = self._mode == ENCRYPT
        recipient = self._selected_recipient() if self._use_key() else None
        password = "" if recipient else self._password.text()
        if (
            encrypt
            and recipient is None
            and strength(password).score <= 1
            and not self._confirm_weak_password()
        ):
            return

        entries = self._current_entries()
        folder_mode = self._dest_combo.currentIndex() == CHOSEN_FOLDER and self._out_dir is not None
        items = []
        for index in self._runnable():
            entry = entries[index]
            entry.state, entry.fraction, entry.message, entry.outputs = PENDING, 0.0, "", []
            out_dir = self._out_dir / (entry.rel_dir or "") if folder_mode else entry.path.parent
            items.append(JobItem(index, entry.path, out_dir, entry.size))
            self._render_row(index)

        job = Job(
            mode=self._mode,
            fmt=by_id(self._format_combo.currentData()) if encrypt else None,
            password=password,
            items=items,
            trash_originals=self._trash_check.isChecked(),
            recipient=recipient.public if recipient else None,
            keyring=self._keyring,
        )
        self._run_counts = {DONE: 0, FAILED: 0, CANCELLED: 0}
        self._summary_text = ""
        self._progress.setValue(0)
        thread = CryptoThread(job, self)
        thread.item_started.connect(self._on_item_started)
        thread.item_progress.connect(self._on_item_progress)
        thread.overall_progress.connect(lambda f: self._progress.setValue(int(f * 1000)))
        thread.item_finished.connect(self._on_item_finished)
        thread.finished.connect(self._on_run_finished)
        self._thread = thread
        self._sync()
        thread.start()

    def _confirm_weak_password(self) -> bool:
        return confirm_weak_password(self, "the encrypted file")

    def _cancel(self) -> None:
        if self._thread is not None:
            self._thread.cancel()
            self._cancel_button.setEnabled(False)

    def _on_item_started(self, index: int) -> None:
        entry = self._current_entries()[index]
        entry.state, entry.fraction = WORKING, 0.0
        self._render_row(index)
        self._tree.scrollToItem(self._tree.topLevelItem(index))

    def _on_item_progress(self, index: int, fraction: float) -> None:
        entry = self._current_entries()[index]
        if entry.state == WORKING:
            entry.fraction = fraction
            self._render_row(index)

    def _on_item_finished(self, index: int, state: str, message: str, outputs: list) -> None:
        entry = self._current_entries()[index]
        entry.state, entry.message, entry.outputs = state, message, list(outputs)
        self._run_counts[state] = self._run_counts.get(state, 0) + 1
        self._render_row(index)

    def _on_run_finished(self) -> None:
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.deleteLater()
        self._cancel_button.setEnabled(True)

        done, failed, cancelled = (self._run_counts.get(k, 0) for k in (DONE, FAILED, CANCELLED))
        verb = "encrypted" if self._mode == ENCRYPT else "decrypted"
        parts = []
        if done:
            parts.append(f"{done} {'file' if done == 1 else 'files'} {verb}")
        if failed:
            parts.append(f"{failed} failed")
        if cancelled:
            parts.append(f"{cancelled} cancelled")
        self._summary_text = ", ".join(parts).capitalize() + "."
        if done:
            self._summary_text += " Double-click a file to show where it was saved."
        if not failed and not cancelled:
            self._password.clear()
            self._confirm.clear()
            self._show_button.setChecked(False)
        self._sync()

    # ------------------------------------------------------------------ window

    def _restore(self) -> None:
        saved = self._settings.value("format", DEFAULT_FORMAT.id, str)
        index = self._format_combo.findData(saved)
        self._format_combo.setCurrentIndex(index if index >= 0 else 0)
        self._lock_combo.blockSignals(True)
        self._lock_combo.setCurrentIndex(
            LOCK_KEY if self._settings.value("lock", LOCK_PASSWORD, int) == LOCK_KEY else LOCK_PASSWORD
        )
        self._lock_combo.blockSignals(False)
        geometry = self._settings.value("geometry")
        if geometry is not None:
            self.restoreGeometry(geometry)

    def closeEvent(self, event) -> None:
        if self._thread is not None:
            answer = QMessageBox.question(
                self,
                "Stop and quit?",
                "Files are still being processed. Stop and quit?\n"
                "The file in progress will be discarded; finished files are kept.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._thread.cancel()
            self._thread.wait()
        self._settings.setValue("geometry", self.saveGeometry())
        super().closeEvent(event)
