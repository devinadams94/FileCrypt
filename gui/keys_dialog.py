"""The key manager: create, import, export, back up and delete key pairs."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QFile, Qt
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import keys
from ..errors import FileCryptError
from . import theme
from .password import generate, strength
from .prompts import confirm_weak_password

_KEY_FILTER = "FileCrypt keys (*.fcpub *.fckey);;All files (*)"


def _file_stem(name: str) -> str:
    """A key's display name made safe to use as a file name."""
    stem = "".join(c if c.isalnum() or c in " -_." else "-" for c in name).strip(" .")
    return stem or "key"


class NewKeyDialog(QDialog):
    """Asks for a name, a kind and the password that will protect the private half."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("New Key Pair")
        self.setMinimumWidth(600)

        self._name = QLineEdit()
        self._name.setPlaceholderText("For example: Devin — laptop")
        self._kind = QComboBox()
        for kind in keys.KINDS:
            if kind.creatable:
                self._kind.addItem(f"{kind.label}  ·  {kind.algorithms}", kind.id)
        self._kind_note = QLabel(objectName="formatDetails")
        self._kind_note.setWordWrap(True)
        # Room for the longest description, so the dialog does not jump between kinds.
        self._kind_note.setMinimumHeight(3 * self._kind_note.fontMetrics().lineSpacing() + 4)
        self._kind_note.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._password = QLineEdit()
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._password.setPlaceholderText("Password")
        self._confirm = QLineEdit()
        self._confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._confirm.setPlaceholderText("Type it again")
        self._show = QPushButton("Show")
        self._show.setCheckable(True)
        self._show.toggled.connect(self._on_show)
        self._generate = QPushButton("Generate")
        self._generate.clicked.connect(self._on_generate)
        self._note = QLabel(objectName="muted")
        self._note.setWordWrap(True)

        password_row = QHBoxLayout()
        password_row.setSpacing(8)
        password_row.addWidget(self._password, 1)
        password_row.addWidget(self._show)
        password_row.addWidget(self._generate)

        kind_box = QVBoxLayout()
        kind_box.setSpacing(5)
        kind_box.addWidget(self._kind)
        kind_box.addWidget(self._kind_note)

        form = QFormLayout()
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(12)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.addRow(QLabel("Name", objectName="fieldLabel"), self._name)
        form.addRow(QLabel("Kind", objectName="fieldLabel"), kind_box)
        form.addRow(QLabel("Password", objectName="fieldLabel"), password_row)
        form.addRow(QLabel("", objectName="fieldLabel"), self._confirm)
        form.addRow(QLabel("", objectName="fieldLabel"), self._note)

        self._buttons = QDialogButtonBox()
        self._create = self._buttons.addButton("Create", QDialogButtonBox.ButtonRole.AcceptRole)
        self._create.setObjectName("primary")
        self._buttons.addButton(QDialogButtonBox.StandardButton.Cancel)
        self._buttons.accepted.connect(self._on_accept)
        self._buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(16)
        layout.addLayout(form)
        layout.addWidget(self._buttons)

        for edit in (self._name, self._password, self._confirm):
            edit.textChanged.connect(self._sync)
        self._kind.currentIndexChanged.connect(self._sync)
        self._sync()

    @property
    def name(self) -> str:
        return self._name.text().strip()

    @property
    def kind(self) -> keys.KeyKind:
        return next(k for k in keys.KINDS if k.id == self._kind.currentData())

    @property
    def password(self) -> str:
        return self._password.text()

    def _on_show(self, shown: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        self._password.setEchoMode(mode)
        self._confirm.setEchoMode(mode)
        self._show.setText("Hide" if shown else "Show")

    def _on_generate(self) -> None:
        password = generate()
        self._password.setText(password)
        self._confirm.setText(password)
        self._show.setChecked(True)

    def _sync(self) -> None:
        self._kind_note.setText(self.kind.summary)
        password, confirm = self._password.text(), self._confirm.text()
        if confirm and confirm != password:
            self._note.setText("The two passwords do not match.")
            self._note.setObjectName("error")
        elif password:
            result = strength(password)
            self._note.setText(
                f"{result.label}. This password protects the private key on disk; "
                "you will type it each time you decrypt."
            )
            self._note.setObjectName("muted")
        else:
            self._note.setText("The password protects the private key stored on this computer.")
            self._note.setObjectName("muted")
        self._note.style().unpolish(self._note)
        self._note.style().polish(self._note)
        self._create.setEnabled(bool(self.name) and bool(password) and password == confirm)

    def _on_accept(self) -> None:
        if strength(self.password).score <= 1 and not confirm_weak_password(
            self, "the private key file"
        ):
            return
        self.accept()


class KeysDialog(QDialog):
    def __init__(self, keyring: keys.Keyring, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._keyring = keyring
        self.setWindowTitle("Keys")
        self.resize(820, 440)

        intro = QLabel(
            "A key pair lets people encrypt files for you without sharing a password. "
            "Give others your public key; the private key stays here, sealed with its "
            "password. Back the pair up: without the private key, files locked to it "
            "cannot be opened by anyone.",
            objectName="muted",
        )
        intro.setWordWrap(True)

        self._tree = QTreeWidget()
        self._tree.setObjectName("keyList")
        self._tree.setHeaderLabels(["Name", "Kind", "Fingerprint", "Created", "You can"])
        self._tree.setRootIsDecorated(False)
        self._tree.setUniformRowHeights(True)
        self._tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        header = self._tree.header()
        header.setStretchLastSection(False)
        header.setSectionsMovable(False)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for column, width in ((1, 210), (2, 170), (3, 95), (4, 140)):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Fixed)
            header.resizeSection(column, width)
        self._tree.itemSelectionChanged.connect(self._sync)

        self._new_button = QPushButton("New Key Pair…")
        self._import_button = QPushButton("Import…")
        self._export_button = QPushButton("Export Public Key…")
        self._backup_button = QPushButton("Back Up Key Pair…")
        self._delete_button = QPushButton("Delete…")
        self._new_button.clicked.connect(self._new)
        self._import_button.clicked.connect(self._import)
        self._export_button.clicked.connect(self._export)
        self._backup_button.clicked.connect(self._backup)
        self._delete_button.clicked.connect(self._delete)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        actions.addWidget(self._new_button)
        actions.addWidget(self._import_button)
        actions.addStretch(1)
        actions.addWidget(self._export_button)
        actions.addWidget(self._backup_button)
        actions.addWidget(self._delete_button)

        self._status = QLabel(objectName="muted")
        self._status.setWordWrap(True)
        close = QPushButton("Done")
        close.setDefault(True)
        close.clicked.connect(self.accept)
        footer = QHBoxLayout()
        footer.addWidget(self._status, 1)
        footer.addWidget(close, 0, Qt.AlignmentFlag.AlignBottom)

        card = QFrame(objectName="card")
        frame = QVBoxLayout(card)
        frame.setContentsMargins(1, 1, 1, 1)
        frame.addWidget(self._tree)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 16)
        layout.setSpacing(14)
        layout.addWidget(intro)
        layout.addWidget(card, 1)
        layout.addLayout(actions)
        layout.addLayout(footer)
        self._refresh()

    # ------------------------------------------------------------------ list

    def _refresh(self, select: bytes | None = None) -> None:
        self._keyring.reload()
        self._entries = self._keyring.entries()
        self._tree.clear()
        muted = QColor(theme.current().muted)
        for entry in self._entries:
            public = entry.public
            item = QTreeWidgetItem(self._tree)
            item.setText(0, public.name)
            item.setText(1, public.kind.label)
            item.setToolTip(1, f"{public.kind.algorithms}\n{public.kind.summary}")
            item.setText(2, public.short_id)
            item.setToolTip(2, public.fingerprint.hex())
            item.setText(3, public.created)
            item.setText(4, "Encrypt and decrypt" if entry.has_private else "Encrypt only")
            item.setToolTip(
                4,
                "You hold the private key."
                if entry.has_private
                else "You only have the public key, so only its owner can decrypt.",
            )
            for column in (1, 2, 3, 4):
                item.setForeground(column, muted)
            if select is not None and public.fingerprint == select:
                self._tree.setCurrentItem(item)
        self._sync()

    def _selected(self) -> keys.KeyEntry | None:
        items = self._tree.selectedItems()
        return self._entries[self._tree.indexOfTopLevelItem(items[0])] if items else None

    def _sync(self) -> None:
        entry = self._selected()
        self._export_button.setEnabled(entry is not None)
        self._backup_button.setEnabled(entry is not None and entry.has_private)
        self._delete_button.setEnabled(entry is not None)
        if not self._entries and not self._status.text():
            self._status.setText("No keys yet. Create a key pair, or import someone's public key.")

    def _fail(self, title: str, error: Exception) -> None:
        text = str(error) if isinstance(error, FileCryptError) else f"{getattr(error, 'strerror', None) or error}."
        QMessageBox.warning(self, title, text)

    # ------------------------------------------------------------------ actions

    def _new(self) -> None:
        dialog = NewKeyDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            entry = self._keyring.create(dialog.name, dialog.kind, dialog.password)
        except (FileCryptError, OSError) as error:
            QGuiApplication.restoreOverrideCursor()
            self._fail("Could not create the key pair", error)
            return
        QGuiApplication.restoreOverrideCursor()
        self._status.setText(
            f"Created “{entry.public.name}”. Back it up now: if this computer is lost, "
            "so is every file locked to this key."
        )
        self._refresh(entry.public.fingerprint)

    def _import(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import Key", str(Path.home()), _KEY_FILTER)
        if not path:
            return
        try:
            entry = self._keyring.add(keys.load(Path(path)))
        except (FileCryptError, OSError) as error:
            self._fail("Could not import the key", error)
            return
        kind = "key pair" if entry.has_private else "public key"
        self._status.setText(
            f"Imported the {kind} “{entry.public.name}”. Check its fingerprint "
            f"({entry.public.short_id}) with its owner before relying on it."
        )
        self._refresh(entry.public.fingerprint)

    def _export(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        suggested = str(Path.home() / (_file_stem(entry.public.name) + keys.PUBLIC_SUFFIX))
        path, _ = QFileDialog.getSaveFileName(self, "Export Public Key", suggested, _KEY_FILTER)
        if not path:
            return
        try:
            Path(path).write_text(entry.public.dumps(), encoding="utf-8")
        except OSError as error:
            self._fail("Could not export the key", error)
            return
        self._status.setText(
            f"Exported the public key of “{entry.public.name}”. It is safe to share."
        )

    def _backup(self) -> None:
        entry = self._selected()
        if entry is None or entry.locked is None:
            return
        suggested = str(Path.home() / (_file_stem(entry.public.name) + keys.PRIVATE_SUFFIX))
        path, _ = QFileDialog.getSaveFileName(self, "Back Up Key Pair", suggested, _KEY_FILTER)
        if not path:
            return
        try:
            keys.write_private(Path(path), entry.locked.dumps())
        except OSError as error:
            self._fail("Could not back up the key pair", error)
            return
        self._status.setText(
            f"Backed up “{entry.public.name}”. The backup is sealed with the key's "
            "password; keep it somewhere other than this computer."
        )

    def _delete(self) -> None:
        entry = self._selected()
        if entry is None:
            return
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Warning)
        box.setWindowTitle("Delete key")
        box.setText(f"Delete “{entry.public.name}”?")
        box.setInformativeText(
            "Files locked to this key can never be opened without its private half. "
            "The key file will be moved to the Trash."
            if entry.has_private
            else "You will no longer be able to encrypt files for this person. "
            "The key file will be moved to the Trash."
        )
        remove = box.addButton("Move to Trash", QMessageBox.ButtonRole.DestructiveRole)
        cancel = box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(cancel)
        box.exec()
        if box.clickedButton() is not remove:
            return
        if not QFile.moveToTrash(str(entry.path)):
            QMessageBox.warning(self, "Delete key", "The key file could not be moved to the Trash.")
            return
        self._status.setText(f"Moved “{entry.public.name}” to the Trash.")
        self._refresh()
