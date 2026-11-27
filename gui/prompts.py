"""Small confirmation prompts shared by the window and the key manager."""

from __future__ import annotations

from PySide6.QtWidgets import QMessageBox, QWidget


def confirm_weak_password(parent: QWidget, protects: str) -> bool:
    """Ask before using an easily guessed password. `protects` finishes the sentence
    'Anyone who obtains ...'. Returns True if the user insists."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Warning)
    box.setWindowTitle("Weak password")
    box.setText("This password is easy to guess.")
    box.setInformativeText(
        f"Anyone who obtains {protects} can try passwords against it as fast as their "
        "hardware allows, so the password is the only protection. "
        "Use a longer one, or choose Generate."
    )
    use = box.addButton("Use Anyway", QMessageBox.ButtonRole.AcceptRole)
    back = box.addButton("Change Password", QMessageBox.ButtonRole.RejectRole)
    box.setDefaultButton(back)
    box.exec()
    return box.clickedButton() is use
