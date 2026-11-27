"""Application entry point."""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from . import theme
from .main_window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("FileCrypt")
    app.setApplicationDisplayName("FileCrypt")
    app.setStyle("Fusion")
    theme.apply(app)

    window = MainWindow()

    def on_scheme_changed(*_args) -> None:
        theme.apply(app)
        window.refresh_theme()

    app.styleHints().colorSchemeChanged.connect(on_scheme_changed)

    # Files passed on the command line (or dropped on a launcher) are added straight away.
    paths = [Path(arg) for arg in app.arguments()[1:] if Path(arg).exists()]
    if paths:
        window.add_paths(paths)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
