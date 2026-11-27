"""Errors whose message is safe to show to the user as-is."""


class FileCryptError(Exception):
    """Base class: str(error) is a complete, user-facing sentence."""


class WrongPassword(FileCryptError):
    pass


class CorruptFile(FileCryptError):
    pass


class UnsupportedFormat(FileCryptError):
    pass


class Cancelled(FileCryptError):
    def __init__(self) -> None:
        super().__init__("Cancelled.")
