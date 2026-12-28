"""Private POSIX file boundaries for payment workflows, under trusted parents."""

import stat
from pathlib import Path


def check_directory(path: Path) -> None:
    """Reject links on every component. Require 0700 on the immediate parent."""
    path = path.absolute()
    for parent in reversed(path.parents):
        mode = parent.lstat().st_mode
        if not stat.S_ISDIR(mode) or (parent == path.parent and stat.S_IMODE(mode) != 0o700):
            raise ValueError("expected a trusted private directory")


def check_private_file(path: Path) -> None:
    check_directory(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("expected a private, single-link file")
