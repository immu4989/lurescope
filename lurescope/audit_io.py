"""Common standard-library encoding and no-overwrite publication for offline audits."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from .local_io import read_regular_file

_MAX_ARTIFACT = 128 * 1024


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _encode(data: dict) -> bytes:
    text = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return (text + "\n").encode()


def _pin(value: str) -> None:
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("expected an independently retained lowercase SHA-256")


def _publish(path: Path, raw: bytes, *, maximum: int = _MAX_ARTIFACT,
             allow_empty: bool = False) -> None:
    """Link an already complete private file into place without replacement."""
    if not hasattr(os, "fchmod") or path.parent.is_symlink() or len(raw) > maximum:
        raise ValueError("unsafe audit output")
    with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
        os.fchmod(staged.fileno(), 0o600)
        if staged.write(raw) != len(raw):
            raise OSError("short audit write")
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)
    if read_regular_file(path, maximum=maximum, private=True, allow_empty=allow_empty) != raw:
        raise ValueError("audit output changed during publication")
