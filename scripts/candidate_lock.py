"""Read the reviewed LureScope lock's LureBench wheel identity, entirely offline."""

import os
import re
import stat
import tomllib
from pathlib import Path

_MAX_BYTES = 4 * 1024 * 1024
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_WHEEL_DIR = re.compile(r"https://files\.pythonhosted\.org/packages(?:/[A-Za-z0-9_-]+)*")


def _read_lock(path: Path) -> dict:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= _MAX_BYTES:
        raise ValueError("invalid lock file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            raise ValueError("lock file changed")
        raw = stream.read(_MAX_BYTES + 1)
    if len(raw) != before.st_size:
        raise ValueError("lock file changed")
    return tomllib.loads(raw.decode("utf-8"))


def locked_producer(path: Path) -> dict[str, str]:
    """Require one unambiguous public-PyPI producer and one universal wheel."""
    try:
        packages = _read_lock(path).get("package")
    except (OSError, ValueError, OverflowError, RecursionError):
        raise ValueError("invalid lock file") from None
    if not isinstance(packages, list):
        raise ValueError("invalid lock package list")
    producer = None
    for package in packages:
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            raise ValueError("invalid lock package")
        name = package["name"]
        if name.lower() == "lurebench":
            if name != "lurebench" or producer is not None:
                raise ValueError("ambiguous locked producer")
            producer = package
    if producer is None or producer.get("source") != {"registry": "https://pypi.org/simple"}:
        raise ValueError("expected a public PyPI producer")

    version = producer.get("version")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("invalid producer version")
    wheels = producer.get("wheels")
    if not isinstance(wheels, list) or len(wheels) != 1 or not isinstance(wheels[0], dict):
        raise ValueError("expected one producer wheel")
    wheel = wheels[0]
    digest, url = wheel.get("hash"), wheel.get("url")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("invalid producer wheel digest")
    filename = f"lurebench-{version}-py3-none-any.whl"
    if not isinstance(url, str) or not url.endswith("/" + filename):
        raise ValueError("invalid producer wheel filename")
    if not _WHEEL_DIR.fullmatch(url.rpartition("/")[0]):
        raise ValueError("invalid producer wheel URL")
    return {"version": version, "filename": filename, "sha256": digest.removeprefix("sha256:")}
