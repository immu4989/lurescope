"""Public reconciliation dispatch and private publication with synthetic deliveries only."""

import json
import re
import stat
from hashlib import sha256
from pathlib import Path

import pytest

from lurescope import cli

COMMAND = "reconcile-payments"
SOURCE = Path("private-delivery")
OUTPUT = Path("private-register.json")
A, B, C, D, E, F = (digit * 32 for digit in "abcdef")


def _raw(data):
    return json.dumps(data, indent=2).encode() + b"\r\n"


def _digest(raw):
    return sha256(raw).hexdigest()


def _delivery():
    frame = _raw({
        "schema": "lurescope-payment-frame-v1",
        "payments": [{"id": key, "usd_cents": cents} for key, cents in (
            (E, 173), (C, 47), (F, 317), (B, 23), (D, 89), (A, 11),
        )],
    })

    def decisions(policy, rows):
        return _raw({
            "schema": "lurescope-payment-decisions-v1", "frame_sha256": _digest(frame),
            "policy": policy, "decisions": [{"id": key, "decision": value} for key, value in rows],
        })

    files = {
        "frame.json": frame,
        "baseline.json": decisions("baseline", [
            (D, "not_referred"), (A, "referred"), (F, "unknown"), (C, "unknown"),
        ]),
        "candidate.json": decisions("candidate", [
            (B, "unknown"), (F, "not_referred"), (C, "referred"), (A, "not_referred"),
        ]),
        "labels.json": _raw({
            "schema": "lurescope-payment-labels-v1", "frame_sha256": _digest(frame),
            "labels": [{"id": F, "label": "fraud"}, {"id": D, "label": "unresolved"},
                       {"id": A, "label": "fraud"}, {"id": B, "label": "benign"}],
        }),
    }
    files["manifest.json"] = _raw({
        "schema": "lurescope-payment-delivery-v1", "payments": 6, "usd_cents": 660,
        **{f"{Path(name).stem}_sha256": _digest(raw) for name, raw in files.items()},
    })
    return files


FILES = _delivery()
PIN = _digest(FILES["manifest.json"])
PINS = ["--expected-sha256", PIN]
SAVE = ["--register-out", str(OUTPUT)]
ARGS = [str(SOURCE), *PINS, *SAVE]


def _payment(key, cents, baseline, candidate, label):
    return {"id": key, "usd_cents": cents, "baseline": baseline, "candidate": candidate,
            "label": label}


REGISTER = (json.dumps({
    "schema": "lurescope-payment-register-v1",
    "payments": [
        _payment(A, 11, "referred", "not_referred", "fraud"),
        _payment(B, 23, "unknown", "unknown", "benign"),
        _payment(C, 47, "unknown", "referred", "unresolved"),
        _payment(D, 89, "not_referred", "unknown", "unresolved"),
        _payment(E, 173, "unknown", "unknown", "unresolved"),
        _payment(F, 317, "unknown", "not_referred", "fraud"),
    ],
}, sort_keys=True, separators=(",", ":")) + "\n").encode()

# B, C and D each have overlapping gaps, E is absent from all sides, F has one explicit gap.
RECEIPT = {
    "schema": "lurescope-payment-reconciliation-v1",
    "register_sha256": _digest(REGISTER),
    "total": {"payments": 6, "usd_cents": 660},
    "incomplete": {"payments": 5, "usd_cents": 649},
    "baseline": {
        "missing": {"payments": 2, "usd_cents": 196},
        "explicit_unknown": {"payments": 2, "usd_cents": 364},
    },
    "candidate": {
        "missing": {"payments": 2, "usd_cents": 262},
        "explicit_unknown": {"payments": 1, "usd_cents": 23},
    },
    "labels": {
        "missing": {"payments": 2, "usd_cents": 220},
        "explicit_unresolved": {"payments": 1, "usd_cents": 89},
    },
}


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    SOURCE.mkdir(mode=0o700)
    for name, raw in FILES.items():
        path = SOURCE / name
        path.touch(mode=0o600)
        path.write_bytes(raw)


def _snapshot():
    files = {}
    for path in Path(".").rglob("*"):
        info = path.lstat()
        contents = None
        if stat.S_ISREG(info.st_mode):
            contents = _digest(path.read_bytes())
        elif stat.S_ISLNK(info.st_mode):
            contents = path.readlink()
        files[path] = (info.st_ino, info.st_mode, info.st_nlink, contents)
    return files


def _reject(capsys, args=ARGS):
    before = _snapshot()
    assert cli.main([COMMAND, *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}|\b(?:[0-6]|649|660)\b", err)
    for marker in ("private-", str(Path.cwd()), "Traceback", *FILES):
        assert marker not in err
    assert _snapshot() == before


def test_incomplete_delivery_exports_sorted_private_register_and_only_receipt(capsys):
    args = [
        str(SOURCE.absolute()), f"--expected-sha256={PIN}", f"--register-out={OUTPUT.absolute()}",
    ]
    before = _snapshot()
    assert cli.main([COMMAND, *args]) == 0
    out, err = capsys.readouterr()
    assert not err and json.loads(out) == RECEIPT
    assert OUTPUT.read_bytes() == REGISTER
    info = OUTPUT.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert info.st_nlink == 1
    assert _snapshot() == {**before, OUTPUT: (info.st_ino, info.st_mode, 1, _digest(REGISTER))}
    _reject(capsys, args)


def test_standalone_help(capsys):
    before = _snapshot()
    with pytest.raises(SystemExit) as exited:
        cli.main([COMMAND, "--help"])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "SOURCE" in out and "--expected-sha256" in out and "--register-out" in out
    assert _snapshot() == before


@pytest.mark.parametrize("args", [
    [], [str(SOURCE)], [*PINS, *SAVE], [str(SOURCE), *SAVE], [str(SOURCE), *PINS],
    [*ARGS, "private-extra"], [*ARGS, "--private-option"], [*ARGS, "--help"],
    ["--help", *ARGS], ["--help", "--help"], [*ARGS, "-h"],
    [str(SOURCE), "--expected-sha", PIN, *SAVE], [str(SOURCE), *PINS, "--register-o", str(OUTPUT)],
    [*ARGS, f"--expected-sha256={PIN}"], [*ARGS, "--register-out=private-other.json"],
    [str(SOURCE), *PINS, "--register-out="], [str(SOURCE), *SAVE, "--expected-sha256"],
    [str(SOURCE), "--expected-sha256", PIN.upper(), *SAVE],
    [str(SOURCE), "--expected-sha256", "private-pin", *SAVE],
    [str(SOURCE), "--expected-sha256", _digest(FILES["frame.json"]), *SAVE],
])
def test_invalid_arguments_or_wrong_authority_fail_privately(capsys, args):
    _reject(capsys, args)


@pytest.mark.parametrize("name", FILES)
def test_pin_chain_covers_exact_bytes(capsys, name):
    (SOURCE / name).write_bytes(FILES[name] + b" ")
    _reject(capsys)


@pytest.mark.parametrize("problem", ["missing", "extra", "extra-directory", "not-regular"])
def test_source_must_contain_exactly_five_regular_files(capsys, problem):
    if problem in {"missing", "not-regular"}:
        path = SOURCE / "labels.json"
        path.rename("private-moved.json")
        if problem == "not-regular":
            path.mkdir(mode=0o700)
    elif problem == "extra":
        (SOURCE / ".private-extra").touch(mode=0o600)
    else:
        (SOURCE / "private-extra").mkdir(mode=0o700)
    _reject(capsys)


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("problem", ["mode", "hardlink", "symlink"])
def test_each_input_must_be_private_and_single_link(capsys, name, problem):
    path = SOURCE / name
    other = Path("private-other.json")
    if problem == "mode":
        path.chmod(0o640)
    elif problem == "hardlink":
        other.hardlink_to(path)
    else:
        path.rename(other)
        path.symlink_to(other.absolute())
    _reject(capsys)


@pytest.mark.parametrize("mode", [0o400, 0o604, 0o700])
def test_requires_exact_file_mode(capsys, mode):
    (SOURCE / "manifest.json").chmod(mode)
    _reject(capsys)


@pytest.mark.parametrize("side", ["source", "output"])
@pytest.mark.parametrize("problem", ["permissions", "symlink", "ancestor", "traversal"])
def test_trusted_paths_on_both_sides(capsys, side, problem):
    parent = Path("private-parent")
    directory = parent / "private-nested"
    parent.mkdir(mode=0o700)
    if side == "source":
        SOURCE.rename(directory)
    else:
        directory.mkdir(mode=0o700)
    if problem == "permissions":
        directory.chmod(0o750)
    elif problem == "traversal":
        directory = parent / ".." / directory
    else:
        link = parent if problem == "ancestor" else directory
        target = link.rename("private-real")
        link.symlink_to(target.absolute(), target_is_directory=True)
    source = directory if side == "source" else SOURCE
    output = directory / OUTPUT if side == "output" else OUTPUT
    _reject(capsys, [str(source), *PINS, "--register-out", str(output)])


@pytest.mark.parametrize("output", [
    "private-register.txt", "private-register.JSON", "private-register.json/",
    "private-absent/private-register.json", str(SOURCE / OUTPUT), str(SOURCE / "frame.json"),
])
def test_register_must_be_new_json_outside_delivery(capsys, output):
    _reject(capsys, [str(SOURCE), *PINS, "--register-out", output])


@pytest.mark.parametrize("kind", ["file", "symlink", "dangling", "hardlink"])
def test_no_overwrite_or_following_output_links(capsys, kind):
    original = Path("private-original.json")
    if kind != "dangling":
        original.touch(mode=0o600)
        original.write_bytes(b"private-original")
    if kind == "file":
        original.rename(OUTPUT)
    elif kind == "hardlink":
        OUTPUT.hardlink_to(original)
    else:
        OUTPUT.symlink_to(original)
    _reject(capsys)
