"""Private payment-followup dispatch and publication, with synthetic evidence only."""

import json
import re
import stat
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope import cli, payment_followup, payment_followup_cli
from lurescope.payment_exposure import payment_exposure

COMMAND = "payment-followup"
BEFORE = Path("private-before.json")
LIST = Path("private-list.json")
AFTER = Path("private-after.json")
OUTPUT = Path("private-changes.json")
INPUTS = (BEFORE, LIST, AFTER)
PATHS = (*INPUTS, OUTPUT)
FLAGS = ("--before-sha256", "--list-sha256", "--after-sha256")
LIMITS = {BEFORE: 2 * 1024 * 1024, LIST: 512 * 1024, AFTER: 2 * 1024 * 1024}
CHANGES_LIMIT = 64 * 1024
A, B = "a" * 32, "b" * 32
OPEN = {"baseline": "unknown", "candidate": "unknown", "label": "unresolved"}
DONE = {"baseline": "referred", "candidate": "not_referred", "label": "fraud"}


def _encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


def _register(facts):
    return json.dumps({
        "schema": "lurescope-payment-register-v1",
        "payments": [{"id": B, "usd_cents": 41, **OPEN}, {"id": A, "usd_cents": 137, **facts}],
    }, indent=2).encode() + b"\r\n"


def _list(before):
    return _encode({
        "schema": "lurescope-payment-review-list-v1", "budget": 1,
        "register_sha256": _digest(before), "ids": [A],
    })


def _args(files):
    args = [str(path) for path in INPUTS]
    for path, flag in zip(INPUTS, FLAGS, strict=True):
        args.extend([flag, _digest(files[path])])
    return args


FILES = {BEFORE: _register(OPEN), LIST: _list(_register(OPEN)), AFTER: _register(DONE)}
ARGS = _args(FILES)
SAVE = ["--changes-out", str(OUTPUT)]
EXPORT = [*ARGS, *SAVE]
CHANGES = _encode({
    "schema": "lure-payment-changes-v1", "budget": 1,
    "changes": [
        {"before": OPEN, "after": DONE, "selected": True, "payments": 1, "usd_cents": 137},
        {"before": OPEN, "after": OPEN, "selected": False, "payments": 1, "usd_cents": 41},
    ],
})


def _receipt():
    report = {
        "schema": "lure-payment-followup-v1", "budget": 1, "total": 2, "selected": 1,
        "completed": 1, "partial": 0, "unchanged": 0,
        "planned_reduction": {"payments": 2, "usd_cents": 274},
        "observed_reduction": {"payments": 2, "usd_cents": 274},
        "changes_sha256": _digest(CHANGES),
    }
    for key, path in (("before", BEFORE), ("after", AFTER)):
        cells, exposure = payment_exposure(json.loads(FILES[path]))
        report[key] = exposure["change"]["missed_fraud"]
        report[f"{key}_cells_sha256"] = _digest(_encode(cells))
    return report


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    for path, raw in FILES.items():
        path.touch(mode=0o600)
        path.write_bytes(raw)


def _snapshot():
    result = {}
    for path in Path(".").rglob("*"):
        info = path.lstat()
        contents = None
        if stat.S_ISREG(info.st_mode):
            contents = _digest(path.read_bytes())
        elif stat.S_ISLNK(info.st_mode):
            contents = path.readlink()
        result[path] = (info.st_ino, info.st_mode, info.st_nlink, contents)
    return result


def _success(capsys, args):
    assert cli.main([COMMAND, *args]) == 0
    out, err = capsys.readouterr()
    assert not err
    for marker in (A, B, "private-", str(Path.cwd()), *map(_digest, FILES.values())):
        assert marker not in out
    return json.loads(out)


def _failure(capsys, args):
    assert cli.main([COMMAND, *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[0-9a-fA-F]{32}|\b(?:41|137|178|274)\b", err)
    for marker in ("private-", str(Path.cwd()), "Traceback", "usage:", "register_sha256"):
        assert marker not in err


def _reject(capsys, args):
    before = _snapshot()
    _failure(capsys, args)
    assert _snapshot() == before


def test_only_receipt_on_stdout_with_or_without_private_export(capsys):
    before = _snapshot()
    assert _success(capsys, ARGS) == _receipt()
    assert _snapshot() == before
    args = [str(path.absolute()) for path in INPUTS]
    args.extend(f"{flag}={_digest(FILES[path])}" for flag, path in zip(FLAGS, INPUTS, strict=True))
    args.append(f"--changes-out={OUTPUT.absolute()}")
    assert _success(capsys, args) == _receipt()
    assert OUTPUT.read_bytes() == CHANGES
    info = OUTPUT.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    assert _snapshot() == {**before, OUTPUT: (info.st_ino, info.st_mode, 1, _digest(CHANGES))}
    _reject(capsys, args)


def test_identical_register_bytes_require_distinct_files(capsys):
    AFTER.write_bytes(FILES[BEFORE])
    args = _args({**FILES, AFTER: FILES[BEFORE]})
    for alias in (str(BEFORE), str(BEFORE.absolute()), f"./{BEFORE}"):
        _reject(capsys, [*args[:2], alias, *args[3:], *SAVE])
    report = _success(capsys, [*args, *SAVE])
    assert report["unchanged"] == 1
    assert report["before_cells_sha256"] == report["after_cells_sha256"]
    assert report["changes_sha256"] == _digest(OUTPUT.read_bytes())


def test_consumes_payment_exposure_list_and_receipt_across_private_directories(capsys):
    for path in PATHS:
        directory = Path(path.stem)
        directory.mkdir(mode=0o700)
        if path in (BEFORE, AFTER):
            path.rename(directory / path)
    before, worklist, after, output = (str(Path(path.stem) / path) for path in PATHS)
    pin = _digest(FILES[BEFORE])
    assert cli.main([
        "payment-exposure", before, "--expected-sha256", pin, "--review-budget", "1",
        "--review-list-out", worklist,
    ]) == 0
    out, err = capsys.readouterr()
    assert not err
    args = [
        before, worklist, after, "--before-sha256", pin,
        "--list-sha256", json.loads(out)["review_list_sha256"],
        "--after-sha256", _digest(FILES[AFTER]), "--changes-out", output,
    ]
    assert _success(capsys, args) == _receipt()
    assert Path(output).read_bytes() == CHANGES


@pytest.fixture
def decoder(monkeypatch):
    decode = Mock(wraps=payment_followup_cli.strict_json_loads)
    monkeypatch.setattr(payment_followup_cli, "strict_json_loads", decode)
    return decode


@pytest.mark.parametrize("help_flag", ["-h", "--help"])
def test_only_standalone_help_is_public(capsys, help_flag):
    before = _snapshot()
    with pytest.raises(SystemExit) as exited:
        cli.main([COMMAND, help_flag])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and all(flag in out for flag in (*FLAGS, "--changes-out"))
    assert _snapshot() == before
    _reject(capsys, [help_flag, *EXPORT])
    _reject(capsys, [*EXPORT, help_flag])
    _reject(capsys, [help_flag, help_flag])


@pytest.mark.parametrize("args", [
    [], ARGS[:3], EXPORT[1:], [*EXPORT, "private-extra"], [*EXPORT, "--private-option"],
    [*ARGS, "--changes-out"], [*ARGS, "--changes-out="], [*ARGS, "--changes-o", str(OUTPUT)],
    [*EXPORT, "--changes-out=private-other.json"],
])
def test_invalid_arguments_are_private(capsys, decoder, args):
    _reject(capsys, args)
    decoder.assert_not_called()


@pytest.mark.parametrize("flag", FLAGS)
def test_each_pin_is_mandatory_exact_and_unambiguous(capsys, decoder, flag):
    index = EXPORT.index(flag)
    prefix, pin, suffix = EXPORT[:index], EXPORT[index + 1], EXPORT[index + 2:]
    _reject(capsys, [*prefix, *suffix])
    _reject(capsys, [*prefix, flag, *suffix])
    _reject(capsys, [*prefix, flag[:-1], pin, *suffix])
    _reject(capsys, [*EXPORT, f"{flag}={pin}"])
    for invalid in ("", "private-pin", pin.upper(), pin[:-1], pin + "\n", "0" * 64):
        _reject(capsys, [*prefix, f"{flag}={invalid}", *suffix])
    decoder.assert_not_called()


@pytest.mark.parametrize("path", INPUTS)
def test_all_three_exact_byte_pins_checked_before_decoding(capsys, decoder, path):
    path.write_bytes(FILES[path] + b" ")
    _reject(capsys, ARGS)
    _reject(capsys, EXPORT)
    decoder.assert_not_called()


def test_repinned_register_cannot_reuse_list_bound_to_different_bytes(capsys):
    raw = FILES[BEFORE] + b"\n"
    BEFORE.write_bytes(raw)
    _reject(capsys, [*_args({**FILES, BEFORE: raw}), *SAVE])


def _replace_input(path, raw):
    files = {**FILES, path: raw}
    path.write_bytes(raw)
    if path == BEFORE:
        files[LIST] = _list(raw)
        LIST.write_bytes(files[LIST])
    return [*_args(files), *SAVE]


@pytest.mark.parametrize("path", INPUTS)
@pytest.mark.parametrize("problem", ["empty", "invalid-utf8", "utf16", "duplicate", "syntax"])
def test_even_pinned_inputs_require_strict_json(capsys, path, problem):
    original = FILES[path]
    raw = {
        "empty": b"", "invalid-utf8": b"\xff", "utf16": original.decode().encode("utf-16"),
        "duplicate": b'{"schema":"private-duplicate",' + original[1:],
        "syntax": b'{"private-malformed":',
    }[problem]
    _reject(capsys, _replace_input(path, raw))


@pytest.mark.parametrize("path", INPUTS)
def test_limits_are_inclusive_and_checked_before_decode(capsys, path, decoder):
    raw = FILES[path].ljust(LIMITS[path])
    _reject(capsys, _replace_input(path, raw + b" "))
    decoder.assert_not_called()
    assert _success(capsys, _replace_input(path, raw)) == _receipt()
    assert OUTPUT.read_bytes() == CHANGES


def _with_path(path, name):
    args = EXPORT.copy()
    args[args.index(str(path))] = str(name)
    return args


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("name", [
    "private-file.JSON", "private-file.txt", "private-file.json/", "private:name.json",
    "private-\nname.json", r"\\private-host.json", "private-dir/../private-file.json",
])
def test_requires_local_json_paths(capsys, decoder, path, name):
    Path("private-dir").mkdir(mode=0o700)
    if path != OUTPUT:
        path.rename(name.rstrip("/"))
    _reject(capsys, _with_path(path, name))
    decoder.assert_not_called()


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("problem", ["permissions", "parent-link", "ancestor-link", "missing"])
def test_requires_trusted_directories_before_decoding(capsys, decoder, path, problem):
    parent = Path("private-parent")
    directory = parent / "private-nested"
    if problem != "missing":
        directory.mkdir(mode=0o700, parents=True)
        if path != OUTPUT:
            path.rename(directory / path)
        if problem == "permissions":
            directory.chmod(0o750)
        else:
            link = parent if problem == "ancestor-link" else directory
            target = link.rename("private-real")
            link.symlink_to(target.absolute(), target_is_directory=True)
    _reject(capsys, _with_path(path, directory / path))
    decoder.assert_not_called()


@pytest.mark.parametrize("path", INPUTS)
@pytest.mark.parametrize("mode", [0o400, 0o640, 0o604, 0o700])
def test_exact_input_permissions(capsys, decoder, path, mode):
    path.chmod(mode)
    _reject(capsys, EXPORT)
    decoder.assert_not_called()


@pytest.mark.parametrize("path", INPUTS)
@pytest.mark.parametrize("problem", ["missing", "directory", "hardlink", "symlink"])
def test_each_input_must_be_a_regular_single_link_file(capsys, decoder, path, problem):
    alias = Path("private-alias.json")
    if problem == "hardlink":
        alias.hardlink_to(path)
    else:
        path.rename(alias)
        if problem == "directory":
            path.mkdir(mode=0o700)
        elif problem == "symlink":
            path.symlink_to(alias)
    _reject(capsys, EXPORT)
    decoder.assert_not_called()


@pytest.mark.parametrize("path", [BEFORE, AFTER])
def test_list_cannot_alias_a_register_even_if_pins_match(capsys, decoder, path):
    args = _with_path(LIST, path.absolute())
    args[args.index("--list-sha256") + 1] = _digest(FILES[path])
    _reject(capsys, args)
    decoder.assert_not_called()


@pytest.mark.parametrize("path", INPUTS)
def test_output_cannot_replace_any_input(capsys, decoder, path):
    _reject(capsys, _with_path(OUTPUT, path.absolute()))
    decoder.assert_not_called()


@pytest.mark.parametrize("kind", ["file", "directory", "symlink", "dangling", "hardlink"])
def test_changes_require_a_new_destination(capsys, decoder, kind):
    original = Path("private-original.json")
    if kind == "directory":
        OUTPUT.mkdir(mode=0o700)
    elif kind == "dangling":
        OUTPUT.symlink_to(original)
    else:
        original.touch(mode=0o600)
        original.write_bytes(b"private-original")
        if kind == "file":
            original.rename(OUTPUT)
        elif kind == "hardlink":
            OUTPUT.hardlink_to(original)
        else:
            OUTPUT.symlink_to(original)
    _reject(capsys, EXPORT)
    decoder.assert_not_called()


def _race(capsys, monkeypatch, args, mutate):
    analyze = payment_followup.payment_followup
    after_mutation = None

    def change_after_analysis(*args, **kwargs):
        nonlocal after_mutation
        result = analyze(*args, **kwargs)
        mutate()
        after_mutation = _snapshot()
        return result

    monkeypatch.setattr(payment_followup, "payment_followup", change_after_analysis)
    _failure(capsys, args)
    assert after_mutation is not None and _snapshot() == after_mutation


@pytest.mark.parametrize("path", INPUTS)
@pytest.mark.parametrize("args", [ARGS, EXPORT], ids=["receipt-only", "export"])
def test_rereads_every_input_even_without_export(capsys, monkeypatch, path, args):
    # Same length and same parsed object; only the approved bytes changed.
    def mutate():
        path.write_bytes(FILES[path][:-1] + b" ")

    _race(capsys, monkeypatch, args, mutate)


@pytest.mark.parametrize("path", INPUTS)
@pytest.mark.parametrize("problem", ["mode", "hardlink", "symlink", "missing"])
def test_input_privacy_rechecked_after_analysis(capsys, monkeypatch, path, problem):
    def mutate():
        alias = Path("private-moved.json")
        if problem == "mode":
            path.chmod(0o400)
        elif problem == "hardlink":
            alias.hardlink_to(path)
        else:
            path.rename(alias)
            if problem == "symlink":
                path.symlink_to(alias)

    _race(capsys, monkeypatch, EXPORT, mutate)


@pytest.mark.parametrize("path", PATHS)
@pytest.mark.parametrize("problem", ["permissions", "ancestor"])
def test_rechecks_every_directory_after_analysis(capsys, monkeypatch, path, problem):
    parent = Path("private-parent")
    directory = parent / "private-nested"
    directory.mkdir(mode=0o700, parents=True)
    if path != OUTPUT:
        path.rename(directory / path)

    def mutate():
        if problem == "permissions":
            directory.chmod(0o750)
        else:
            parent.rename("private-moved")
            parent.symlink_to("private-moved", target_is_directory=True)

    _race(capsys, monkeypatch, _with_path(path, directory / path), mutate)


def test_existing_output_rechecked_before_publication(capsys, monkeypatch):
    publish = Mock()
    monkeypatch.setattr(payment_followup_cli, "_publish", publish)
    _race(capsys, monkeypatch, EXPORT, lambda: OUTPUT.write_bytes(b"private-original"))
    publish.assert_not_called()


def test_competing_writer_after_recheck_is_never_overwritten(capsys, monkeypatch):
    publish = payment_followup_cli._publish

    def competing_writer(path, raw, **kwargs):
        path.write_bytes(b"private-original")
        publish(path, raw, **kwargs)

    monkeypatch.setattr(payment_followup_cli, "_publish", competing_writer)
    _failure(capsys, EXPORT)
    assert OUTPUT.read_bytes() == b"private-original"
    assert set(Path(".").iterdir()) == set(PATHS)


@pytest.mark.parametrize(("schema", "limit"), [
    ("lure-payment-changes-v1", CHANGES_LIMIT),
    ("lure-payment-followup-v1", 16 * 1024),
])
def test_rejects_oversize_before_any_publication(capsys, monkeypatch, schema, limit):
    def oversize(data):
        raw = _encode(data)
        return raw.ljust(limit + 1) if data["schema"] == schema else raw

    publish = Mock()
    monkeypatch.setattr(payment_followup_cli, "_encode", oversize)
    monkeypatch.setattr(payment_followup_cli, "_publish", publish)
    _reject(capsys, ARGS)
    _reject(capsys, EXPORT)
    publish.assert_not_called()


def test_changes_limit_inclusive_and_digest_covers_exact_encoding(capsys, monkeypatch):
    payload = CHANGES[:-1].ljust(CHANGES_LIMIT - 1) + b"\n"

    def encode(data):
        return payload if data["schema"] == "lure-payment-changes-v1" else _encode(data)

    monkeypatch.setattr(payment_followup_cli, "_encode", encode)
    expected = {**_receipt(), "changes_sha256": _digest(payload)}
    assert _success(capsys, ARGS) == expected
    assert _success(capsys, EXPORT) == expected
    assert OUTPUT.read_bytes() == payload


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_failed_write_leaves_no_staging_or_output_file(capsys, monkeypatch, error):
    fail = Mock(side_effect=error("private-write " + A))
    monkeypatch.setattr("lurescope.audit_io.os.fsync", fail)
    _reject(capsys, EXPORT)
    fail.assert_called_once()


@pytest.mark.parametrize("problem", ["error", "mismatch"])
def test_failed_readback_withholds_receipt_and_preserves_export(capsys, monkeypatch, problem):
    read = Mock(return_value=CHANGES + b" ")
    if problem == "error":
        read.side_effect = OSError("private-read " + _digest(FILES[LIST]))
    monkeypatch.setattr("lurescope.audit_io.read_regular_file", read)
    _failure(capsys, EXPORT)
    read.assert_called_once()
    assert read.call_args.kwargs["maximum"] == CHANGES_LIMIT
    assert read.call_args.kwargs["private"] is True
    assert OUTPUT.read_bytes() == CHANGES
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
    assert set(Path(".").iterdir()) == set(PATHS)


@pytest.mark.parametrize("problem", ["mode", "hardlink"])
def test_output_privacy_rechecked_before_printing_receipt(capsys, monkeypatch, problem):
    publish = payment_followup_cli._publish

    def compromised_output(path, raw, **kwargs):
        publish(path, raw, **kwargs)
        if problem == "mode":
            path.chmod(0o400)
        else:
            Path("private-alias.json").hardlink_to(path)

    monkeypatch.setattr(payment_followup_cli, "_publish", compromised_output)
    _failure(capsys, EXPORT)
    assert OUTPUT.read_bytes() == CHANGES
