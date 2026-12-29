"""Offline public CLI contract for one preassigned synthetic pilot attempt."""

import json
import re
import shutil
import socket
import stat
from hashlib import sha256
from pathlib import Path

import pytest

from lurescope import cli, pilot_attempt

PLAN = Path("private-plan.json")
OUTPUT = Path("private-attempt.json")
BUNDLE = Path("private-pilot")
RECEIPT = BUNDLE / "operational-pilot-receipt.json"
MANIFEST = BUNDLE / "manifest.jsonl"
RAW = json.dumps({
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "0123456789abcdef" * 2,
    "slots": 3,
    "target_seconds": 60,
}, indent=2).encode() + b"\r\n"
PIN = sha256(RAW).hexdigest()
BASE = [str(PLAN), "--expected-sha256", PIN, "--slot", "3", "--out", str(OUTPUT)]
STOPPED = [*BASE, "--outcome", "stopped"]


@pytest.fixture(scope="module", autouse=True)
def offline():
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network access")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(socket.socket, "connect", forbidden)
        yield


@pytest.fixture(scope="module")
def pilot(tmp_path_factory):
    path = tmp_path_factory.mktemp("synthetic").resolve() / "pilot"
    assert cli.main(["pilot", "run", "--out", str(path)]) == 0
    return path


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    monkeypatch.chdir(tmp_path.resolve())
    PLAN.touch(mode=0o600)
    PLAN.write_bytes(RAW)


@pytest.fixture
def evidence(pilot, workspace):
    shutil.copytree(pilot, BUNDLE)
    return ["--bundle", str(BUNDLE), "--receipt-sha256", sha256(RECEIPT.read_bytes()).hexdigest()]


def _snapshot():
    files = {}
    for path in Path(".").rglob("*"):
        info = path.lstat()
        content = None
        if stat.S_ISREG(info.st_mode):
            content = (info.st_mtime_ns, sha256(path.read_bytes()).digest())
        elif stat.S_ISLNK(info.st_mode):
            content = path.readlink()
        files[path] = (info.st_ino, info.st_mode, info.st_nlink, content)
    return files


def _encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"


def _record(capsys, args, outcome, elapsed=None, manifest=None):
    before = _snapshot()
    assert cli.main(["pilot-attempt", *args]) == 0
    out, err = capsys.readouterr()
    assert not err
    after = _snapshot()
    _, mode, links, _ = after.pop(OUTPUT)
    assert after == before
    assert stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600 and links == 1
    raw = OUTPUT.read_bytes()
    assert raw == _encode({
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PIN,
        "slot": 3,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": manifest,
    }).encode()
    assert out == _encode({"attempt_sha256": sha256(raw).hexdigest(), "outcome": outcome})


def _failure(capsys, args):
    assert cli.main(["pilot-attempt", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    assert not re.search(r"[a-fA-F0-9]{32}", err)
    for marker in ("private-", str(Path.cwd()), "Traceback", "usage:", "attempt_sha256"):
        assert marker not in err


def _reject(capsys, args):
    before = _snapshot()
    _failure(capsys, args)
    assert _snapshot() == before


def test_verified_requires_real_receipt_and_binds_only_the_manifest(capsys, evidence):
    manifest = sha256(MANIFEST.read_bytes()).hexdigest()
    args = [*BASE, *evidence, "--elapsed-seconds=61"]
    _record(capsys, args, "verified", elapsed=61, manifest=manifest)
    _reject(capsys, args)  # No overwrite, even for the identical attempt.


@pytest.mark.parametrize(("outcome", "elapsed"), [
    ("setup_failed", None), ("run_failed", 1), ("verification_failed", 604800), ("stopped", None),
])
def test_reported_outcome_is_successfully_recorded_without_a_bundle(capsys, outcome, elapsed):
    args = [*BASE, "--outcome", outcome]
    if elapsed is not None:
        args.extend(["--elapsed-seconds", str(elapsed)])
    _record(capsys, args, outcome, elapsed)


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_is_public_only_when_requested_alone(capsys, flag):
    with pytest.raises(SystemExit) as exited:
        cli.main(["pilot-attempt", flag])
    assert exited.value.code == 0
    out, err = capsys.readouterr()
    assert not err and "pilot-attempt" in out
    assert all(option in out for option in ("--bundle", "--receipt-sha256", "--outcome"))
    _reject(capsys, [flag, *STOPPED])
    _reject(capsys, [*STOPPED, flag])


def _replace(args, value, replacement):
    updated = args.copy()
    updated[updated.index(value)] = str(replacement)
    return updated


@pytest.mark.parametrize("args", [
    [], BASE, STOPPED[1:], [*STOPPED, "private-extra"], [*STOPPED, "--private-flag"],
    [*BASE, "--outcome", "verified"], [*BASE, "--outcome", "missing"],
    [*BASE, "--outcome", "private-note"], [*STOPPED, "--receipt-sha256", PIN],
    [*BASE, "--bundle", "private-missing"], [*STOPPED, "--elapsed-seconds"],
    [*STOPPED, "--elapsed-seconds=1", "--elapsed-seconds", "2"],
    [*STOPPED, "--elapsed", "1"], _replace(STOPPED, "--out", "-o"),
])
def test_invalid_sources_and_arguments_are_redacted(capsys, args):
    _reject(capsys, args)


@pytest.mark.parametrize("flag", ["--expected-sha256", "--slot", "--out", "--outcome"])
def test_required_options_cannot_be_omitted_abbreviated_or_repeated(capsys, flag):
    index = STOPPED.index(flag)
    _reject(capsys, STOPPED[:index] + STOPPED[index + 2:])
    _reject(capsys, _replace(STOPPED, flag, flag[:-1]))
    _reject(capsys, [*STOPPED, f"{flag}={STOPPED[index + 1]}"])


@pytest.mark.parametrize("value", [
    "0", "-1", "+1", "01", "1.0", " 1", "１", "1\n", pytest.param("1" * 5000, id="overlong"),
])
def test_numbers_must_be_canonical_positive_ascii(capsys, value):
    _reject(capsys, _replace(STOPPED, "3", value))
    _reject(capsys, [*STOPPED, "--elapsed-seconds", value])


def test_slot_and_elapsed_must_be_in_range(capsys):
    _reject(capsys, _replace(STOPPED, "3", "4"))  # Valid globally, absent from this plan.
    _reject(capsys, [*STOPPED, "--elapsed-seconds=604801"])


@pytest.mark.parametrize("pin", [
    PIN.upper(), PIN[:-1], PIN + "\n", sha256(RAW.strip()).hexdigest(),
])
def test_plan_requires_exact_lowercase_byte_pin(capsys, pin):
    _reject(capsys, _replace(STOPPED, PIN, pin))


@pytest.mark.parametrize("raw", [
    pytest.param(RAW.ljust(4097), id="oversized"),
    pytest.param(b'{"private-field":', id="malformed"),
    pytest.param(b'{"slots":3,' + RAW[1:], id="duplicate-key"),
])
def test_even_pinned_plans_must_be_bounded_and_strict(capsys, raw):
    PLAN.write_bytes(raw)
    _reject(capsys, _replace(STOPPED, PIN, sha256(raw).hexdigest()))


def test_real_bundle_requires_unambiguous_source_and_exact_receipt_pin(capsys, evidence):
    args = [*BASE, *evidence]
    _reject(capsys, [*args, "--outcome", "stopped"])
    _reject(capsys, [*BASE, *evidence[:2]])
    _reject(capsys, [*BASE, *evidence[2:]])
    _reject(capsys, [*args, *evidence[:2]])
    _reject(capsys, [*args, *evidence[2:]])
    _reject(capsys, _replace(args, "--bundle", "--bund"))
    _reject(capsys, _replace(args, "--receipt-sha256", "--receipt"))
    _reject(capsys, _replace(args, evidence[-1], evidence[-1].upper()))
    RECEIPT.write_bytes(RECEIPT.read_bytes() + b" ")
    _reject(capsys, args)


def test_pinned_receipt_is_not_enough_if_a_different_artifact_changed(capsys, evidence):
    (BUNDLE / "shadow-report.md").write_bytes(b"private-note")
    _reject(capsys, [*BASE, *evidence])


@pytest.mark.parametrize("path", [PLAN, RECEIPT, MANIFEST])
def test_cli_rechecks_bindings_after_verification_before_publishing(
    capsys, evidence, monkeypatch, path,
):
    make_attempt = pilot_attempt.make_attempt
    changed = path.read_bytes() + b" "

    def change_after_verification(*args, **kwargs):
        attempt = make_attempt(*args, **kwargs)
        path.write_bytes(changed)
        return attempt

    monkeypatch.setattr(pilot_attempt, "make_attempt", change_after_verification)
    _failure(capsys, [*BASE, *evidence])
    assert path.read_bytes() == changed
    assert not OUTPUT.exists()


@pytest.mark.parametrize("problem", ["public", "read-only", "hardlink", "symlink", "missing"])
def test_plan_must_be_a_private_single_link_regular_file(capsys, problem):
    alias = Path("private-original.json")
    if problem == "public":
        PLAN.chmod(0o644)
    elif problem == "read-only":
        PLAN.chmod(0o400)
    elif problem == "hardlink":
        alias.hardlink_to(PLAN)
    else:
        PLAN.rename(alias)
        if problem == "symlink":
            PLAN.symlink_to(alias)
    _reject(capsys, STOPPED)


@pytest.mark.parametrize("path", [PLAN, OUTPUT])
def test_paths_require_private_parents_and_no_linked_ancestors(capsys, path):
    parent = Path("private-dir")
    parent.mkdir(mode=0o700)
    if path == PLAN:
        PLAN.rename(parent / PLAN)
    alias = Path("private-alias")
    alias.symlink_to(parent, target_is_directory=True)
    _reject(capsys, _replace(STOPPED, str(path), alias / path))
    _reject(capsys, _replace(STOPPED, str(path), parent / ".." / parent / path))
    parent.chmod(0o755)
    _reject(capsys, _replace(STOPPED, str(path), parent / path))


@pytest.mark.parametrize("name", ["private-other.txt", "private:file.json", "private-file.json/"])
def test_only_local_json_outputs(capsys, name):
    _reject(capsys, _replace(STOPPED, str(OUTPUT), name))


@pytest.mark.parametrize("problem", ["existing", "hardlink", "symlink", "dangling", "directory"])
def test_never_overwrite_or_follow_output_aliases(capsys, problem):
    if problem == "existing":
        OUTPUT.touch(mode=0o600)
        OUTPUT.write_bytes(b"private-original")
    elif problem == "hardlink":
        OUTPUT.hardlink_to(PLAN)
    elif problem == "directory":
        OUTPUT.mkdir(mode=0o700)
    else:
        OUTPUT.symlink_to(PLAN if problem == "symlink" else "private-missing.json")
    _reject(capsys, STOPPED)


def test_output_cannot_replace_inputs_or_add_files_to_a_pilot(capsys, evidence):
    args = [*BASE, *evidence]
    _reject(capsys, _replace(args, str(OUTPUT), PLAN.absolute()))
    _reject(capsys, _replace(args, str(OUTPUT), RECEIPT))
    _reject(capsys, _replace(args, str(OUTPUT), BUNDLE / OUTPUT))
    _reject(capsys, _replace(STOPPED, str(OUTPUT), BUNDLE / OUTPUT))


def test_private_receipt_and_unaliased_bundle_required(capsys, evidence):
    args = [*BASE, *evidence]
    alias = Path("private-alias")
    alias.symlink_to(BUNDLE, target_is_directory=True)
    _reject(capsys, _replace(args, str(BUNDLE), alias))
    _reject(capsys, _replace(args, str(BUNDLE), BUNDLE / ".." / BUNDLE))
    RECEIPT.chmod(0o644)
    _reject(capsys, args)


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt])
def test_failed_write_is_redacted_and_leaves_no_staging_file(capsys, monkeypatch, error):
    def fail(fd):
        raise error("private-write " + PIN)

    monkeypatch.setattr("lurescope.audit_io.os.fsync", fail)
    _reject(capsys, STOPPED)


def test_failed_readback_withholds_success_even_if_file_remains(capsys, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("private-readback " + PIN)

    monkeypatch.setattr("lurescope.audit_io.read_regular_file", fail)
    _failure(capsys, STOPPED)
    assert set(Path(".").iterdir()) == {PLAN, OUTPUT}
    assert stat.S_IMODE(OUTPUT.lstat().st_mode) == 0o600
