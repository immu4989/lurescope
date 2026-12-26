"""Only a fresh, two-wheel target may reach the reviewed pair probe."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from candidate_pair_fixture import argv, pair

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_candidate_pair.py"


def invoke(tmp_path, options, probe):
    args = argv(options)
    if probe:
        args.append("--probe-reviewed-pair")
    return subprocess.run(
        [sys.executable, "-B", "-I", "-S", str(SCRIPT), *args],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )


def assert_rejected(tmp_path, options, entry):
    for probe in (False, True):
        result = invoke(tmp_path, options, probe)
        assert not list(tmp_path.glob("*.executed"))
        assert result.returncode == 2, result
        assert result.stdout == ""
        assert result.stderr.strip() and len(result.stderr.splitlines()) == 1
        for detail in (str(tmp_path), entry.name, "private-", "Traceback"):
            assert detail not in result.stderr


@pytest.mark.parametrize(
    "name",
    ["foreign.py", "sitecustomize.py", "private-hook.pth", "bin", "share"],
)
def test_unexpected_root_file(tmp_path, name):
    options = pair(tmp_path)
    entry = Path(options["--installed-root"]) / name
    entry.write_text("import lurebench\n", encoding="utf-8")
    assert_rejected(tmp_path, options, entry)


@pytest.mark.parametrize(
    "name",
    [
        "foreign",
        "foreign-1.0.dist-info",
        "lurebench-9.8.7.dist-info",
        "lurescope-9.8.7.dist-info",
        "__pycache__",
        ".lock",
    ],
)
def test_unexpected_root_directory(tmp_path, name):
    options = pair(tmp_path)
    entry = Path(options["--installed-root"]) / name
    entry.mkdir()
    assert_rejected(tmp_path, options, entry)


@pytest.mark.parametrize(
    "name",
    [
        ".",
        "lurebench",
        "lurescope",
        "lurebench-*.dist-info",
        "lurescope-*.dist-info",
        "bin",
        "share",
        ".lock",
    ],
)
def test_even_allowed_names_cannot_be_symlinks(tmp_path, name):
    options = pair(tmp_path)
    target = Path(options["--installed-root"])
    entry = next(target.glob(name)) if "*" in name else target / name
    destination = tmp_path / "private-destination"
    if entry.exists():
        entry.rename(destination)
    elif name == ".lock":
        destination.touch()
    else:
        destination.mkdir()
    try:
        entry.symlink_to(destination, target_is_directory=destination.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert_rejected(tmp_path, options, entry)


@pytest.mark.parametrize("probe", [False, True])
def test_installer_lock_wrappers_and_shared_directory_are_permitted(tmp_path, probe):
    options = pair(tmp_path)
    target = Path(options["--installed-root"])
    (target / ".lock").touch(mode=0o600)
    (target / "bin").mkdir(mode=0o755)
    (target / "bin/lurescope").touch(mode=0o755)
    (target / "share/lurescope").mkdir(mode=0o755, parents=True)

    result = invoke(tmp_path, options, probe)
    assert result.returncode == 0, result
    assert not result.stderr
    report = json.loads(result.stdout)
    assert report["probe"] == ("supported" if probe else "not_requested")
    for package in ("lurebench", "lurescope"):
        assert report["installations"][package]["matches"] is True
        assert (tmp_path / f"{package}.executed").exists() is probe


@pytest.mark.parametrize("name", ["private-other", "lurescope"])
def test_shared_data_cannot_include_another_tree_or_regular_file(tmp_path, name):
    options = pair(tmp_path)
    entry = Path(options["--installed-root"]) / "share" / name
    entry.parent.mkdir()
    if name == "lurescope":
        entry.touch()
    else:
        entry.mkdir()
    assert_rejected(tmp_path, options, entry)
