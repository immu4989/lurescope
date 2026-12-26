"""Black-box argument, interpreter and diagnostic boundaries for the pair reviewer."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_candidate_pair.py"
FLAGS = ("-B", "-I", "-S")
REQUIRED = (
    "--bench-root",
    "--scope-root",
    "--bench-wheel",
    "--scope-wheel",
    "--bench-sha256",
    "--scope-sha256",
    "--installed-root",
)
PROBE = "--probe-reviewed-pair"


@pytest.fixture
def options(tmp_path):
    # A wrong but well-formed pin reaches inspection (exit 1) before ZIP decoding.
    target = tmp_path / "private-target"
    target.mkdir()
    args = {"--installed-root": str(target)}
    for role in ("bench", "scope"):
        package = "lure" + role
        root = tmp_path / f"private-{role}"
        root.mkdir()
        (root / "pyproject.toml").write_text(
            f'[project]\nname = "{package}"\nversion = "1.2.3"\n', encoding="utf-8"
        )
        (target / package).mkdir()
        (target / f"{package}-1.2.3.dist-info").mkdir()
        wheel = tmp_path / f"{package}-1.2.3-py3-none-any.whl"
        wheel.write_bytes(b"private-not-a-zip")
        args[f"--{role}-root"] = str(root)
        args[f"--{role}-wheel"] = str(wheel)
        args[f"--{role}-sha256"] = "a" * 64
    (Path(args["--scope-root"]) / "uv.lock").write_text(
        '[[package]]\nname = "lurebench"\nversion = "1.2.3"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        'wheels = [{ url = "https://files.pythonhosted.org/packages/'
        'lurebench-1.2.3-py3-none-any.whl", hash = "sha256:' + "b" * 64 + '" }]\n',
        encoding="utf-8",
    )
    return args


def invoke(tmp_path, options, *extra, flags=FLAGS):
    argv = [arg for pair in options.items() for arg in pair]
    python = [sys.executable, *flags]
    result = subprocess.run(
        [*python, str(SCRIPT), *argv, *extra],
        cwd=tmp_path,
        env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert str(tmp_path) not in result.stderr
    return result


def rejected(result):
    assert result.returncode == 2
    assert result.stdout == ""
    error = result.stderr
    assert 0 < len(error.strip()) <= 1024
    assert len(error.splitlines()) == 1
    for detail in (
        "private-",
        ".whl",
        "a" * 64,
        str(SCRIPT.parent),
        "usage:",
        "Traceback",
        "ValueError",
        "FileNotFoundError",
        "Errno",
        "BadZipFile",
        "not a zip file",
    ):
        assert detail not in error
    assert not error.lstrip().startswith(("{", "["))


def test_valid_invocation_reaches_pin_check(tmp_path, options):
    result = invoke(tmp_path, options, PROBE)
    assert result.returncode == 1
    assert not result.stderr
    report = json.loads(result.stdout)
    assert report["probe"] == "blocked"
    for package in ("lurebench", "lurescope"):
        assert report["installations"][package]["status"] == "wheel_pin_mismatch"


@pytest.mark.parametrize("missing", FLAGS)
def test_each_interpreter_flag_is_required(tmp_path, options, missing):
    flags = tuple(flag for flag in FLAGS if flag != missing)
    rejected(invoke(tmp_path, options, flags=flags))


def test_external_bytecode_cache_is_not_reviewed(tmp_path, options):
    flags = (*FLAGS, "-X", f"pycache_prefix={tmp_path / 'cache'}")
    rejected(invoke(tmp_path, options, PROBE, flags=flags))


@pytest.mark.parametrize("option", REQUIRED)
def test_required_exactly_once_and_in_full(tmp_path, options, option):
    rejected(invoke(tmp_path, options, option, options[option]))
    value = options.pop(option)
    rejected(invoke(tmp_path, options))
    rejected(invoke(tmp_path, options, option[:-1], value))
    rejected(invoke(tmp_path, options, option, value, f"{option}={value}"))


@pytest.mark.parametrize(
    "extra",
    [
        (PROBE, PROBE),
        ("--probe-reviewed",),
        (f"{PROBE}=private-value",),
        ("--private-unknown",),
        ("private-positional",),
    ],
)
def test_extra_arguments_are_private(tmp_path, options, extra):
    rejected(invoke(tmp_path, options, *extra))


@pytest.mark.parametrize("option", ["--bench-sha256", "--scope-sha256"])
@pytest.mark.parametrize(
    "pin",
    [
        "A" * 64,
        "g" * 64,
        "a" * 63,
        "a" * 65,
        "a" * 64 + "\n",
        pytest.param("private-" + "x" * 8192, id="oversized"),
    ],
)
def test_malformed_pin_is_not_an_inspected_mismatch(tmp_path, options, option, pin):
    options[option] = pin
    result = invoke(tmp_path, options)
    rejected(result)
    assert pin.strip() not in result.stderr


def test_missing_value_and_missing_path_do_not_disclose_inputs(tmp_path, options):
    del options["--bench-wheel"]
    rejected(invoke(tmp_path, options, "--bench-wheel"))
    missing = tmp_path / "private-missing" / "lurebench-1.2.3-py3-none-any.whl"
    rejected(invoke(tmp_path, options, "--bench-wheel", str(missing)))


def test_archive_error_is_private(tmp_path, options):
    wheel = Path(options["--bench-wheel"])
    options["--bench-sha256"] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    rejected(invoke(tmp_path, options))
