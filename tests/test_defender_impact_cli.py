"""Private, read-only CLI for a synthetic Defender pilot."""

import hashlib
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from lurescope.cli import main

IMPORT, LABELS = "--expected-import-sha256", "--expected-labels-sha256"
IMPORT_PIN, LABELS_PIN = "a" * 64, "b" * 64
BUNDLE = "private-tenant"
PINS = [IMPORT, IMPORT_PIN, LABELS, LABELS_PIN]


@pytest.fixture
def builder(monkeypatch):
    build = Mock()
    monkeypatch.setattr("lurescope.defender_impact.build_impact", build)
    return build


def _reject(capsys, *args):
    assert main(["defender", "impact", *args]) == 2
    out, err = capsys.readouterr()
    assert not out and err.strip()
    for secret in ("private-", "Traceback", *args):
        if secret and not secret.startswith("--"):
            assert secret not in err


@pytest.mark.parametrize("flag,pin,other", [
    (IMPORT, IMPORT_PIN, [LABELS, LABELS_PIN]),
    (LABELS, LABELS_PIN, [IMPORT, IMPORT_PIN]),
])
def test_requires_each_full_pin_exactly_once(flag, pin, other, builder, capsys):
    _reject(capsys, BUNDLE, *other)
    _reject(capsys, BUNDLE, *other, flag)
    _reject(capsys, BUNDLE, *PINS, f"{flag}={pin}")
    _reject(capsys, BUNDLE, *other, flag[:-1], pin)
    for invalid in ("private-pin", pin.upper(), pin[:-1], pin + "0", pin + "\n", "g" * 64):
        _reject(capsys, BUNDLE, *other, flag, invalid)
    builder.assert_not_called()


@pytest.mark.parametrize("args", [
    PINS, ["", *PINS], ["private-\x00path", *PINS], [BUNDLE, *PINS, "private-extra"],
    [BUNDLE, *PINS, "--private-option"], [BUNDLE, *PINS, "--out", "private-output"],
    [BUNDLE, *PINS, "--hel"],
])
def test_invalid_paths_and_extra_arguments_never_reach_builder(args, builder, capsys):
    _reject(capsys, *args)
    builder.assert_not_called()


@pytest.mark.parametrize("error", [OSError, ValueError, RuntimeError, KeyboardInterrupt])
def test_builder_errors_never_echo_private_data(error, builder, capsys):
    builder.side_effect = error(f"private-evidence {BUNDLE} {IMPORT_PIN} {LABELS_PIN}")
    _reject(capsys, BUNDLE, *PINS)
    builder.assert_called_once_with(
        Path(BUNDLE), expected_import_sha256=IMPORT_PIN, expected_labels_sha256=LABELS_PIN,
    )


def test_impact_help_and_command_discovery(capsys):
    assert main(["commands", "--find", "defender impact", "--json"]) == 0
    assert [row["name"] for row in json.loads(capsys.readouterr().out)["commands"]] == ["defender"]
    with pytest.raises(SystemExit) as help_exit:
        main(["defender", "impact", "--help"])
    assert help_exit.value.code == 0
    out, err = capsys.readouterr()
    assert not err
    assert all(term in out for term in ("BUNDLE", IMPORT, LABELS, "JSON"))


def test_pinned_impact_prints_only_ranges_without_writes(tmp_path, monkeypatch, capsys):
    from test_defender import _fixture
    from test_unrouted_io import _snapshot

    # Use real pairing but force processing failures before any detector can run.
    export, messages = _fixture(tmp_path)
    bundle = tmp_path / BUNDLE
    fail = Mock(side_effect=ValueError("private-failure"))
    monkeypatch.setattr("lurescope.inbox.create_email_proof", fail)
    assert main(["defender", "import", str(export), str(messages), "--out", str(bundle)]) == 1
    assert fail.call_count == 3
    assert "paired 2/3 messages" in capsys.readouterr().out
    assert main(["defender", "report", str(bundle)]) == 0
    assert "refreshed paired report" in capsys.readouterr().out

    (bundle / "defender-report.json").write_text("private-stale-report")
    import_pin = hashlib.sha256((bundle / "defender-import.json").read_bytes()).hexdigest()
    labels_pin = hashlib.sha256(b"").hexdigest()
    before = _snapshot(tmp_path)
    assert main(["defender", "impact", str(bundle), IMPORT, import_pin, LABELS, labels_pin]) == 0
    out, err = capsys.readouterr()
    assert not err
    assert json.loads(out) == {
        "schema": "lurescope-defender-impact-v1",
        "scope": "all_unique_imported_messages",
        "baseline": "defender_attention_v1",
        "candidate": "lurescope_high_or_review",
        "cohort": {"total": 3, "unmatched": 1, "failed": 3, "unresolved": 3, "fully_observed": 0},
        "delta": {
            name: {"low": -2, "high": 2}
            for name in ("referrals", "fraud_referred", "legitimate_referred", "missed_fraud")
        },
        "changed": {"low": 0, "high": 3},
    }
    assert _snapshot(tmp_path) == before
    _reject(capsys, str(bundle), IMPORT, IMPORT_PIN, LABELS, labels_pin)
    _reject(capsys, str(bundle), IMPORT, import_pin, LABELS, LABELS_PIN)
    _reject(capsys, str(tmp_path / "private-missing"), *PINS)
    assert _snapshot(tmp_path) == before
    assert fail.call_count == 3
