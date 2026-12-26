"""Offline replay and privacy checks for the synthetic Defender impact demo."""

import hashlib
import json
import os
import socket
import stat
from unittest.mock import Mock, call

import pytest

from lurescope import defender_impact, service
from lurescope.defender_ranges import project
from scripts import run_defender_impact_demo as demo


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("demo attempted network access or requested a non-bundled detector")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(service, "get_detector", forbidden)


def test_one_import_two_pinned_reports(tmp_path, monkeypatch, capsys):
    build = Mock(wraps=defender_impact.build_impact)
    monkeypatch.setattr(defender_impact, "build_impact", build)
    out = tmp_path / "private-demo"
    assert demo.main(["--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert not captured.err

    # Payment is added, agenda removed; the room booking stays unmatched and unreviewed.
    expected = {
        "pending": project([(False, True, None), (True, False, None), (None, False, None)]),
        "reviewed": project([(False, True, True), (True, False, False), (None, False, None)]),
    }
    assert captured.out == json.dumps(expected, sort_keys=True) + "\n"
    assert expected["pending"]["delta"]["fraud_referred"] == {"low": -2, "high": 1}
    assert expected["reviewed"]["delta"]["fraud_referred"] == {"low": 0, "high": 1}

    bundle = out / "bundle"
    assert json.loads((bundle / "summary.json").read_bytes())["detector"] == "tfidf-logreg"
    imported = (bundle / "defender-import.json").read_bytes()
    labels = (bundle / "analyst-labels.jsonl").read_bytes()
    assert [json.loads(line)["label"] for line in labels.splitlines()] == ["fraud", "benign"]
    pins = json.loads((out / "pins.json").read_bytes())
    assert pins == {
        "import_sha256": hashlib.sha256(imported).hexdigest(),
        "pending_labels_sha256": hashlib.sha256(b"").hexdigest(),
        "reviewed_labels_sha256": hashlib.sha256(labels).hexdigest(),
    }
    assert build.call_args_list == [
        call(bundle, expected_import_sha256=pins["import_sha256"],
             expected_labels_sha256=pins[f"{stage}_labels_sha256"])
        for stage in ("pending", "reviewed")
    ]
    assert not list(out.rglob("*.eml"))
    assert not list(out.rglob("*.csv"))
    if os.name == "posix":
        for path in [out, *out.rglob("*")]:
            assert not path.is_symlink()
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)


@pytest.mark.parametrize(
    "kind", ["missing", "existing", "link", "parent", "extra", "twice", "policy"]
)
def test_requires_new_private_output_only(tmp_path, monkeypatch, capsys, kind):
    existing = tmp_path / "private"
    existing.mkdir()
    out = existing / "new"
    args = ["--out", str(out)]
    if kind == "missing":
        args = []
    elif kind == "existing":
        args = ["--out", str(existing)]
    elif kind in ("link", "parent"):
        link = tmp_path / "linked"
        link.symlink_to(existing, target_is_directory=True)
        args = ["--out", str(link if kind == "link" else link / "new")]
    elif kind == "policy":
        monkeypatch.setenv("LURESCOPE_POLICY_PATH", str(existing / "deployment.json"))
    else:
        args.extend(["--out" if kind == "twice" else "--mailbox", str(existing / "other")])
    with pytest.raises(SystemExit) as exc:
        demo.main(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert not captured.out and str(tmp_path) not in captured.err
    assert not list(existing.iterdir())


def test_failed_review_withholds_partial_output_and_pins(tmp_path, monkeypatch, capsys):
    out = tmp_path / "private-demo"
    build = defender_impact.build_impact

    def fail_review(bundle, **pins):
        if (bundle / "analyst-labels.jsonl").stat().st_size:
            raise ValueError(str(bundle), pins["expected_import_sha256"])
        return build(bundle, **pins)

    monkeypatch.setattr(defender_impact, "build_impact", fail_review)
    with pytest.raises(SystemExit) as exc:
        demo.main(["--out", str(out)])
    assert exc.value.code == 2
    captured = capsys.readouterr()
    pin = hashlib.sha256((out / "bundle" / "defender-import.json").read_bytes()).hexdigest()
    assert not captured.out and str(out) not in captured.err and pin not in captured.err
    assert not (out / "pins.json").exists()
