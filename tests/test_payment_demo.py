"""Replay the documented synthetic delivery without depending on a second checkout."""

import json
import stat
from hashlib import sha256

import pytest

from scripts import run_payment_demo


@pytest.fixture
def demo_dir(tmp_path):
    private = tmp_path.resolve() / "private"
    private.mkdir(mode=0o700)
    return private / "demo"


def test_original_delivery_does_not_create_a_worklist(demo_dir):
    result = run_payment_demo.run(demo_dir)
    assert set(result) == {"manifest_sha256", "register_sha256", "cells_sha256",
                           "incomplete", "change"}
    assert {p.name for p in demo_dir.iterdir()} == {"cells.json", "register.json", "delivery"}


def test_synthetic_partial_review_reproduces_documented_handoff(demo_dir, capsys):
    assert run_payment_demo.main(["--out", str(demo_dir), "--followup"]) == 0
    out, err = capsys.readouterr()
    assert not err and str(demo_dir) not in out
    assert all(row["id"] not in out for row in run_payment_demo._PAYMENTS)
    result = json.loads(out)
    follow = result["followup"]
    for name, digest in {
        "register": result["register_sha256"], "review": result["review_list_sha256"],
        "after": result["after_register_sha256"], "changes": follow["changes_sha256"],
        "cells": follow["before_cells_sha256"], "after-cells": follow["after_cells_sha256"],
    }.items():
        path = demo_dir / f"{name}.json"
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert sha256(path.read_bytes()).hexdigest() == digest
    assert follow["before_cells_sha256"] == result["cells_sha256"]
    assert follow["changes_sha256"] == (
        "7c112175a6a5e8918deb9675d2f5c75bb0fa7f930593e2bc534b76239e2aada2"
    )
    assert follow["selected"] == follow["partial"] == 1
    assert follow["completed"] == follow["unchanged"] == 0
    assert follow["before"] == result["change"]["missed_fraud"]
    assert follow["after"] == {
        "payments": {"low": -2, "high": -1}, "usd_cents": {"low": 46800, "high": 47000},
    }
    assert follow["observed_reduction"] == follow["planned_reduction"] == {
        "payments": 2, "usd_cents": 800,
    }


def test_no_partial_receipt_on_failed_demo(demo_dir, capsys, monkeypatch):
    original = run_payment_demo._command

    def fail_followup(command, *args):
        if command == "payment-followup":
            raise ValueError("PRIVATE")
        return original(command, *args)

    monkeypatch.setattr(run_payment_demo, "_command", fail_followup)
    with pytest.raises(SystemExit) as caught:
        run_payment_demo.main(["--out", str(demo_dir), "--followup"])
    assert caught.value.code == 2
    out, err = capsys.readouterr()
    assert not out and err and "PRIVATE" not in err and str(demo_dir) not in err
