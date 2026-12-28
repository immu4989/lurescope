"""Reconcile synthetic deliveries and replay the pinned register and anonymous cells."""

import json
import random
from hashlib import sha256

import pytest

from lurescope import cli
from lurescope.payment_reconcile import reconcile_payments

DECISIONS = ("referred", "not_referred", "unknown")
LABELS = ("fraud", "benign", "unresolved")
MAX_CENTS = 100_000_000_000


def _encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return sha256(raw).hexdigest()


def _row(i, cents, baseline, candidate, label):
    return {
        "id": f"{i:032x}", "usd_cents": cents,
        "baseline": baseline, "candidate": candidate, "label": label,
    }


def _amount(rows):
    return {"payments": len(rows), "usd_cents": sum(row["usd_cents"] for row in rows)}


def _delivery(rows, rng):
    # Split the original payments into independently ordered files. None means
    # no record at all; explicit unknown/unresolved records stay in the file.
    frame = [{"id": r["id"], "usd_cents": r["usd_cents"]} for r in rows]
    rng.shuffle(frame)
    files = {"frame.json": json.dumps({
        "schema": "lurescope-payment-frame-v1", "payments": frame,
    }).encode()}
    frame_pin = _digest(files["frame.json"])
    for policy in ("baseline", "candidate"):
        decisions = [{"id": r["id"], "decision": r[policy]} for r in rows if r[policy] is not None]
        rng.shuffle(decisions)
        files[f"{policy}.json"] = json.dumps({
            "schema": "lurescope-payment-decisions-v1", "frame_sha256": frame_pin,
            "policy": policy, "decisions": decisions,
        }).encode()
    labels = [{"id": r["id"], "label": r["label"]} for r in rows if r["label"] is not None]
    rng.shuffle(labels)
    files["labels.json"] = json.dumps({
        "schema": "lurescope-payment-labels-v1", "frame_sha256": frame_pin, "labels": labels,
    }).encode()
    manifest = {
        "schema": "lurescope-payment-delivery-v1", **_amount(rows),
        **{name.removesuffix(".json") + "_sha256": _digest(raw) for name, raw in files.items()},
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode()
    return files


def _reference(rows):
    # Score the original payments directly, without joining the files. Each
    # payment enters incomplete at most once, even if all three sides are absent.
    payments = [
        {
            **r, "baseline": r["baseline"] or "unknown", "candidate": r["candidate"] or "unknown",
            "label": r["label"] or "unresolved",
        }
        for r in sorted(rows, key=lambda row: row["id"])
    ]
    register = {"schema": "lurescope-payment-register-v1", "payments": payments}
    incomplete = [
        r for r in payments
        if "unknown" in (r["baseline"], r["candidate"]) or r["label"] == "unresolved"
    ]

    def coverage(field, explicit):
        return {
            "missing": _amount([r for r in rows if r[field] is None]),
            f"explicit_{explicit}": _amount([r for r in rows if r[field] == explicit]),
        }

    return register, {
        "schema": "lurescope-payment-reconciliation-v1",
        "register_sha256": _digest(_encode(register)),
        "total": _amount(rows),
        "incomplete": _amount(incomplete),
        "baseline": coverage("baseline", "unknown"),
        "candidate": coverage("candidate", "unknown"),
        "labels": coverage("label", "unresolved"),
    }


def test_seeded_missingness_survives_independent_reordering():
    rng = random.Random(87129)
    decisions = (*DECISIONS, None)
    labels = (*LABELS, None)
    for size in range(1, 49):
        rows = [
            _row(rng.getrandbits(128), rng.choice((1, MAX_CENTS, rng.randint(2, MAX_CENTS - 1))),
                 rng.choice(decisions), rng.choice(decisions), rng.choice(labels))
            for _ in range(size - 1)
        ]
        rows.append(_row(0, 17, None, None, None))
        register, receipt = _reference(rows)
        for _ in range(2):
            files = _delivery(rows, rng)
            actual, summary = reconcile_payments(files, _digest(files["manifest.json"]))
            assert _encode(actual) == _encode(register)
            assert _encode(summary) == _encode(receipt)


@pytest.mark.parametrize("side", ["baseline", "candidate", "labels"])
def test_repinned_side_cannot_reference_another_frame_order(side):
    rows = [_row(i, i + 1, "referred", "not_referred", "unresolved") for i in range(8)]
    first = _delivery(rows, random.Random(1))
    second = _delivery(rows, random.Random(2))
    assert first["frame.json"] != second["frame.json"]
    # Even an approved manifest and matching totals cannot rebind the old side.
    name = f"{side}.json"
    second[name] = first[name]
    manifest = json.loads(second["manifest.json"])
    manifest[f"{side}_sha256"] = _digest(second[name])
    second["manifest.json"] = _encode(manifest)
    with pytest.raises(ValueError):
        reconcile_payments(second, _digest(second["manifest.json"]))


def test_maximum_frame_and_all_three_full_sides():
    rng = random.Random(9244)
    rows = [
        _row(i, MAX_CENTS, rng.choice(DECISIONS), rng.choice(DECISIONS), rng.choice(LABELS))
        for i in range(10_000)
    ]
    files = _delivery(rows, rng)
    register, receipt = reconcile_payments(files, _digest(files["manifest.json"]))
    assert (register, receipt) == _reference(rows)
    assert receipt["total"] == {"payments": 10_000, "usd_cents": 10**15}
    assert len(_encode(register)) <= 2 * 1024 * 1024


def test_pinned_reconciliation_to_both_exposure_clis(tmp_path, capsys):
    pytest.importorskip("lurebench.payment_exposure")
    bench_cli = pytest.importorskip("lurebench.cli")

    rows = [
        _row(0x99, 17, None, None, None),
        _row(0x10, 1, "not_referred", "referred", "fraud"),
        _row(0x7C, MAX_CENTS, "referred", "not_referred", "fraud"),
        _row(0x25, 48, "unknown", None, "unresolved"),
        _row(0x04, 25, "referred", "unknown", "benign"),
        _row(0x43, 91, None, "referred", "unresolved"),
        _row(0x62, 63, "not_referred", "not_referred", None),
    ]
    files = _delivery(rows, random.Random(5309))
    root = tmp_path.resolve()
    folder = root / "private-input"
    folder.mkdir(mode=0o700)
    for name, raw in files.items():
        path = folder / name
        path.touch(mode=0o600)
        path.write_bytes(raw)
    register, cells = root / "register.json", root / "cells.json"

    def pinned(main, command, source, pin, *extra):
        payload = (folder / "manifest.json" if source == folder else source).read_bytes()
        assert _digest(payload) == pin
        args = [command, str(source), "--expected-sha256"]
        # An equivalent JSON document with different whitespace has a different pin.
        stale = _digest(payload + b"\n")
        assert main([*args, stale, *extra]) == 2
        out, err = capsys.readouterr()
        assert not out and err
        assert source.name not in err and stale not in err and pin not in err
        assert all(row["id"] not in err for row in rows)

        assert main([*args, pin, *extra]) == 0
        out, err = capsys.readouterr()
        assert not err
        assert all(row["id"] not in out for row in rows)
        return json.loads(out)

    receipt = pinned(cli.main, "reconcile-payments", folder, _digest(files["manifest.json"]),
                     "--register-out", str(register))
    expected, summary = _reference(rows)
    assert receipt == summary
    assert register.read_bytes() == _encode(expected)

    report = pinned(cli.main, "payment-exposure", register, receipt["register_sha256"],
                    "--cells-out", str(cells))
    payload = cells.read_bytes()
    table = json.loads(payload)
    assert payload == _encode(table)
    assert all(row["id"].encode() not in payload for row in rows)
    # Two rows with different missingness histories collapse to the same cell.
    assert {
        "baseline": "unknown", "candidate": "unknown", "label": "unresolved",
        "payments": 2, "usd_cents": 65,
    } in table["cells"]
    assert report["total"] == receipt["total"]
    assert report["unresolved"] == {"payments": 4, "usd_cents": 219}
    assert report["baseline_unknown"] == {"payments": 3, "usd_cents": 156}
    assert report["candidate_unknown"] == {"payments": 3, "usd_cents": 90}
    replay = pinned(bench_cli.main, "payment-exposure", cells, report.pop("cells_sha256"))
    assert report["incomplete"] == replay["incomplete"] == receipt["incomplete"]
    assert replay == report
