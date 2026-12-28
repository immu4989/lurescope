"""Reconcile synthetic deliveries in memory, independently encoding all pins."""

import hashlib
import json

import pytest

from lurescope.payment_reconcile import reconcile_payments

SIDES = ("baseline", "candidate", "labels")
PARTS = ("frame", *SIDES)
ROLES = ("manifest", *PARTS)
ROWS = {"frame": "payments", "baseline": "decisions", "candidate": "decisions", "labels": "labels"}
MAX_CENTS = 100_000_000_000


def _encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _amount(count, cents):
    return {"payments": count, "usd_cents": cents}


def _replace(files, role, raw):
    # Rebind downstream pins even for malformed bytes, so validation isn't
    # short-circuited by an unrelated stale digest.
    files = {**files, f"{role}.json": raw}
    if role == "frame":
        for side in SIDES:
            doc = json.loads(files[f"{side}.json"])
            files[f"{side}.json"] = _encode(dict(doc, frame_sha256=_sha(raw)))
    if role != "manifest":
        manifest = json.loads(files["manifest.json"])
        for part in PARTS:
            manifest[f"{part}_sha256"] = _sha(files[f"{part}.json"])
        files["manifest.json"] = _encode(manifest)
    return files


def _delivery(payments, baseline=(), candidate=(), labels=()):
    frame = {
        "schema": "lurescope-payment-frame-v1",
        "payments": [{"id": f"{i:032x}", "usd_cents": cents} for i, cents in payments],
    }
    files = {
        "manifest.json": _encode({
            "schema": "lurescope-payment-delivery-v1",
            "payments": len(payments), "usd_cents": sum(cents for _, cents in payments),
        }),
        "labels.json": _encode({
            "schema": "lurescope-payment-labels-v1",
            "labels": [{"id": f"{i:032x}", "label": value} for i, value in labels],
        }),
    }
    for policy, rows in (("baseline", baseline), ("candidate", candidate)):
        files[f"{policy}.json"] = _encode({
            "schema": "lurescope-payment-decisions-v1", "policy": policy,
            "decisions": [{"id": f"{i:032x}", "decision": value} for i, value in rows],
        })
    return _replace(files, "frame", _encode(frame))


@pytest.fixture
def files():
    return _delivery([(10, 1)], [(10, "referred")], [(10, "not_referred")], [(10, "fraud")])


def _run(files):
    return reconcile_payments(files, _sha(files["manifest.json"]))


def _row(i, cents, baseline, candidate, label):
    return {
        "id": f"{i:032x}", "usd_cents": cents, "baseline": baseline,
        "candidate": candidate, "label": label,
    }


def test_join_by_id_keeps_every_payment_and_counts_overlapping_gaps_once():
    # One complete row, each kind of gap in isolation, then three gaps on ID a.
    payments = [(10, 128), (3, 4), (5, 16), (1, 1), (7, 64), (4, 8), (2, 2), (6, 32)]
    baseline = [
        (7, "not_referred"), (5, "unknown"), (1, "referred"),
        (4, "referred"), (6, "referred"), (3, "not_referred"),
    ]
    candidate = [
        (2, "referred"), (10, "unknown"), (4, "not_referred"), (7, "referred"),
        (6, "unknown"), (1, "not_referred"), (5, "referred"),
    ]
    labels = [
        (5, "benign"), (7, "unresolved"), (2, "benign"),
        (3, "fraud"), (1, "fraud"), (6, "fraud"),
    ]
    register = {
        "schema": "lurescope-payment-register-v1",
        "payments": [
            _row(1, 1, "referred", "not_referred", "fraud"),
            _row(2, 2, "unknown", "referred", "benign"),
            _row(3, 4, "not_referred", "unknown", "fraud"),
            _row(4, 8, "referred", "not_referred", "unresolved"),
            _row(5, 16, "unknown", "referred", "benign"),
            _row(6, 32, "referred", "unknown", "fraud"),
            _row(7, 64, "not_referred", "referred", "unresolved"),
            _row(10, 128, "unknown", "unknown", "unresolved"),
        ],
    }
    receipt = {
        "schema": "lurescope-payment-reconciliation-v1",
        "register_sha256": _sha(_encode(register)),
        "total": _amount(8, 255), "incomplete": _amount(7, 254),
        "baseline": {"missing": _amount(2, 130), "explicit_unknown": _amount(1, 16)},
        "candidate": {"missing": _amount(1, 4), "explicit_unknown": _amount(2, 160)},
        "labels": {"missing": _amount(2, 136), "explicit_unresolved": _amount(1, 64)},
    }
    for rows in ((payments, baseline, candidate, labels),
                 (payments[::-1], baseline[::-1], candidate[::-1], labels[::-1])):
        delivery = _delivery(*rows)
        original = delivery.copy()
        result = _run(delivery)
        assert delivery == original
        assert type(result) is tuple
        actual, summary = result
        assert type(actual) is dict and type(actual["payments"]) is list
        assert type(summary) is dict
        # Byte comparisons also distinguish integer amounts from bools and floats.
        assert _encode(actual) == _encode(register)
        assert _encode(summary) == _encode(receipt)


def test_empty_sides_and_explicit_gaps_yield_same_register_but_different_coverage():
    payments = [(0, 7)]
    register, missing = _run(_delivery(payments))
    explicit_register, explicit = _run(_delivery(
        payments, [(0, "unknown")], [(0, "unknown")], [(0, "unresolved")],
    ))
    assert register == explicit_register == {
        "schema": "lurescope-payment-register-v1",
        "payments": [_row(0, 7, "unknown", "unknown", "unresolved")],
    }
    for receipt in (missing, explicit):
        assert receipt["register_sha256"] == _sha(_encode(register))
        assert receipt["incomplete"] == receipt["total"] == _amount(1, 7)
    for side in SIDES:
        key = "explicit_unresolved" if side == "labels" else "explicit_unknown"
        assert missing[side] == {"missing": _amount(1, 7), key: _amount(0, 0)}
        assert explicit[side] == {"missing": _amount(0, 0), key: _amount(1, 7)}


def test_maximum_frame_and_complete_sides():
    payments = [(i, MAX_CENTS) for i in range(10_000)]
    decisions = [(i, "not_referred") for i, _ in payments]
    labels = [(i, "benign") for i, _ in payments]
    register, receipt = _run(_delivery(payments, decisions, decisions, labels))
    assert len(register["payments"]) == 10_000
    assert receipt["register_sha256"] == _sha(_encode(register))
    assert receipt["total"] == _amount(10_000, 1_000_000_000_000_000)
    assert receipt["incomplete"] == _amount(0, 0)


def test_register_pin_binds_compact_sorted_json_with_one_lf_even_if_coverage_is_unchanged(files):
    raw = (
        b'{"payments":[{"baseline":"referred","candidate":"not_referred",'
        b'"id":"0000000000000000000000000000000a","label":"fraud","usd_cents":1}],'
        b'"schema":"lurescope-payment-register-v1"}\n'
    )
    register, receipt = _run(files)
    assert _encode(register) == raw
    assert receipt["register_sha256"] == _sha(raw)
    edited = files["labels.json"].replace(b'"fraud"', b'"benign"')
    other, changed = _run(_replace(files, "labels", edited))
    expected = raw.replace(b'"fraud"', b'"benign"')
    assert _encode(other) == expected
    assert changed == dict(receipt, register_sha256=_sha(expected))


class Mapping(dict):
    pass


class Text(str):
    pass


class Payload(bytes):
    pass


def test_only_plain_dict_with_exactly_five_literal_filenames(files):
    pin = _sha(files["manifest.json"])
    for bad in (None, [], list(files.items()), Mapping(files), {**files, "extra.json": b"{}"}):
        with pytest.raises(ValueError):
            reconcile_payments(bad, pin)
    for name, raw in files.items():
        rest = files.copy()
        del rest[name]
        with pytest.raises(ValueError):
            reconcile_payments(rest, pin)
        for key in (Text(name), name.encode(), name.upper(), "./" + name):
            with pytest.raises(ValueError):
                reconcile_payments({**rest, key: raw}, pin)


@pytest.mark.parametrize("role", ROLES)
def test_payloads_must_be_plain_bytes(files, role):
    name = f"{role}.json"
    raw = files[name]
    for bad in (None, raw.decode(), bytearray(raw), memoryview(raw), Payload(raw)):
        with pytest.raises(ValueError):
            reconcile_payments({**files, name: bad}, _sha(files["manifest.json"]))


@pytest.mark.parametrize("role", ROLES)
def test_inclusive_file_byte_limits_with_matching_pins(files, role):
    limit = 16 * 1024 if role == "manifest" else 2 * 1024 * 1024
    padded = files[f"{role}.json"].ljust(limit, b" ")
    assert _run(_replace(files, role, padded)) == _run(files)
    with pytest.raises(ValueError):
        _run(_replace(files, role, padded + b" "))


@pytest.mark.parametrize("role", ROLES)
def test_reformatting_requires_new_approval_even_for_equivalent_json(files, role):
    name = f"{role}.json"
    changed = json.dumps(json.loads(files[name]), indent=2).encode()
    with pytest.raises(ValueError):
        reconcile_payments({**files, name: changed}, _sha(files["manifest.json"]))
    assert _run(_replace(files, role, changed)) == _run(files)


def _bad_pins(pin):
    return (None, 0, [], "0" * 64, pin.upper(), pin[:-1], pin + "0", "g" * 64, pin + "\n")


def test_requires_exact_plain_manifest_pin(files):
    pin = _sha(files["manifest.json"])
    for bad in (*_bad_pins(pin), Text(pin), pin.encode()):
        with pytest.raises(ValueError):
            reconcile_payments(files, bad)


@pytest.mark.parametrize("part", PARTS)
def test_each_manifest_pin_binds_its_named_payload(files, part):
    manifest = json.loads(files["manifest.json"])
    key = f"{part}_sha256"
    for bad in _bad_pins(manifest[key]):
        with pytest.raises(ValueError):
            _run(_replace(files, "manifest", _encode({**manifest, key: bad})))


@pytest.mark.parametrize("side", SIDES)
def test_each_side_must_bind_the_exact_frame_even_if_approved_by_manifest(files, side):
    doc = json.loads(files[f"{side}.json"])
    stale = _sha(files["frame.json"].rstrip())
    for bad in (*_bad_pins(doc["frame_sha256"]), stale):
        with pytest.raises(ValueError):
            _run(_replace(files, side, _encode(dict(doc, frame_sha256=bad))))
