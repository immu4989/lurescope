"""Private paired referral draws and replay, using only synthetic case tokens."""

import hashlib
import json
import secrets
import stat

import pytest

from lurescope.referral_shift import draw, report

A, B, C, D, R, S, T, BOTH, NEITHER, OTHER = (f"{i:032x}" for i in range(10, 20))
MIXED = [R, A, B, S, C]
EMPTY = {"schema": "lurescope-referral-labels-v1", "labels": {}}


def _case(token, baseline, candidate):
    return {"id": token, "baseline": baseline, "candidate": candidate}


def _frame(**changes):
    return {
        "schema": "lurescope-referral-frame-v1",
        "protocol_sha256": "a" * 64,
        "confidence_bps": 9501,
        "sample_added": 3,
        "sample_removed": 2,
        "cases": [
            *[_case(i, False, True) for i in (D, C, B, A)],
            *[_case(i, True, False) for i in (T, S, R)],
            _case(BOTH, True, True), _case(NEITHER, False, False), _case(OTHER, False, False),
        ],
        **changes,
    }


def _selection(pin, **changes):
    doc = {"schema": "lurescope-referral-draw-v1", "frame_sha256": pin, "ids": MIXED, **changes}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _write(path, doc):
    raw = doc if isinstance(doc, bytes) else json.dumps(doc, indent=1).encode()
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def paths(tmp_path):
    return tmp_path / "frame", tmp_path / "draw", tmp_path / "labels"


def test_blinded_draw_and_aggregate_only_report(paths, monkeypatch):
    frame, selection, labels = paths
    pin = _write(frame, _frame())
    samples = []

    def sample(self, population, k):
        samples.append((tuple(population), k))
        return list(population[:k])

    def shuffle(self, ids):
        assert sorted(ids) == sorted(MIXED)
        ids[:] = MIXED

    monkeypatch.setattr(secrets.SystemRandom, "sample", sample)
    monkeypatch.setattr(secrets.SystemRandom, "shuffle", shuffle)
    receipt = draw(frame, selection, expected_frame_sha256=pin)
    assert sorted(samples) == [((A, B, C, D), 3), ((R, S, T), 2)]
    assert stat.S_IMODE(selection.stat().st_mode) == 0o600
    assert selection.read_bytes() == _selection(pin)
    digest = hashlib.sha256(selection.read_bytes()).hexdigest()
    assert receipt == {
        "schema": "lurescope-referral-draw-receipt-v1", "draw_sha256": digest, "selected": 5,
    }
    # C is disputed, S is missing; D and T weren't sampled.
    reviews = {A: "fraud", B: "fraud", C: "uncertain", R: "benign"}
    result = report(
        *paths, expected_frame_sha256=pin, expected_draw_sha256=digest,
        expected_labels_sha256=_write(labels, {**EMPTY, "labels": reviews}),
    )
    assert result == {
        "schema": "lurebench-referral-shift-v1",
        "confidence_bps": 9501, "tail_confidence_bps": 9876, "coverage_floor_bps": 9504,
        "both": 1, "neither": 2, "processed": 10, "changed": 7,
        "added": {"population": 4, "sample": 3, "confirmed": 2, "unresolved": 1,
                  "fraud": {"low": 2, "high": 4}},
        "removed": {"population": 3, "sample": 2, "confirmed": 0, "unresolved": 1,
                    "fraud": {"low": 0, "high": 2}},
        "delta": {
            "referrals": 1, "fraud_referred": {"low": 0, "high": 4},
            "legitimate_referred": {"low": -3, "high": 1}, "missed_fraud": {"low": -4, "high": 0},
        },
    }


def test_zero_quotas_keep_unsampled_population(paths):
    frame, selection, labels = paths
    pin = _write(frame, _frame(sample_added=0, sample_removed=0, cases=[_case(A, False, True)]))
    receipt = draw(frame, selection, expected_frame_sha256=pin)
    assert receipt["selected"] == 0
    assert selection.read_bytes() == _selection(pin, ids=[])
    result = report(
        *paths, expected_frame_sha256=pin, expected_draw_sha256=receipt["draw_sha256"],
        expected_labels_sha256=_write(labels, EMPTY),
    )
    assert result["added"]["fraud"] == {"low": 0, "high": 1}
    assert result["removed"]["fraud"] == {"low": 0, "high": 0}


@pytest.mark.parametrize("changes", [
    {"schema": "other"}, {"extra": 1}, {"protocol_sha256": "A" * 64},
    {"protocol_sha256": "0" * 63}, {"confidence_bps": True}, {"confidence_bps": 9997},
    {"sample_added": 3.0}, {"sample_removed": True}, {"sample_added": -1},
    {"sample_removed": 4}, {"cases": []},
])
def test_rejects_invalid_frame(paths, changes):
    frame, selection, _ = paths
    pin = _write(frame, _frame(**changes))
    with pytest.raises(ValueError):
        draw(frame, selection, expected_frame_sha256=pin)
    assert not selection.exists()


@pytest.mark.parametrize("changes", [
    {"id": A}, {"id": A.upper()}, {"id": A[:-1]}, {"id": "g" * 32}, {"id": 1},
    {"baseline": 0}, {"candidate": "false"}, {"truth": "fraud"},
])
def test_both_steps_validate_even_unchanged_rows(paths, changes):
    frame, selection, labels = paths
    doc = _frame()
    doc["cases"][-1].update(changes)
    pin = _write(frame, doc)
    with pytest.raises(ValueError):
        draw(frame, selection, expected_frame_sha256=pin)
    chosen = _write(selection, _selection(pin))
    reviewed = _write(labels, EMPTY)
    with pytest.raises(ValueError):
        report(*paths, expected_frame_sha256=pin, expected_draw_sha256=chosen,
               expected_labels_sha256=reviewed)


@pytest.mark.parametrize("size,old,new", [(10001, True, True), (1001, True, False),
                                          (1001, False, True)])
def test_limits_apply_before_sampling(paths, size, old, new):
    cases = [_case(f"{i:032x}", old, new) for i in range(size)]
    pin = _write(paths[0], _frame(cases=cases, sample_added=0, sample_removed=0))
    with pytest.raises(ValueError):
        draw(*paths[:2], expected_frame_sha256=pin)


@pytest.fixture
def pins(paths):
    frame, selection, labels = paths
    pin = _write(frame, _frame())
    return {
        "expected_frame_sha256": pin,
        "expected_draw_sha256": _write(selection, _selection(pin)),
        "expected_labels_sha256": _write(labels, EMPTY),
    }


@pytest.mark.parametrize("changes", [
    {"schema": "other"}, {"direction": "added"}, {"frame_sha256": "0" * 64},
    {"ids": MIXED[:-1]}, {"ids": [A, B, C, R, R]}, {"ids": [A, B, R, S, T]},
    {"ids": [A, B, C, R, BOTH]}, {"ids": [A, B, C, R, "f" * 32]}, {"ids": [*MIXED, D]},
])
def test_repinning_cannot_bypass_draw_replay(paths, pins, changes):
    raw = _selection(pins["expected_frame_sha256"], **changes)
    pins["expected_draw_sha256"] = _write(paths[1], raw)
    with pytest.raises(ValueError):
        report(*paths, **pins)


@pytest.mark.parametrize("doc", [
    {**EMPTY, "schema": "other"}, {**EMPTY, "extra": 1}, {**EMPTY, "labels": []},
    {**EMPTY, "labels": {D: "fraud"}}, {**EMPTY, "labels": {BOTH: "benign"}},
    {**EMPTY, "labels": {A: "unknown"}}, {**EMPTY, "labels": {R: True}},
    b'{"schema":"lurescope-referral-labels-v1","labels":{},"labels":{}}',
])
def test_rejects_invalid_or_unselected_labels(paths, pins, doc):
    pins["expected_labels_sha256"] = _write(paths[2], doc)
    with pytest.raises(ValueError):
        report(*paths, **pins)


@pytest.mark.parametrize("index,role", [(0, "frame"), (1, "draw"), (2, "labels")])
@pytest.mark.parametrize("fault", ["wrong", "uppercase", "public", "symlink", "oversized"])
def test_private_bounded_and_pinned_inputs(paths, pins, index, role, fault):
    path = paths[index]
    key = f"expected_{role}_sha256"
    if fault == "wrong":
        pins[key] = "0" * 64
    elif fault == "uppercase":
        pins[key] = pins[key].upper()
    elif fault == "public":
        path.chmod(0o640)
    elif fault == "symlink":
        original = path.rename(path.with_suffix(".real"))
        path.symlink_to(original)
    else:
        limit = (2048 if role == "frame" else 128) * 1024
        pins[key] = _write(path, path.read_bytes().ljust(limit + 1))
    with pytest.raises((ValueError, OSError)):
        report(*paths, **pins)
    if role == "frame":
        with pytest.raises((ValueError, OSError)):
            draw(path, path.with_suffix(".new"), expected_frame_sha256=pins[key])


def test_draw_requires_new_output(paths, pins):
    frame, selection, _ = paths
    raw = selection.read_bytes()
    alias = selection.with_suffix(".link")
    alias.symlink_to(selection)
    for output in (selection, alias):
        with pytest.raises((ValueError, OSError)):
            draw(frame, output, expected_frame_sha256=pins["expected_frame_sha256"])
    assert alias.is_symlink()
    assert selection.read_bytes() == raw


@pytest.mark.parametrize("suffix", [b"", b" \n"])
def test_rejects_repinned_noncanonical_draw(paths, pins, suffix):
    selection = paths[1]
    pins["expected_draw_sha256"] = _write(selection, selection.read_bytes().rstrip() + suffix)
    with pytest.raises(ValueError):
        report(*paths, **pins)
