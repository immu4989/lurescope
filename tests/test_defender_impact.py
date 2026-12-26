"""Read-only impact projections from synthetic, byte-pinned Defender imports."""

import json
import os
import shutil

import pytest
from test_defender import _fixture
from test_integrations import _below_threshold, _entry
from test_unrouted import digest, encode, event, lines, load
from test_unrouted_io import _snapshot

from lurescope import defender, inbox
from lurescope.defender import import_defender_shadow
from lurescope.defender_impact import build_impact

IMPORT = "defender-import.json"
CASES = "defender-cases.jsonl"
LABELS = "analyst-labels.jsonl"
SOURCES = (IMPORT, CASES, "shadow-run.json", "summary.json", "manifest.jsonl", LABELS)


@pytest.fixture(scope="module")
def source_pilot(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("synthetic-defender")
    export, messages = _fixture(tmp_path)
    # Match the otherwise CSV-only blocked event to a message that fails processing.
    failed = b"Message-ID: <csv-only-secret@example.invalid>\n\n"
    (messages / "04-error.eml").write_bytes(failed)
    (messages / "05-copy.eml").write_bytes((messages / "01-fraud.eml").read_bytes())

    # Exercise actual pairing, deduplication, manifest writing and error handling
    # without loading a detector. Both matched, processed decisions flip.
    def synthetic_proof(raw, *args, **kwargs):
        if raw == failed:
            raise ValueError("synthetic processing failure")
        row = _entry()
        if b"fraud-secret@" in raw:
            _below_threshold(row)
            row["assessment"]["evidence_codes"] = []
            row["risk_tier"] = "low"
        elif b"benign-secret@" in raw:
            _below_threshold(row)
            row["risk_tier"] = "review"
        row["assessment"]["risk_tier"] = row["risk_tier"]
        return {"predicate": row}

    bundle = tmp_path / "private-pilot"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(inbox, "_timestamp", lambda: _entry()["generated_at"])
        patch.setattr(inbox, "create_email_proof", synthetic_proof)
        patch.setattr(inbox, "verify_proof", lambda proof: {"valid": True, **_entry()["proof"]})
        run = import_defender_shadow(export, [messages], bundle)["run"]
    assert run.discovery.duplicate_count == run.failed_count == 1
    assert [item.risk_tier for item in run.inbox.items] == ["low", "review", "high", None]
    return bundle, [item.case_id for item in run.inbox.items]


@pytest.fixture
def pilot(tmp_path, source_pilot):
    bundle, ids = source_pilot
    return shutil.copytree(bundle, tmp_path / bundle.name), ids


def _pins(bundle):
    return {
        "expected_import_sha256": digest(bundle / IMPORT),
        "expected_labels_sha256": digest(bundle / LABELS),
    }


def _impact(bundle, **pins):
    before = _snapshot(bundle.parent)
    try:
        return build_impact(bundle, **pins)
    finally:
        assert _snapshot(bundle.parent) == before


def test_empty_log_keeps_unmatched_and_failed_messages_in_the_cohort(pilot):
    bundle, _ = pilot
    assert (bundle / LABELS).read_bytes() == b""
    result = _impact(bundle, **_pins(bundle))
    assert result["cohort"] == {
        "total": 4,
        "unmatched": 1,
        "failed": 1,
        "unresolved": 4,
        "fully_observed": 0,
    }
    assert result["changed"] == {"low": 2, "high": 4}
    assert result["delta"] == {
        "referrals": {"low": -1, "high": 1},
        "fraud_referred": {"low": -2, "high": 2},
        "legitimate_referred": {"low": -2, "high": 2},
        "missed_fraud": {"low": -2, "high": 2},
    }


def test_partial_labels_need_neither_proofs_nor_saved_reports(tmp_path, source_pilot):
    source, ids = source_pilot
    bundle = tmp_path / "evidence-only"
    bundle.mkdir(mode=0o700)
    for name in SOURCES:
        shutil.copy2(source / name, bundle / name)
    (bundle / LABELS).write_bytes(lines(event(ids[0], "fraud")))
    result = _impact(bundle, **_pins(bundle))
    assert result["cohort"]["unresolved"] == 3
    assert result["cohort"]["fully_observed"] == 1
    assert result["delta"]["fraud_referred"] == {"low": -2, "high": 1}
    assert result["delta"]["legitimate_referred"] == {"low": -1, "high": 2}


def test_only_anonymous_counts_follow_latest_labels_not_saved_reports(pilot, capsys):
    bundle, (low, review, high, _) = pilot
    labels = bundle / LABELS
    # Leave both saved reports at zero labels. The high-tier case is unmatched.
    labels.write_bytes(
        lines(
            event(low, "fraud", reason_code="confirmed_external"),
            event(review, "benign"),
            event(high, "fraud"),
        )
    )
    pins = _pins(bundle)
    expected = {
        "schema": "lurescope-defender-impact-v1",
        "scope": "all_unique_imported_messages",
        "baseline": "defender_attention_v1",
        "candidate": "lurescope_high_or_review",
        "cohort": {
            "total": 4,
            "unmatched": 1,
            "failed": 1,
            "unresolved": 1,
            "fully_observed": 2,
        },
        "delta": {
            "referrals": {"low": -1, "high": 1},
            "fraud_referred": {"low": -2, "high": 0},
            "legitimate_referred": {"low": 0, "high": 1},
            "missed_fraud": {"low": 0, "high": 2},
        },
        "changed": {"low": 2, "high": 4},
    }
    # Exact JSON also rules out private metadata, floats and boolean counts.
    assert encode(_impact(bundle, **pins)) == encode(expected)

    # All events have the same timestamp: physical revision order breaks ties.
    labels.write_bytes(
        labels.read_bytes()
        + lines(
            event(low, "uncertain"),
            event(review, "fraud"),
            event(high, "benign"),
        )
    )
    with pytest.raises(ValueError):
        _impact(bundle, **pins)
    expected["cohort"].update(unresolved=2, fully_observed=1)
    expected["delta"].update(
        fraud_referred={"low": -1, "high": 1},
        legitimate_referred={"low": -2, "high": 1},
        missed_fraud={"low": -1, "high": 1},
    )
    assert encode(_impact(bundle, **_pins(bundle))) == encode(expected)
    captured = capsys.readouterr()
    assert not captured.out and not captured.err


@pytest.mark.parametrize("name", SOURCES)
def test_missing_evidence_is_not_replaced_by_saved_reports_or_an_empty_log(pilot, name):
    bundle, _ = pilot
    pins = _pins(bundle)
    (bundle / name).rename(bundle.parent / name)
    with pytest.raises((ValueError, FileNotFoundError)):
        _impact(bundle, **pins)


@pytest.mark.parametrize("key", ["expected_import_sha256", "expected_labels_sha256"])
@pytest.mark.parametrize("wrong", ["0" * 64, "not-a-digest"])
def test_both_retained_pins_are_required(pilot, key, wrong):
    bundle, _ = pilot
    pins = _pins(bundle)
    pins[key] = wrong
    with pytest.raises(ValueError):
        _impact(bundle, **pins)


@pytest.mark.parametrize("name", [IMPORT, CASES, "manifest.jsonl", LABELS])
def test_bindings_cover_exact_bytes_even_for_equivalent_json(pilot, name):
    bundle, ids = pilot
    (bundle / LABELS).write_bytes(lines(event(ids[0], "fraud")))
    pins = _pins(bundle)
    path = bundle / name
    path.write_bytes(b" " + path.read_bytes())
    if name == "manifest.jsonl":
        # Repair the Shadow digest only: the Defender binding must still fail.
        summary = bundle / "summary.json"
        summary.write_bytes(encode(load(summary) | {"manifest_sha256": digest(path)}))
    with pytest.raises(ValueError):
        _impact(bundle, **pins)


@pytest.mark.parametrize(
    ("name", "changes"),
    [
        (IMPORT, {"generated_at": "2020-01-01T00:00:00Z"}),
        ("shadow-run.json", {"labels": "../private.jsonl"}),
        ("summary.json", {"manifest_sha256": "a" * 64}),
        ("summary.json", {"risk_counts": {"high": 2, "review": 0, "low": 1}}),
    ],
)
def test_valid_pins_do_not_excuse_inconsistent_sources(pilot, name, changes):
    bundle, _ = pilot
    path = bundle / name
    path.write_bytes(encode(load(path) | changes))
    with pytest.raises(ValueError):
        _impact(bundle, **_pins(bundle))


def test_swapped_processing_statuses_fail_even_with_fresh_hashes_and_matching_totals(pilot):
    bundle, _ = pilot
    cases = bundle / CASES
    rows = [json.loads(line) for line in cases.read_bytes().splitlines()]
    rows[0]["processing_status"], rows[-1]["processing_status"] = "error", "processed"
    cases.write_bytes(lines(*rows))
    imported = bundle / IMPORT
    imported.write_bytes(encode(load(imported) | {"cases_sha256": digest(cases)}))
    with pytest.raises(ValueError):
        _impact(bundle, **_pins(bundle))


@pytest.mark.parametrize("bad_label", ["failed", "unknown", "private"])
def test_pinned_log_rejects_invalid_events_even_before_a_valid_label(pilot, bad_label):
    bundle, ids = pilot
    invalid = {
        "failed": event(ids[-1], "fraud"),
        "unknown": event("case-0000000000000000", "fraud"),
        "private": event(ids[0], "fraud", recipient="victim-one@example.invalid"),
    }[bad_label]
    (bundle / LABELS).write_bytes(lines(invalid, event(ids[0], "benign")))
    with pytest.raises(ValueError) as error:
        _impact(bundle, **_pins(bundle))
    assert "victim-one" not in str(error.value)
    assert invalid["case_id"] not in str(error.value)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
@pytest.mark.parametrize("name", SOURCES)
def test_impact_requires_private_evidence(pilot, name):
    bundle, _ = pilot
    (bundle / name).chmod(0o640)
    with pytest.raises(ValueError):
        _impact(bundle, **_pins(bundle))


@pytest.mark.parametrize("name", SOURCES)
def test_rejects_a_changed_second_read_of_any_source(pilot, name, monkeypatch):
    bundle, _ = pilot
    read = defender.read_regular_file
    seen = False

    def changing_read(path, **kwargs):
        nonlocal seen
        data = read(path, **kwargs)
        if path == bundle / name:
            if seen:
                return data + b" "
            seen = True
        return data

    monkeypatch.setattr(defender, "read_regular_file", changing_read)
    with pytest.raises(ValueError):
        _impact(bundle, **_pins(bundle))
