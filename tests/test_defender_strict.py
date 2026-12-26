"""Strict offline admission of Defender imports and their bound case rosters."""

import hashlib
import json
import shutil

import pytest
from test_defender import _fixture

from lurescope.defender import (
    build_defender_report,
    import_defender_shadow,
    load_defender_cases,
    load_defender_import,
)


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    root = tmp_path_factory.mktemp("defender-strict")
    export, messages = _fixture(root)
    # Include a processing failure so a status swap can preserve all totals.
    (messages / "04-empty.eml").write_bytes(b"From: nobody@example.invalid\n\n")
    bundle = root / "bundle"
    import_defender_shadow(export, [messages], bundle, detector_name="heuristic-v0")
    cases = load_defender_cases(bundle, load_defender_import(bundle))
    assert [row["native_attention"] for row in cases] == [True, False, None, None]
    assert [row["processing_status"] for row in cases] == ["processed"] * 3 + ["error"]
    return bundle


@pytest.fixture
def bundle(source, tmp_path):
    return shutil.copytree(source, tmp_path / "bundle")


@pytest.fixture
def cases(bundle):
    return load_defender_cases(bundle, load_defender_import(bundle))


def _lines(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def _update_import(bundle, **changes):
    path = bundle / "defender-import.json"
    path.write_bytes(_lines(json.loads(path.read_bytes()) | changes))


def _rebind(bundle, payload):
    """Exercise case validation past the raw byte pin, including malformed JSON."""
    (bundle / "defender-cases.jsonl").write_bytes(payload)
    _update_import(bundle, cases_sha256=hashlib.sha256(payload).hexdigest())
    return load_defender_import(bundle)


@pytest.mark.parametrize(
    "changes",
    [
        {"schema_version": True},
        {"schema_version": 1.0},
        {"generated_at": None},
        {"generated_at": "2026-02-30T00:00:00Z"},
        {"generated_at": "2026-01-01T00:00:00"},
        {"identifier_columns": {"network_message_id": 1, "internet_message_id": True}},
        {"identifier_columns": {"network_message_id": False, "internet_message_id": False}},
        {"matched_source_row_count": 2.0},
        {"unmatched_source_row_count": True},
        {"matched_message_count": 2.0},
        {"unmatched_message_count": 3},
        {"source_row_count": 4},
        {"source_row_count": 0, "matched_source_row_count": 0, "unmatched_source_row_count": 0},
        {"source_row_count": 100_001, "unmatched_source_row_count": 99_999},
        {"message_count": 0, "matched_message_count": 0, "unmatched_message_count": 0},
        {"message_count": 1001, "unmatched_message_count": 999},
    ],
)
def test_import_rejects_invalid_types_timestamps_and_totals(bundle, changes):
    _update_import(bundle, **changes)
    with pytest.raises(ValueError):
        load_defender_import(bundle)


def test_import_privacy_requires_literal_true(bundle):
    privacy = load_defender_import(bundle)["privacy"]
    _update_import(bundle, privacy=privacy | {"identifiers_joined_in_memory_only": 1})
    with pytest.raises(ValueError):
        load_defender_import(bundle)


def test_import_rejects_nested_duplicate_key_even_if_values_agree(bundle):
    path = bundle / "defender-import.json"
    payload = _lines(load_defender_import(bundle))
    key = b'"identifiers_joined_in_memory_only": true'
    path.write_bytes(payload.replace(key, key + b", " + key))
    with pytest.raises(ValueError):
        load_defender_import(bundle)


@pytest.mark.parametrize("artifact", ["import", "cases"])
@pytest.mark.parametrize(
    "replacement,reason",
    [
        pytest.param(b'1, "schema_\\u0076ersion": 1', "duplicate", id="escaped-duplicate"),
        pytest.param(b"NaN", "constant", id="nonfinite"),
        pytest.param(b"1e999", "finite", id="overflow"),
        pytest.param(b"[" * 129 + b"0" + b"]" * 129, "nesting", id="depth"),
        pytest.param(b"1." + b"0" * 4095, "token", id="numeric-token"),
    ],
)
def test_both_loaders_enforce_json_limits_before_schema_checks(
    bundle, cases, artifact, replacement, reason
):
    payload = _lines(load_defender_import(bundle)) if artifact == "import" else _lines(*cases)
    key = b'"schema_version": '
    payload = payload.replace(key + b"1", key + replacement, 1)
    if artifact == "import":
        (bundle / "defender-import.json").write_bytes(payload)
        with pytest.raises(ValueError, match=reason):
            load_defender_import(bundle)
    else:
        record = _rebind(bundle, payload)
        with pytest.raises(ValueError, match=reason):
            load_defender_cases(bundle, record)


def test_case_node_budget_applies_inside_a_single_bound_record(bundle, cases):
    # Below the file byte limit but above the JSON node limit.
    payload = _lines(*cases).replace(b'"signals": [', b'"signals": [' + b"0," * 1_000_000, 1)
    record = _rebind(bundle, payload)
    with pytest.raises(ValueError, match="node count"):
        load_defender_cases(bundle, record)


@pytest.mark.parametrize(
    "changes",
    [
        {"matched_source_row_count": 3, "unmatched_source_row_count": 0},
        {"matched_message_count": 1, "unmatched_message_count": 3},
        {"message_count": 5, "unmatched_message_count": 3},
        {"message_count": 3, "unmatched_message_count": 1},
    ],
)
def test_cases_recompute_internally_balanced_import_counts(bundle, changes):
    _update_import(bundle, **changes)
    record = load_defender_import(bundle)
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


def test_multiple_event_rows_per_message_at_source_limit(bundle, cases):
    cases[0]["matched_event_rows"] = 99_999
    _update_import(
        bundle,
        source_row_count=100_000,
        matched_source_row_count=100_000,
        unmatched_source_row_count=0,
    )
    record = _rebind(bundle, _lines(*cases))
    assert load_defender_cases(bundle, record) == cases


def test_case_pin_covers_exact_bytes(bundle):
    record = load_defender_import(bundle)
    path = bundle / "defender-cases.jsonl"
    path.write_bytes(b" " + path.read_bytes())
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


def test_import_file_limit_includes_json_whitespace(bundle):
    path = bundle / "defender-import.json"
    path.write_bytes(path.read_bytes().rjust(256 * 1024 + 1))
    with pytest.raises(ValueError):
        load_defender_import(bundle)


def test_case_file_limit_applies_even_with_a_valid_pin(bundle, cases):
    record = _rebind(bundle, _lines(*cases).rjust(4 * 1024 * 1024 + 1))
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


@pytest.mark.parametrize(
    "index,changes",
    [
        (0, {"schema_version": True}),
        (0, {"schema_version": 1.0}),
        (0, {"native_attention": 1}),
        (0, {"native_attention": 1.0}),
        (1, {"native_attention": 0}),
        (0, {"matched_event_rows": True}),
        (0, {"matched_event_rows": 1.0}),
        (0, {"matched_event_rows": 2}),
        (0, {"processing_status": []}),
        (0, {"match_status": {}}),
        (0, {"signals": "threat_classified"}),
        (0, {"signals": [[]]}),
        (0, {"signals": [{}]}),
        (0, {"signals": ["threat_classified", 1]}),
        (0, {"signals": ["threat_classified", "threat_classified"]}),
        (0, {"signals": ["user_action_intervened", "threat_classified"]}),
        (0, {"signals": ["unknown"]}),
        (0, {"signals": []}),
        (2, {"native_attention": False}),
        (2, {"signals": ["threat_classified"]}),
        (2, {"subject": "forbidden"}),
    ],
)
def test_rebound_cases_require_strict_types_and_consistent_signals(bundle, cases, index, changes):
    cases[index].update(changes)
    record = _rebind(bundle, _lines(*cases))
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


def test_rebound_cases_reject_duplicate_ids(bundle, cases):
    cases[1]["case_id"] = cases[0]["case_id"]
    record = _rebind(bundle, _lines(*cases))
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


@pytest.mark.parametrize("separator", [b"\r", b"\v", "\u2028".encode()])
def test_case_records_require_lf_separators(bundle, cases, separator):
    record = _rebind(bundle, _lines(*cases).replace(b"\n", separator, 1))
    with pytest.raises(ValueError):
        load_defender_cases(bundle, record)


def test_report_rejects_valid_import_timestamp_from_another_run(bundle):
    _update_import(bundle, generated_at="2000-01-01T00:00:00Z")
    load_defender_cases(bundle, load_defender_import(bundle))
    with pytest.raises(ValueError):
        build_defender_report(bundle)


@pytest.mark.parametrize("mismatch", ["id", "status"])
def test_report_checks_each_case_against_shadow_despite_matching_totals(bundle, cases, mismatch):
    if mismatch == "id":
        cases[0]["case_id"] = "case-ffffffffffffffff"
    else:
        cases[0]["processing_status"] = "error"
        cases[3]["processing_status"] = "processed"
    record = _rebind(bundle, _lines(*cases))
    assert load_defender_cases(bundle, record) == cases
    with pytest.raises(ValueError):
        build_defender_report(bundle)
