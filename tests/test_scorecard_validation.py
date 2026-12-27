"""Synthetic scorecard aggregates only; no data, detectors or provider callbacks."""

import math
from copy import deepcopy

import pytest

from lurescope.scorecard_metrics import clean_summary, summarize_attacked
from lurescope.scorecard_validation import validate_card


def _card(flat=False, *, clean=(0.9, 0.8, 0.5, None, 0.1), after=(0.1, None, 0.9)):
    caught, row = clean_summary(clean, 0.5)
    assert len(caught) == len(after)
    raw = summarize_attacked(after, 0.5)
    normalized = summarize_attacked([0.9] * len(caught), 0.5)
    cell = raw if flat else {
        "raw": raw, "evasion_raw": raw["evasion"],
        "normalized": normalized, "evasion_normalized": normalized["evasion"],
    }
    row["attacks"] = {"shift": cell}
    card = {
        "measurement_version": "scorecard-outcomes-v2", "threshold": 0.5,
        "n_fraud": len(clean), "detectors": {"synthetic": row},
    }
    if flat:
        card["attacks"] = ["shift"]
    return card


def _row(card):
    return card["detectors"]["synthetic"]


def _cell(card):
    return _row(card)["attacks"]["shift"]


@pytest.mark.parametrize("flat", [False, True])
@pytest.mark.parametrize("clean,after", [
    ([0.5], [0.1]), ([0.1, None], []), ([None], []), ([0.9], [None]),
    ([0.9, 0.8, 0.5, 0.1, None], [0.1, None, 0.9]),
])
def test_accepts_both_script_shapes_without_mutation(flat, clean, after):
    card = _card(flat, clean=clean, after=after)
    card.update(corpus={"untrusted": "ignore"}, experiment={"judges": []}, replay_only=True)
    original = deepcopy(card)
    assert validate_card(card) is None
    assert card == original


@pytest.mark.parametrize("flat", [False, True])
def test_zero_threshold_precludes_scored_misses_and_evasions(flat):
    for clean, after in (([.1], []), ([.9], [.1])):
        card = _card(flat, clean=clean, after=after)
        card["threshold"] = 0
        with pytest.raises(ValueError):
            validate_card(card)
    valid = _card(flat, clean=[1, None], after=[None])
    valid["threshold"] = 0
    validate_card(valid)


@pytest.mark.parametrize("card", [None, 0, False, "{}", [], object(), {1: None}])
def test_invalid_python_objects_raise_value_error(card):
    with pytest.raises(ValueError):
        validate_card(card)


def test_metadata_is_opaque_and_errors_do_not_render_inputs():
    class Opaque:
        def __repr__(self):
            pytest.fail("rendered untrusted input")

    card = _card()
    card.update(corpus={"private": Opaque()}, experiment={"private": Opaque()}, replay_only=False)
    validate_card(card)
    _cell(card)["raw"]["coverage"] = Opaque()
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("key,value", [
    ("measurement_version", "v1"), ("measurement_version", None),
    ("n_fraud", 0), ("n_fraud", 1_000_000_001), ("n_fraud", 1.0), ("n_fraud", True),
    ("threshold", None), ("threshold", "0.5"), ("threshold", False),
    ("threshold", -0.1), ("threshold", 1.1), ("threshold", math.nan),
    ("threshold", math.inf), ("threshold", -math.inf), ("threshold", 10**400),
    ("corpus", []), ("experiment", None), ("replay_only", 1), ("extra", {}),
    ("detectors", {}), ("detectors", []), ("detectors", {"synthetic": None}),
])
def test_invalid_header(key, value):
    card = _card(clean=[0.5], after=[0.9])
    card[key] = value
    with pytest.raises(ValueError):
        validate_card(card)


def test_total_limit_without_expanding_the_cohort():
    card = _card(clean=[None], after=[])
    card["n_fraud"] = _row(card)["clean_abstain"] = 1_000_000_000
    for threshold in (0, 1):
        card["threshold"] = threshold
        validate_card(card)
    card["n_fraud"] = _row(card)["clean_abstain"] = 1_000_000_001
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("locate", [
    lambda c: c, _row, _cell, lambda c: _cell(c)["raw"], lambda c: _cell(c)["normalized"],
])
def test_each_required_field_is_mandatory_and_extras_are_rejected(locate):
    card = _card()
    obj = locate(card)
    for key in list(obj):
        saved = obj.pop(key)
        with pytest.raises(ValueError):
            validate_card(card)
        obj[key] = saved
    obj["untrusted"] = object()
    with pytest.raises(ValueError, match="fields"):
        validate_card(card)


@pytest.mark.parametrize("key,value", [
    ("n_caught", 5), ("clean_scored", 3), ("clean_abstain", 2), ("clean_abstain", True),
    ("clean_scored", 4.0), ("clean_recall", math.nan), ("clean_recall_upper", math.inf),
    ("clean_recall", 3 / 4), ("clean_coverage", None), ("attacks", []), ("attacks", {}),
])
def test_clean_counts_and_denominators(key, value):
    card = _card()
    _row(card)[key] = value
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("key,value", [
    ("n_eligible", 2), ("n_scored", 3), ("n_abstained", 0), ("n_evaded", 3),
    ("n_evaded", -1), ("n_evaded", True), ("n_abstained", True), ("n_scored", 2.0),
    ("status", "complete"), ("status", []), ("coverage", 1), ("evasion", 0.5),
    ("evasion_observed", 1 / 3), ("evasion_lower", 0.5), ("evasion_upper", math.nan),
])
def test_flat_inconclusive_counts_and_denominators(key, value):
    card = _card(flat=True)
    _cell(card)[key] = value
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("clean,after", [
    ([None], []), ([0.5], [None]), ([0.5], [0.9]),
    ([0.5] * 3, [0.1, 0.9, 0.9]), ([0.5] * 3 + [None, 0.1], [0.1, None, 0.9]),
])
def test_every_rate_and_alias_must_be_exact_including_null(clean, after):
    card = _card(clean=clean, after=after)
    cell = _cell(card)
    for obj in (_row(card), cell, cell["raw"], cell["normalized"]):
        for key, value in obj.items():
            if value is None or type(value) is float:
                obj[key] = 0 if value is None else math.nextafter(value, 0 if value else 1)
                with pytest.raises(ValueError):
                    validate_card(card)
                obj[key] = value


@pytest.mark.parametrize("key,value", [
    ("evasion_raw", 0.5), ("evasion_normalized", False), ("evasion_normalized", -math.inf),
    ("raw", None), ("normalized", []),
])
def test_paired_aliases_and_structure(key, value):
    card = _card()
    _cell(card)[key] = value
    with pytest.raises(ValueError):
        validate_card(card)


def test_normalized_outcomes_must_use_the_same_clean_cohort():
    card = _card()
    _cell(card)["normalized"] = summarize_attacked([0.9] * 2, 0.5)
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("declared", [None, (), "shift", [], ["shift", "shift"], [[]], ["other"]])
def test_flat_requires_distinct_matching_attack_list(declared):
    card = _card(flat=True)
    card["attacks"] = declared
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("flat", [False, True])
def test_presence_of_top_level_attacks_selects_the_only_permitted_layout(flat):
    card = _card(flat)
    if flat:
        del card["attacks"]
    else:
        card["attacks"] = ["shift"]
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("name", [1, "", " x", "x ", "a\nb", "a\x00b", "a\u202eb", "x" * 129])
@pytest.mark.parametrize("field", ["detectors", "attacks"])
def test_invalid_names(name, field):
    card = _card()
    panel = card["detectors"] if field == "detectors" else _row(card)["attacks"]
    panel[name] = panel.pop(next(iter(panel)))
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("flat", [False, True])
def test_panel_is_uniform_regardless_of_key_order(flat):
    card = _card(flat)
    attacks = _row(card)["attacks"]
    attacks["é" * 128] = deepcopy(_cell(card))
    if flat:
        card["attacks"] = list(attacks)
    other = dict(reversed(attacks.items()))
    card["detectors"]["second detector"] = {**_row(card), "attacks": other}
    validate_card(card)
    other["different"] = other.pop("shift")
    with pytest.raises(ValueError):
        validate_card(card)


@pytest.mark.parametrize("flat", [False, True])
@pytest.mark.parametrize("detectors,attacks,valid", [
    (64, 8, True), (8, 64, True), (65, 1, False), (1, 65, False), (9, 57, False),
])
def test_panel_limits_count_pairs_not_sides(flat, detectors, attacks, valid):
    card = _card(flat)
    names = [f"a{i}" for i in range(attacks)]
    if flat:
        card["attacks"] = names
    row = {**_row(card), "attacks": dict.fromkeys(names, _cell(card))}
    card["detectors"] = {f"d{i}": row for i in range(detectors)}
    if valid:
        validate_card(card)
    else:
        with pytest.raises(ValueError):
            validate_card(card)
