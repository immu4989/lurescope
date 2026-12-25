"""Exact sampling checks on synthetic Shadow populations."""

import hashlib
import json
import secrets
from collections import Counter
from itertools import combinations, permutations, product
from math import factorial
from types import SimpleNamespace

import pytest
from test_label_review import cohort, event, write_log

from lurescope import unrouted
from lurescope.inbox import MAX_INBOX_MESSAGES


@pytest.mark.parametrize("population", range(1, 7))
def test_selection_is_uniform_over_ordered_draws_and_subsets(population):
    cases = [f"case-{i:016x}" for i in range(population)]
    study = SimpleNamespace(cases=cases.copy())
    for sample in range(1, population + 1):
        ordered, subsets = Counter(), Counter()
        # Each legal transcript has the same probability under uniform randbelow.
        for offsets in product(*(range(population - i) for i in range(sample))):
            draw = unrouted._selection(study, {"sample": sample}, "a" * 64, list(offsets))
            ordered[tuple(draw["case_ids"])] += 1
            subsets[tuple(sorted(draw["case_ids"]))] += 1
        assert ordered == Counter(permutations(cases, sample))
        assert subsets == {group: factorial(sample) for group in combinations(cases, sample)}


def test_shadow_limit_census_replays_to_observed_fraud_count(tmp_path, monkeypatch):
    pytest.importorskip("lurebench.finite_audit")
    size = MAX_INBOX_MESSAGES
    assert size == 1000
    bundle, labels, _, ids = cohort(tmp_path, count=size, failed=0)
    plan, draw, report = tmp_path / "plan", tmp_path / "draw", tmp_path / "report"
    design = unrouted.plan(bundle, plan, sample=size, protocol_sha256="b" * 64)
    pins = {"expected_plan_sha256": design["plan_sha256"]}
    # Always choosing the final slot rotates the sorted frame right by one.
    with monkeypatch.context() as patch:
        patch.setattr(secrets, "randbelow", lambda limit: limit - 1)
        receipt = unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = receipt["draw_sha256"]
    transcript = json.loads(draw.read_bytes())
    assert transcript["offsets"] == list(range(size - 1, -1, -1))
    assert transcript["case_ids"] == ids[-1:] + ids[:-1]
    assert unrouted.verify_draw(bundle, plan, draw, **pins) == receipt

    fraud = {ids[0], ids[size // 2], ids[-1]}
    labels.chmod(0o600)
    write_log(labels, [event(case, "fraud" if case in fraud else "benign") for case in ids])
    pins["expected_labels_sha256"] = hashlib.sha256(labels.read_bytes()).hexdigest()
    result = unrouted.report(bundle, plan, draw, labels, report, **pins)
    bound = result["bound"]
    assert bound["population"] == bound["sample"] == size
    assert bound["confirmed"] == bound["upper_total"] == len(fraud)
    assert unrouted.verify(bundle, plan, draw, labels, report, **pins) == result
