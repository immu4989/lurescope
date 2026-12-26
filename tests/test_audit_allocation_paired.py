"""Follow a fixed LureBench allocation through synthetic LureScope site audits."""

import secrets

import pytest
from test_audit_family import _plan, _reports
from test_unrouted import digest, encode, load

from lurescope import audit_family


def _design(root):
    allocator = pytest.importorskip("lurebench.audit_allocation")
    sites = [
        {"population": 12, "capacity": 9, "reserve": 2},
        {"population": 5, "capacity": 5, "reserve": 1},
        {"population": 20, "capacity": 13, "reserve": 0},
    ]
    allocation = allocator.allocate_reviews(sites, max_total=11, confidence_bps=9000)
    assert allocation["feasible"] is True
    # (8, 4, 9) and (8, 5, 8) also cost 21 reviews. Preserve the chosen site order.
    assert [site["sample"] for site in allocation["sites"]] == [7, 5, 9]
    assert allocation["projected_upper_total"] == 11
    budget = allocation["budget"]
    plans = [
        _plan(root, i, site["population"], site["sample"], budget["site_confidence_bps"])
        for i, site in zip((2, 0, 1), allocation["sites"], strict=True)
    ]
    family = root / "family.json"
    registration = audit_family.register(plans, family, confidence_bps=9000)
    assert registration["budget"] == budget
    pin = registration["family_sha256"]
    limits = [{"capacity": s["capacity"], "reserve": s["reserve"]} for s in sites]
    assessment = audit_family.assess(family, limits, expected_family_sha256=pin, max_total=11)
    assert digest(family) == pin
    assert encode(assessment) == encode({
        "schema": "lurescope-unrouted-assessment-v1", "family_sha256": pin,
        "budget": budget, "max_total": 11, "within_capacity": True,
        "within_target": True, "ready": True, "reviews": allocation["minimum_reviews"],
        "projected_upper_total": allocation["projected_upper_total"],
        "sites": allocation["sites"], "optimality_verified": False, "sources_verified": False,
    })
    return plans, family, pin, assessment


@pytest.mark.parametrize("second,third,upper", [
    pytest.param("benign", "benign", 10, id="below-reserve"),
    pytest.param(None, "benign", 11, id="at-reserves"),
    # Moving a missing review off the census keeps three possible events overall
    # but exceeds the last site's zero reserve. Reserves cannot be pooled.
    pytest.param("benign", None, 13, id="over-one-site-reserve"),
])
def test_registered_projection_and_review_outcome(tmp_path, monkeypatch, second, third, upper):
    producer = pytest.importorskip("lurebench.audit_family")
    with monkeypatch.context() as pre_draw:
        pre_draw.setattr(secrets, "randbelow", lambda _: pytest.fail("draw before assessment"))
        plans, family, pin, assessment = _design(tmp_path)

    outcomes = [
        (12, ["fraud", "uncertain"] + ["benign"] * 5),
        (5, [second] + ["benign"] * 4),
        (20, [third] + ["benign"] * 8),
    ]
    reports = _reports(plans, outcomes)
    summary = tmp_path / "summary.json"
    receipt = audit_family.report(family, reports, summary, expected_family_sha256=pin)
    rows = [
        {"population": n, "sample": len(labels), "confirmed": labels.count("fraud"),
         "unresolved": labels.count("uncertain") + labels.count(None)}
        for n, labels in outcomes
    ]
    expected = producer.family_bound(rows, confidence_bps=9000)
    bounds = [load(path)["bound"] for path, _ in reports]
    result = load(summary)
    missing = (second, third).count(None)
    assert result["reviews"] == {
        "fraud": 1, "uncertain": 1, "missing": missing, "benign": 19 - missing,
        "events": 21 - missing, "revisions": 0,
    }
    assert bounds == expected["bounds"]
    assert receipt["budget"] == expected["budget"] == assessment["budget"]
    assert receipt["totals"] == result["totals"] == expected["totals"]
    assert receipt["totals"]["sample"] == assessment["reviews"]
    assert receipt["totals"]["upper_total"] == upper
    assert audit_family.verify(family, reports, summary, expected_family_sha256=pin) == receipt

    sites = assessment["sites"]
    if third is None:
        assert result["totals"]["possible"] == sum(site["reserve"] for site in sites)
        assert bounds[2]["possible"] > sites[2]["reserve"]
        assert result["totals"]["upper_total"] > assessment["projected_upper_total"]
    else:
        for bound, site in zip(bounds, sites, strict=True):
            assert bound["possible"] <= site["reserve"]
            assert bound["upper_total"] <= site["upper_total"]
        assert result["totals"]["upper_total"] <= assessment["projected_upper_total"]
