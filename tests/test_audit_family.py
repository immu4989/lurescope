"""Simultaneous bounds from separately pinned, synthetic Shadow audits."""

import re

import pytest
from test_label_review import cohort, event, write_log
from test_unrouted import digest, encode, load, manifest_rows, rebind

from lurescope import audit_family, unrouted, unrouted_inspection

PROTOCOL = "a" * 64
OTHER = "b" * 64
CASE_ID = re.compile(rb"case-[0-9a-f]{16}")
# One outcome per selected case, in draw order. None means no event was logged.
SITES = [
    (12, ["fraud", "uncertain", None, "benign", "benign", "benign"]),
    (3, ["benign", "fraud", "benign"]),
    (20, ["benign"] * 10),
]
BUDGET = {
    "sites": 3, "confidence_bps": 9500, "site_confidence_bps": 9834,
    "coverage_floor_bps": 9502, "unused_alpha_bps": 2,
}
TOTALS = {
    "population": 35, "sample": 19, "confirmed": 2, "unresolved": 2,
    "cleared": 15, "possible": 4, "upper_total": 14,
    "upper_fraction": {"numerator": 14, "denominator": 35},
}


def _plan(root, number, population, sample, confidence, protocol=PROTOCOL):
    site = root / f"private-site-{number}"
    site.mkdir(mode=0o700)
    bundle, _, _, _ = cohort(site, count=population, failed=int(population < 1000))
    # cohort starts numbering at zero each time. Give each frame its own namespace.
    rows = manifest_rows(bundle)
    for i, row in enumerate(rows):
        row["case_id"] = f"case-{number:04x}{i:012x}"
        if "proof" in row:
            row["proof"]["file"] = row["case_id"] + ".lureproof.json"
    rebind(bundle, rows)
    path = site / "plan.json"
    receipt = unrouted.plan(
        bundle, path, sample=sample, protocol_sha256=protocol, confidence_bps=confidence,
    )
    return path, receipt["plan_sha256"]


def _reports(plans, sites):
    pytest.importorskip("lurebench.finite_audit")
    reports = []
    for (plan, pin), (_, outcomes) in zip(plans, sites, strict=True):
        site = plan.parent
        bundle, draw = site / "cohort", site / "draw.json"
        labels, report = site / "labels.jsonl", site / "report.json"
        selected = unrouted.draw(bundle, plan, draw, expected_plan_sha256=pin)
        ids = load(draw)["case_ids"]
        assert len(set(ids)) == len(outcomes)
        labels.touch(mode=0o600)
        write_log(labels, [
            event(case, label) for case, label in zip(ids, outcomes, strict=True)
            if label is not None
        ])
        receipt = unrouted.report(
            bundle, plan, draw, labels, report, expected_plan_sha256=pin,
            expected_draw_sha256=selected["draw_sha256"], expected_labels_sha256=digest(labels),
        )
        reports.append((report, receipt["report_sha256"]))
    return reports


@pytest.fixture
def plans(tmp_path):
    # Registration order deliberately differs from path and population order.
    return [
        _plan(tmp_path, i, n, len(labels), 9834)
        for i, (n, labels) in zip((2, 0, 1), SITES, strict=True)
    ]


@pytest.fixture
def registered(tmp_path, plans):
    family = tmp_path / "family.json"
    receipt = audit_family.register(plans, family)
    assert receipt == {"family_sha256": digest(family), "budget": BUDGET}
    return family, receipt["family_sha256"]


def test_registration_freezes_original_plans_in_order(registered, plans):
    family, _ = registered
    raw = family.read_bytes()
    assert not CASE_ID.search(raw) and b"private-site-" not in raw
    assert raw == encode({
        "schema": "lurescope-unrouted-registration-v1", "budget": BUDGET,
        "plans": [load(path) for path, _ in plans],
    })


@pytest.mark.parametrize("change", [
    "wrong-pin", "duplicate-plan", "duplicate-manifest", "other-protocol", "census-confidence",
])
def test_registration_requires_separate_pinned_designs(tmp_path, plans, change):
    first, _ = plans[0]
    if change == "wrong-pin":
        plans[1] = (plans[1][0], OTHER)
    elif change == "duplicate-plan":
        plans[1] = plans[0]
    elif change == "duplicate-manifest":
        # A genuinely different plan on the same frame still reuses the same cases.
        other = tmp_path / "smaller.json"
        unrouted.plan(first.parent / "cohort", other, sample=2,
                      confidence_bps=9834, protocol_sha256=PROTOCOL)
        assert digest(other) != digest(first)
        plans[1] = other, digest(other)
    elif change == "other-protocol":
        plans[1] = _plan(tmp_path, 4, 3, 3, 9834, protocol=OTHER)
    else:
        plans[1] = _plan(tmp_path, 4, 3, 3, 9833)
    with pytest.raises(ValueError):
        audit_family.register(plans, tmp_path / "family.json")


class IntSubclass(int):
    pass


@pytest.mark.parametrize("count,confidence,level", [
    (1, 9500, 9500), (33, 9500, 9985), (2, 9999, 9999), (2, 0, 5000),
    (2, True, 5001), (2, 9500.0, 9750), (2, IntSubclass(9500), 9750),
])
def test_registration_rejects_invalid_family_budget(tmp_path, count, confidence, level):
    plans = [_plan(tmp_path, i, 1, 1, level) for i in range(count)]
    with pytest.raises(ValueError):
        audit_family.register(plans, tmp_path / "family.json", confidence_bps=confidence)


@pytest.mark.parametrize("change", [
    "bytes", "sample", "population", "confidence", "frame", "candidates", "method",
])
def test_rehash_does_not_validate_a_noncanonical_or_impossible_plan(tmp_path, plans, change):
    path, _ = plans[1]
    plan = load(path)
    if change == "sample":
        plan["sample"] = 3.0
    elif change == "population":
        plan["population"] += 1
    elif change == "confidence":
        plan["confidence_bps"] = 9834.0
    elif change == "frame":
        plan["frame"]["failed"] = True
    elif change == "candidates":
        plan["frame"].update(candidates=1001, failed=998)
    elif change == "method":
        plan["method"] = "with-replacement"
    path.write_bytes(encode(plan) + (b" " if change == "bytes" else b""))
    plans[1] = path, digest(path)
    with pytest.raises(ValueError):
        audit_family.register(plans, tmp_path / "family.json")


@pytest.fixture
def audited(registered, plans):
    family, pin = registered
    return family, pin, _reports(plans, SITES)


def test_sampled_sites_and_census_sum_limits_and_replay_exactly(tmp_path, audited):
    family, pin, reports = audited
    # 9 + 1 + 4; pooling 19 selections out of 35 at 9500 bps would give 12.
    assert [load(path)["bound"]["upper_total"] for path, _ in reports] == [9, 1, 4]
    summary = tmp_path / "summary.json"
    receipt = audit_family.report(family, reports, summary, expected_family_sha256=pin)
    expected = {
        "summary_sha256": digest(summary), "budget": BUDGET,
        "totals": TOTALS, "sources_verified": False,
    }
    assert encode(receipt) == encode(expected)
    doc = load(summary)
    raw = summary.read_bytes()
    assert raw == encode(doc)
    assert doc["schema"] == "lurescope-unrouted-family-v1"
    assert doc["family_sha256"] == pin
    assert doc["report_sha256"] == [sha for _, sha in reports]
    assert encode(doc["budget"]) == encode(BUDGET)
    assert encode(doc["totals"]) == encode(TOTALS)
    assert doc["reviews"] == {
        "benign": 15, "fraud": 2, "uncertain": 1, "missing": 1, "events": 18, "revisions": 0,
    }
    assert doc["frame"] == {
        "candidates": 38, "duplicates": 0, "failed": 3, "routed": 0, "unrouted": 35,
    }
    assert doc["sources_verified"] is False
    assert doc["disjointness_verified"] is doc["randomness_verified"] is False
    assert not CASE_ID.search(raw)
    for private in (b"private-site-", b"labeled_at", b"labels_sha256", b"source_sha256"):
        assert private not in raw
    before = {path: path.read_bytes() for path, _ in reports}
    before.update({family: family.read_bytes(), summary: raw})
    replay = audit_family.verify(family, reports, summary, expected_family_sha256=pin)
    assert encode(replay) == encode(expected)
    assert {path: path.read_bytes() for path in before} == before


@pytest.mark.parametrize("change", [
    "family-pin", "report-pin", "missing", "extra", "duplicate", "reordered",
])
def test_summary_requires_exact_ordered_membership_and_pins(tmp_path, audited, change):
    family, pin, reports = audited
    summary = tmp_path / "summary.json"
    audit_family.report(family, reports, summary, expected_family_sha256=pin)
    saved = summary.read_bytes()
    if change == "family-pin":
        pin = OTHER
    elif change == "report-pin":
        reports[-1] = reports[-1][0], OTHER
    elif change == "missing":
        reports.pop()
    elif change == "extra":
        reports.extend(_reports([_plan(tmp_path, 4, 7, 1, 9834)], [(7, [None])]))
    elif change == "duplicate":
        reports[-1] = reports[0]
    else:
        reports.reverse()
    with pytest.raises(ValueError):
        audit_family.report(family, reports, tmp_path / "new.json", expected_family_sha256=pin)
    with pytest.raises(ValueError):
        audit_family.verify(family, reports, summary, expected_family_sha256=pin)
    assert summary.read_bytes() == saved


@pytest.mark.parametrize("change", [
    "plan", "protocol", "duplicate-draw", "frame", "sample", "population", "confidence",
])
def test_individually_sound_rehashed_report_must_still_match_site(tmp_path, audited, change):
    family, pin, reports = audited
    path, _ = reports[1]
    doc = load(path)
    if change == "plan":
        doc["plan_sha256"] = OTHER
    elif change == "protocol":
        doc["protocol_sha256"] = OTHER
    elif change == "duplicate-draw":
        doc["draw_sha256"] = load(reports[0][0])["draw_sha256"]
    elif change == "frame":
        doc["frame"].update(failed=0, routed=1)
    elif change == "sample":
        doc["reviews"].update(benign=1, events=2)
        doc["bound"].update(sample=2, cleared=1, upper_total=2)
        doc["bound"]["upper_fraction"]["numerator"] = 2
    elif change == "population":
        doc["frame"].update(failed=0, unrouted=4)
        doc["bound"].update(population=4, upper_total=2,
                            upper_fraction={"numerator": 2, "denominator": 4})
    else:
        # A census has the same endpoint at either confidence.
        doc["bound"]["confidence_bps"] = 9833
    path.write_bytes(encode(doc))
    reports[1] = path, digest(path)
    unrouted_inspection.inspect_report(path, expected_report_sha256=digest(path))
    with pytest.raises(ValueError):
        audit_family.report(family, reports, tmp_path / "summary.json", expected_family_sha256=pin)


@pytest.mark.parametrize("change", [
    "too-low", "too-high", "fraction", "reviews", "missing", "float", "bool",
])
def test_rehash_cannot_authorize_bad_site_arithmetic(tmp_path, audited, change):
    family, pin, reports = audited
    path, _ = reports[2]
    doc = load(path)
    bound = doc["bound"]
    if change in ("too-low", "too-high"):
        # Both altered counts are feasible and agree with the fraction, but only 4 is exact.
        upper = 3 if change == "too-low" else 5
        bound["upper_total"] = bound["upper_fraction"]["numerator"] = upper
    elif change == "fraction":
        bound["upper_fraction"]["denominator"] = bound["sample"]
    elif change == "reviews":
        doc["reviews"]["events"] += 1
    elif change == "missing":
        doc["reviews"].update(benign=9, missing=1, events=9)
    elif change == "float":
        bound["upper_total"] = 4.0
    else:
        bound["unresolved"] = False
    path.write_bytes(encode(doc))
    reports[2] = path, digest(path)
    with pytest.raises(ValueError):
        audit_family.report(family, reports, tmp_path / "summary.json", expected_family_sha256=pin)


def test_rehashed_registration_cannot_raise_the_coverage_floor(tmp_path, audited):
    family, _, reports = audited
    doc = load(family)
    doc["budget"]["coverage_floor_bps"] += 1
    doc["budget"]["unused_alpha_bps"] += 1
    family.write_bytes(encode(doc))
    with pytest.raises(ValueError):
        audit_family.report(
            family, reports, tmp_path / "summary.json", expected_family_sha256=digest(family),
        )


@pytest.mark.parametrize("change", ["bytes", "total", "report-order", "provenance"])
def test_exact_replay_rejects_and_never_repairs_modified_summary(tmp_path, audited, change):
    family, pin, reports = audited
    summary = tmp_path / "summary.json"
    audit_family.report(family, reports, summary, expected_family_sha256=pin)
    doc = load(summary)
    if change == "total":
        doc["totals"]["upper_total"] = doc["totals"]["upper_fraction"]["numerator"] = 12
    elif change == "report-order":
        doc["report_sha256"].reverse()
    elif change == "provenance":
        doc["sources_verified"] = True
    altered = encode(doc) + (b"\n" if change == "bytes" else b"")
    summary.write_bytes(altered)
    with pytest.raises(ValueError):
        audit_family.verify(family, reports, summary, expected_family_sha256=pin)
    assert summary.read_bytes() == altered


@pytest.mark.parametrize("confidence,sites", [
    pytest.param(1, [(1, [None]), (8, ["benign"] * 7)], id="lowest-confidence"),
    # K=3 gives a tail of exactly 1/20 at the first site. One basis point changes the endpoint.
    pytest.param(9000, [(6, ["benign"] * 3), (9, ["fraud"])], id="tie"),
    pytest.param(9001, [(6, ["benign"] * 3), (9, ["fraud"])], id="above-tie"),
    pytest.param(9500, SITES, id="rounded-mixed-census"),
    pytest.param(9998, [(1000, ["uncertain", None]), (4, [None])], id="max-candidates"),
    pytest.param(9968, [(n, ["benign"] * (n // 2) + [None]) for n in range(1, 33)],
                 id="32-sites-one-bps-each"),
])
def test_real_site_reports_match_paired_family_bound(tmp_path, confidence, sites):
    producer = pytest.importorskip("lurebench.audit_family")
    level = 10_000 - (10_000 - confidence) // len(sites)
    plans = [_plan(tmp_path, i, n, len(labels), level) for i, (n, labels) in enumerate(sites)]
    family, summary = tmp_path / "family.json", tmp_path / "summary.json"
    registration = audit_family.register(plans, family, confidence_bps=confidence)
    reports = _reports(plans, sites)
    pin = registration["family_sha256"]
    receipt = audit_family.report(family, reports, summary, expected_family_sha256=pin)
    rows = [
        {"population": n, "sample": len(labels), "confirmed": labels.count("fraud"),
         "unresolved": labels.count("uncertain") + labels.count(None)}
        for n, labels in sites
    ]
    expected = producer.family_bound(rows, confidence_bps=confidence)
    assert registration["budget"] == receipt["budget"] == expected["budget"]
    assert [load(p)["bound"] for p, _ in reports] == expected["bounds"]
    assert receipt["totals"] == load(summary)["totals"] == expected["totals"]
    assert audit_family.verify(family, reports, summary, expected_family_sha256=pin) == receipt
