"""Offline, byte-bound audits of a fixed Shadow Inbox low-risk population."""

import hashlib
import importlib.util
import inspect
import json
import secrets
import shutil

import pytest

from lurescope import inbox, shadow, unrouted

HAS_PRODUCER = importlib.util.find_spec("lurebench.finite_audit") is not None
paired = pytest.mark.skipif(not HAS_PRODUCER, reason="requires paired finite-audit producer")
PROTOCOL = hashlib.sha256(b"synthetic fixed-size audit and review protocol").hexdigest()
LOW = [f"case-{i:016x}" for i in range(1, 9)]
REVIEW, HIGH, FAILED = (f"case-{i:016x}" for i in (9, 10, 11))
OFFSETS = [7, 6, 0, 4, 1, 1, 1, 0]
ORDER = [LOW[i] for i in (7, 0, 2, 1, 5, 6, 3, 4)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def event(case_id, label, **updates):
    return {
        "schema": shadow.SHADOW_LABEL_SCHEMA,
        "schema_version": 1,
        "labeled_at": "2026-10-01T12:00:00Z",
        "case_id": case_id,
        "label": label,
        "reason_code": "other",
        **updates,
    }


def lines(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


@pytest.fixture(scope="module")
def source(tmp_path_factory):
    """Generate actual minimized evidence once, with deliberately unsorted IDs."""
    root = tmp_path_factory.mktemp("synthetic-shadow")
    export = root / "export"
    export.mkdir()
    messages = [f"Subject: Calendar {i}\n\nPRIVATE-AGENDA for Tuesday.".encode() for i in range(8)]
    messages.extend([
        b"Subject: Invoice\n\nFor discussion.",
        b"Subject: Urgent invoice\n\nPlease verify your account.",
        b"From: nobody@example.invalid\n\n",  # No scoreable text.
        messages[0],
    ])
    for index, raw in enumerate(messages):
        (export / f"{index:02d}.eml").write_bytes(raw)
    bundle = root / "bundle"
    case_ids = iter([*reversed(LOW), REVIEW, HIGH, FAILED])
    with pytest.MonkeyPatch.context() as patch:
        patch.delenv("LURESCOPE_POLICY_ENFORCEMENT", raising=False)
        patch.delenv("LURESCOPE_POLICY_PATH", raising=False)
        patch.delenv("LURESCOPE_POLICY_SHA256", raising=False)
        patch.setattr(inbox, "_new_case_id", lambda known: next(case_ids))
        run = shadow.run_shadow_inbox([export], bundle, detector_name="heuristic-v0", threshold=0.5)
    assert run.discovery.duplicate_count == run.failed_count == 1
    assert run.inbox.summary["risk_counts"] == {"low": 8, "review": 1, "high": 1}
    assert [item.case_id for item in run.inbox.items if item.risk_tier == "low"] == LOW[::-1]
    return bundle


@pytest.fixture
def bundle(source, tmp_path):
    return shutil.copytree(source, tmp_path / "bundle")


def load(path):
    return json.loads(path.read_bytes())


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def manifest_rows(bundle):
    return [json.loads(line) for line in (bundle / "manifest.jsonl").read_bytes().splitlines()]


def rebind(bundle, rows):
    manifest = bundle / "manifest.jsonl"
    manifest.write_bytes(b"".join(encode(row) for row in rows))
    summary = bundle / "summary.json"
    summary.write_bytes(encode(load(summary) | {"manifest_sha256": digest(manifest)}))


def test_plan_commits_to_raw_evidence_and_fixed_design_not_pilot_reviews(bundle, tmp_path):
    pilot = bundle / "analyst-labels.jsonl"
    pilot.write_bytes(b"not a valid pilot log\n")
    path = tmp_path / "plan"
    receipt = unrouted.plan(bundle, path, sample=1, protocol_sha256=PROTOCOL)
    assert receipt == {"population": 8, "sample": 1, "plan_sha256": digest(path)}
    design = load(path)
    assert design["confidence_bps"] == 9500
    assert design["protocol_sha256"] == PROTOCOL
    assert design["frame"] == {
        "candidates": 12, "duplicates": 1, "failed": 1, "routed": 2, "unrouted": 8,
    }
    assert design["source_sha256"] == {
        "run": digest(bundle / "shadow-run.json"),
        "summary": digest(bundle / "summary.json"),
        "manifest": digest(bundle / "manifest.jsonl"),
    }
    pilot.write_bytes(lines(event(LOW[0], "fraud")))
    second = tmp_path / "second"
    assert unrouted.plan(bundle, second, sample=1, protocol_sha256=PROTOCOL) == receipt
    assert second.read_bytes() == path.read_bytes()


class IntSubclass(int):
    pass


@pytest.mark.parametrize("override", [
    {"sample": n} for n in (0, 9, True, 1.0, "1", IntSubclass(1))
] + [
    {"confidence_bps": bp} for bp in (0, 10000, True, 9500.0, IntSubclass(9500))
] + [
    {"protocol_sha256": pin}
    for pin in (None, PROTOCOL.upper(), PROTOCOL[:-1], PROTOCOL + "\n", "g" * 64, PROTOCOL.encode())
])
def test_plan_rejects_invalid_design_before_publication(bundle, tmp_path, override):
    path = tmp_path / "plan"
    options = {"sample": 5, "protocol_sha256": PROTOCOL} | override
    with pytest.raises(ValueError):
        unrouted.plan(bundle, path, **options)
    assert not path.exists()


@pytest.mark.parametrize(("size", "confidence"), [(1, 1), (1000, 9999), (1001, 9500)])
def test_shadow_population_limits_are_independent_of_sample_size(
    bundle, tmp_path, monkeypatch, size, confidence
):
    # Scale the minimized low-risk evidence without scoring a thousand messages.
    template = manifest_rows(bundle)[0]
    rows = []
    for i in range(1, size + 1):
        case = f"case-{i:016x}"
        proof = template["proof"] | {"file": f"{case}.lureproof.json"}
        rows.append(template | {"case_id": case, "input_index": i, "proof": proof})
    run, summary = bundle / "shadow-run.json", bundle / "summary.json"
    run.write_bytes(encode(load(run) | {
        "candidate_count": size, "unique_count": size, "duplicate_count": 0,
        "source_type_counts": {"eml": size}, "unique_source_type_counts": {"eml": size},
    }))
    summary.write_bytes(encode(load(summary) | {
        "input_count": size, "processed_count": size, "failed_count": 0,
        "risk_counts": {"low": size, "review": 0, "high": 0},
    }))
    rebind(bundle, rows)
    plan, draw = tmp_path / "plan", tmp_path / "draw"
    if size > 1000:
        with pytest.raises(ValueError):
            unrouted.plan(bundle, plan, sample=1, protocol_sha256=PROTOCOL)
        return
    unrouted.plan(bundle, plan, sample=size, protocol_sha256=PROTOCOL, confidence_bps=confidence)
    assert load(plan)["confidence_bps"] == confidence
    monkeypatch.setattr(secrets, "randbelow", lambda limit: 0)
    receipt = unrouted.draw(bundle, plan, draw, expected_plan_sha256=digest(plan))
    assert load(draw)["case_ids"] == [row["case_id"] for row in rows]
    assert unrouted.verify_draw(
        bundle, plan, draw, expected_plan_sha256=digest(plan), expected_draw_sha256=digest(draw)
    ) == receipt


@pytest.mark.parametrize("change", [
    "run", "summary", "stale-hash", "risk-counts", "bool-count", "duplicate-id",
    "duplicate-index", "gap", "downgraded-risk", "no-low",
])
def test_plan_requires_a_consistent_shadow_frame(bundle, tmp_path, change):
    run = bundle / "shadow-run.json"
    summary_path = bundle / "summary.json"
    summary = load(summary_path)
    rows = manifest_rows(bundle)
    if change == "run":
        run.write_bytes(encode(load(run) | {"duplicate_count": 0}))
    elif change == "summary":
        summary["processed_count"] += 1
    elif change == "stale-hash":
        rows[0]["proof"]["statement_sha256"] = "f" * 64
    elif change == "risk-counts":
        summary["risk_counts"].update(low=9, review=0)
    elif change == "bool-count":
        summary["risk_counts"]["review"] = True
    elif change == "duplicate-id":
        rows[1]["case_id"] = rows[0]["case_id"]
        rows[1]["proof"]["file"] = rows[0]["proof"]["file"]
    elif change == "duplicate-index":
        rows[1]["input_index"] = rows[0]["input_index"]
    elif change == "gap":
        rows[0]["input_index"] = len(rows) + 1
    elif change == "downgraded-risk":
        rows[0]["assessment"]["evidence_codes"] = ["executable_attachment"]
    elif change == "no-low":
        for row in rows[:8]:
            row.update(risk_tier="review", recommended_action="hold_and_verify_sender")
        summary["risk_counts"].update(low=0, review=9)
    summary_path.write_bytes(encode(summary))
    if change == "stale-hash":
        (bundle / "manifest.jsonl").write_bytes(lines(*rows))
    else:
        rebind(bundle, rows)
    path = tmp_path / "plan"
    with pytest.raises(ValueError):
        unrouted.plan(bundle, path, sample=1, protocol_sha256=PROTOCOL)
    assert not path.exists()


def fixed_draw(bundle, plan_path, draw_path, monkeypatch, sample):
    # Repeatedly hit the last remaining slot: its occupant changes after each swap.
    calls = []

    def choose(limit):
        calls.append(limit)
        return OFFSETS[len(calls) - 1]

    monkeypatch.setattr(secrets, "randbelow", choose)
    receipt = unrouted.draw(bundle, plan_path, draw_path, expected_plan_sha256=digest(plan_path))
    assert calls == list(range(8, 8 - sample, -1))
    monkeypatch.setattr(secrets, "randbelow", lambda n: pytest.fail("unexpected redraw"))
    return receipt


@pytest.mark.parametrize("sample", [1, 5, 8])
def test_forward_swaps_start_from_sorted_low_ids_and_replay_without_rng(
    bundle, tmp_path, monkeypatch, sample
):
    plan, draw = tmp_path / "plan", tmp_path / "draw"
    unrouted.plan(bundle, plan, sample=sample, protocol_sha256=PROTOCOL)
    receipt = fixed_draw(bundle, plan, draw, monkeypatch, sample)
    assert receipt == {"population": 8, "sample": sample, "draw_sha256": digest(draw)}
    selection = load(draw)
    assert selection["schema"] == "lurescope-unrouted-draw-v1"
    assert selection["plan_sha256"] == digest(plan)
    assert selection["offsets"] == OFFSETS[:sample]
    assert all(type(n) is int for n in selection["offsets"])
    assert selection["case_ids"] == ORDER[:sample]
    assert unrouted.verify_draw(
        bundle, plan, draw, expected_plan_sha256=digest(plan), expected_draw_sha256=digest(draw)
    ) == receipt


@pytest.fixture
def planned(bundle, tmp_path):
    path = tmp_path / "plan"
    unrouted.plan(bundle, path, sample=5, protocol_sha256=PROTOCOL, confidence_bps=6250)
    return path


@pytest.fixture
def drawn(bundle, planned, tmp_path, monkeypatch):
    path = tmp_path / "draw"
    fixed_draw(bundle, planned, path, monkeypatch, 5)
    return bundle, planned, path


@pytest.fixture
def pins(drawn):
    _, plan, draw = drawn
    return {"expected_plan_sha256": digest(plan), "expected_draw_sha256": digest(draw)}


@pytest.mark.parametrize("name", ["shadow-run.json", "summary.json", "manifest.jsonl"])
def test_equivalent_reencoded_shadow_evidence_breaks_the_frozen_plan(drawn, pins, tmp_path, name):
    bundle, plan, _ = drawn
    path = bundle / name
    original = digest(path)
    if name == "manifest.jsonl":
        rebind(bundle, manifest_rows(bundle))
    else:
        path.write_bytes(path.read_bytes() + b"\n")
    assert digest(path) != original
    # The modified bundle is valid in its own right but not under the old plan.
    fresh = tmp_path / "fresh"
    unrouted.plan(bundle, fresh, sample=5, protocol_sha256=PROTOCOL, confidence_bps=6250)
    assert digest(plan) != digest(fresh)
    with pytest.raises(ValueError):
        unrouted.draw(bundle, plan, tmp_path / "other", expected_plan_sha256=digest(plan))
    with pytest.raises(ValueError):
        unrouted.verify_draw(*drawn, **pins)


@pytest.mark.parametrize("change", [
    "frame", "hash", "method", "schema", "sample", "confidence", "protocol", "extra", "bytes",
])
def test_repinning_a_forged_plan_cannot_authorize_a_draw(bundle, planned, tmp_path, change):
    value = load(planned)
    assert encode(value) == planned.read_bytes()
    if change == "frame":
        value["frame"]["failed"] = True  # True compares equal to 1.
    elif change == "hash":
        value["source_sha256"]["manifest"] = "0" * 64
    elif change == "method":
        value["method"] = "with-replacement"
    elif change == "schema":
        value["schema"] = "other"
    elif change == "sample":
        value["sample"] = True
    elif change == "confidence":
        value["confidence_bps"] = 10000
    elif change == "protocol":
        value["protocol_sha256"] = PROTOCOL.upper()
    elif change == "extra":
        value["preferred_case"] = LOW[0]
    planned.write_bytes(encode(value) + (b" " if change == "bytes" else b""))
    draw = tmp_path / "draw"
    with pytest.raises(ValueError):
        unrouted.draw(bundle, planned, draw, expected_plan_sha256=digest(planned))
    assert not draw.exists()


@pytest.fixture
def review(drawn, tmp_path):
    labels = tmp_path / "sample-labels.jsonl"
    labels.touch(mode=0o600)
    return *drawn, labels, tmp_path / "report"


@pytest.mark.parametrize("operation", [unrouted.report, unrouted.verify])
def test_protected_final_log_digest_is_a_required_keyword(operation):
    parameter = inspect.signature(operation).parameters["expected_labels_sha256"]
    assert parameter.kind == inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize(
    "alter",
    [lambda pin: None, lambda pin: "0" * 64, str.upper, lambda pin: pin + "\n", str.encode],
    ids=["none", "wrong", "uppercase", "newline", "bytes"],
)
def test_report_rejects_wrong_log_pin_before_processing_reviews(review, pins, monkeypatch, alter):
    *_, labels, output = review
    labels.write_bytes(lines(event(ORDER[0], "benign")))
    bad = alter(digest(labels))

    def forbidden(*args, **kwargs):
        pytest.fail("analyst events parsed before checking their protected digest")

    monkeypatch.setattr(unrouted, "parse_analyst_labels", forbidden)
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=bad, **pins)
    assert not output.exists()


def test_report_rejects_rollback_to_a_valid_benign_log(review, pins):
    *_, labels, output = review
    old = lines(event(ORDER[0], "benign"))
    labels.write_bytes(old + lines(event(ORDER[0], "fraud")))
    final_pin = digest(labels)
    labels.write_bytes(old)
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=final_pin, **pins)
    assert not output.exists()


@paired
def test_matching_old_report_and_benign_log_cannot_override_pinned_fraud_revision(
    review, pins, monkeypatch
):
    *_, labels, output = review
    old = lines(event(ORDER[0], "benign"))
    labels.write_bytes(old)
    previous_pin = digest(labels)
    previous = unrouted.report(*review, expected_labels_sha256=previous_pin, **pins)
    labels.write_bytes(old + lines(event(ORDER[0], "fraud")))
    final_pin = digest(labels)
    labels.write_bytes(old)
    assert unrouted.verify(*review, expected_labels_sha256=previous_pin, **pins) == previous

    def forbidden(*args, **kwargs):
        pytest.fail("rolled-back log parsed during verification")

    monkeypatch.setattr(unrouted, "parse_analyst_labels", forbidden)
    with pytest.raises(ValueError):
        unrouted.verify(*review, expected_labels_sha256=final_pin, **pins)
    assert digest(output) == previous["report_sha256"]


@pytest.mark.parametrize("field", ["expected_plan_sha256", "expected_draw_sha256"])
@pytest.mark.parametrize("bad", ["0" * 64, None, PROTOCOL.upper(), PROTOCOL + "\n"])
def test_replay_and_report_require_separately_retained_pins(review, pins, tmp_path, field, bad):
    bundle, plan, draw, labels, report = review
    wrong = pins | {field: bad}
    if field == "expected_plan_sha256":
        with pytest.raises(ValueError):
            unrouted.draw(bundle, plan, tmp_path / "other", expected_plan_sha256=bad)
    with pytest.raises(ValueError):
        unrouted.verify_draw(bundle, plan, draw, **wrong)
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=digest(labels), **wrong)
    assert not report.exists()


@pytest.mark.parametrize("updates", [
    {"case_ids": ORDER[:5][::-1]},
    {"case_ids": [*ORDER[:4], ORDER[0]]},
    {"case_ids": [*ORDER[:4], ORDER[5]]},  # Eligible but not selected.
    {"case_ids": [*ORDER[:4], HIGH]},
    {"offsets": OFFSETS[:4]},
    {"offsets": OFFSETS[:6]},
    {"offsets": [7, 6, False, 4, 1]},
    {"offsets": [7, 6, 0.0, 4, 1]},
    {"offsets": [7, 6, 0, 4, 4]},  # Upper endpoint at i=4 is excluded.
    {"offsets": [7, 6, 0, 4, -1]},
    {"offsets": [7, 6, 0, 4, 0]},  # Valid choices but wrong transcript.
    {"plan_sha256": "f" * 64},
    {"schema": "lurescope-unrouted-plan-v1"},
    {"extra": "private"},
    {},  # Same data, noncanonical bytes.
])
def test_rehashing_a_bad_draw_does_not_bypass_selection_replay(review, pins, updates):
    bundle, plan, draw, labels, report = review
    original = load(draw)
    assert encode(original) == draw.read_bytes()
    draw.write_bytes(encode(original | updates) + (b"" if updates else b"\n"))
    changed = pins | {"expected_draw_sha256": digest(draw)}
    with pytest.raises(ValueError):
        unrouted.verify_draw(bundle, plan, draw, **changed)
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=digest(labels), **changed)
    assert not report.exists()


def test_draw_cannot_be_moved_to_a_new_valid_protocol_even_if_plan_re_pinned(drawn, pins):
    bundle, _, draw = drawn
    other = draw.with_name("other-plan")
    unrouted.plan(bundle, other, sample=5, protocol_sha256="b" * 64, confidence_bps=6250)
    updated = pins | {"expected_plan_sha256": digest(other)}
    with pytest.raises(ValueError):
        unrouted.verify_draw(bundle, other, draw, **updated)


@pytest.mark.parametrize("case_id", [ORDER[5], REVIEW, HIGH, FAILED, "case-ffffffffffffffff"])
def test_log_is_restricted_to_this_draw_even_for_valid_pilot_cases(review, pins, case_id):
    *_, labels, report = review
    labels.write_bytes(lines(event(case_id, "benign"), event(ORDER[0], "fraud")))
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=digest(labels), **pins)
    assert not report.exists()


@pytest.mark.parametrize("bad", [
    b"\xff\n",
    b"{\n",
    b"[]\n",
    b'{"label":"fraud",' + lines(event(ORDER[0], "benign"))[1:],
    lines(event(ORDER[0], "benign", notes="PRIVATE-AGENDA")),
    lines(event(ORDER[0], "benign", schema_version=True)),
    lines(event(ORDER[0], "benign", reason_code="free-text")),
    lines(event(ORDER[0], "fraud", labeled_at="2026-10-01T00:00:00")),
    lines(event(ORDER[0], "missing")),
], ids=["utf8", "json", "array", "duplicate", "notes", "version", "reason", "time", "label"])
def test_invalid_event_cannot_be_hidden_by_a_valid_revision(review, pins, bad):
    *_, labels, report = review
    labels.write_bytes(bad + lines(event(ORDER[0], "benign")))
    with pytest.raises(ValueError):
        unrouted.report(*review, expected_labels_sha256=digest(labels), **pins)
    assert not report.exists()


@pytest.mark.parametrize("hardlink", [False, True], ids=["direct", "hardlink"])
def test_pilot_log_is_not_a_dedicated_sample_log(drawn, pins, tmp_path, hardlink):
    pilot = drawn[0] / "analyst-labels.jsonl"
    pilot.write_bytes(lines(event(ORDER[0], "fraud")))
    labels = pilot
    if hardlink:
        labels = tmp_path / "alias.jsonl"
        labels.hardlink_to(pilot)
        assert labels.samefile(pilot)
    output = tmp_path / "report"
    with pytest.raises(ValueError):
        unrouted.report(*drawn, labels, output, expected_labels_sha256=digest(labels), **pins)
    assert not output.exists()


@pytest.mark.skipif(HAS_PRODUCER, reason="checks the actual pinned producer's missing API")
def test_report_requires_paired_producer_and_has_no_fallback(review, pins):
    *_, labels, output = review
    with pytest.raises(ImportError):
        unrouted.report(*review, expected_labels_sha256=digest(labels), **pins)
    assert not output.exists()


@paired
def test_real_report_and_read_only_replay_use_last_physical_event_and_keep_missing(review, pins):
    bundle, plan, draw, labels, output = review
    # A pilot review must not resolve the fifth sampled case.
    (bundle / "analyst-labels.jsonl").write_bytes(lines(event(ORDER[4], "benign")))
    labels.write_bytes(lines(
        event(ORDER[0], "fraud"),
        event(ORDER[1], "fraud", reason_code="confirmed_external"),
        event(ORDER[0], "uncertain"),
        event(ORDER[2], "uncertain"),
        event(ORDER[3], "benign"),
        event(ORDER[0], "benign", labeled_at="2000-01-01T00:00:00Z"),
    ))
    before = {p: p.read_bytes() for p in [*bundle.iterdir(), plan, draw, labels]}
    protected = pins | {"expected_labels_sha256": digest(labels)}
    receipt = unrouted.report(*review, **protected)
    # Of 56 samples of size five, 20 have <=3 events at K=6, and 40 at K=5.
    # Only the latter clears the strict 3/8 cutoff. This is a total, not a remainder.
    bound = {
        "schema": "lurebench-finite-audit-v1",
        "population": 8, "sample": 5, "confirmed": 1, "unresolved": 2, "cleared": 2,
        "possible": 3, "confidence_bps": 6250, "upper_total": 5,
        "upper_fraction": {"numerator": 5, "denominator": 8},
    }
    assert receipt == {"report_sha256": digest(output), "bound": bound}
    result = load(output)
    assert result["reviews"] == {
        "fraud": 1, "benign": 2, "uncertain": 1, "missing": 1, "events": 6, "revisions": 2,
    }
    assert encode(result["bound"]) == encode(bound)
    assert result["plan_sha256"] == digest(plan)
    assert result["draw_sha256"] == digest(draw)
    assert result["labels_sha256"] == digest(labels)
    assert result["protocol_sha256"] == PROTOCOL
    for private in ("case-", "PRIVATE-AGENDA", "confirmed_external", "labeled_at", str(bundle)):
        assert private not in json.dumps(result)
    before[output] = output.read_bytes()
    assert unrouted.verify(*review, **protected) == receipt
    assert {path: path.read_bytes() for path in before} == before


@paired
@pytest.mark.parametrize(("label", "unresolved", "upper"), [
    (None, 5, 8), ("uncertain", 5, 8), ("benign", 0, 0),
])
def test_empty_uncertain_and_clean_logs_are_not_interchangeable(
    review, pins, label, unresolved, upper
):
    from lurebench.finite_audit import audit_bound

    *_, labels, output = review
    if label:
        labels.write_bytes(lines(*(event(case, label) for case in ORDER[:5])))
    protected = pins | {"expected_labels_sha256": digest(labels)}
    receipt = unrouted.report(*review, **protected)
    assert receipt["bound"] == audit_bound(8, 5, 0, unresolved, 6250)
    # Clean sample: P(X=0 | K=1) = 3/8 exactly, so K=1 must be excluded.
    assert receipt["bound"]["upper_total"] == upper
    assert load(output)["reviews"] == {
        "fraud": 0, "benign": 5 if label == "benign" else 0,
        "uncertain": 5 if label == "uncertain" else 0, "missing": 0 if label else 5,
        "events": 5 if label else 0, "revisions": 0,
    }
    assert unrouted.verify(*review, **protected) == receipt


@paired
@pytest.mark.parametrize("change", [
    "labels-bytes", "labels-rebound", "report-bytes", "bound", "reviews", "extra",
    "expected_plan_sha256", "expected_draw_sha256", "expected_labels_sha256",
])
def test_verify_recomputes_all_report_bytes_and_never_repairs_them(review, pins, change):
    *_, labels, output = review
    labels.write_bytes(lines(event(ORDER[0], "benign")))
    protected = pins | {"expected_labels_sha256": digest(labels)}
    unrouted.report(*review, **protected)
    report = load(output)
    assert encode(report) == output.read_bytes()
    if change == "labels-bytes":
        labels.write_bytes(labels.read_bytes() + b"\n")  # Same decisions; different log.
    elif change == "labels-rebound":
        labels.write_bytes(lines(event(ORDER[0], "fraud")))
        report["labels_sha256"] = digest(labels)
    elif change == "bound":
        report["bound"]["upper_total"] -= 1
        report["bound"]["upper_fraction"]["numerator"] -= 1
    elif change == "reviews":
        report["reviews"]["benign"] = True
    elif change == "extra":
        report["case_ids"] = ORDER[:5]
    elif change.startswith("expected_"):
        protected[change] = "0" * 64
    if change in ("labels-bytes", "labels-rebound"):
        # Even with a fresh pin, replay must detect the stale report itself.
        protected["expected_labels_sha256"] = digest(labels)
    output.write_bytes(encode(report) + (b" " if change == "report-bytes" else b""))
    before = output.read_bytes()
    with pytest.raises(ValueError):
        unrouted.verify(*review, **protected)
    assert output.read_bytes() == before


@paired
def test_another_valid_draw_cannot_reuse_the_witnessed_pin_or_the_report(review, pins):
    bundle, plan, draw, labels, _ = review
    label_pin = digest(labels)  # Empty log: identical counts for either draw.
    unrouted.report(*review, expected_labels_sha256=label_pin, **pins)
    alternate = load(draw) | {"offsets": [0] * 5, "case_ids": LOW[:5]}
    draw.write_bytes(encode(alternate))
    with pytest.raises(ValueError):
        unrouted.verify_draw(bundle, plan, draw, **pins)
    updated = pins | {"expected_draw_sha256": digest(draw)}
    assert unrouted.verify_draw(bundle, plan, draw, **updated)["draw_sha256"] == digest(draw)
    with pytest.raises(ValueError):
        unrouted.verify(*review, expected_labels_sha256=label_pin, **updated)
