"""Check data-only default scoring from a trusted local wheel, outside checkout.

Run in a fresh interpreter after installing the wheel with --no-deps --target.
No providers, downloads, model deserialization, or production traffic are used.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import io
import json
import math
import os
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch


class ForbidModelFrameworks:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"pickle", "joblib", "sklearn", "numpy", "torch"}:
            raise ImportError("executable model framework forbidden in portable serving check")
        return None


class SyntheticTerminal(io.StringIO):
    def isatty(self):
        return True


def _plan_unrouted(work, subject, population, sample, **plan_options):
    from lurescope import shadow, unrouted

    source, bundle = work / "notices", work / "shadow"
    source.mkdir(parents=True)
    for i in range(population):
        (source / f"{i}.eml").write_bytes(f"Subject: {subject} {i}\n\nCalendar notes.".encode())
    shadow.run_shadow_inbox([source], bundle, detector_name="heuristic-v0", threshold=.5)
    plan = work / "plan"
    design = unrouted.plan(bundle, plan, sample=sample, protocol_sha256="a" * 64, **plan_options)
    if design["population"] != population:
        raise ValueError("installed audit frame lost synthetic cases")
    return plan, design["plan_sha256"]


def _review_unrouted(plan, plan_pin, answers):
    from lurescope import unrouted, unrouted_inspection
    from lurescope.cli import main

    work = plan.parent
    bundle, draw, log = work / "shadow", work / "draw", work / "sample.jsonl"
    pins = {"expected_plan_sha256": plan_pin}
    drawn = unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = drawn["draw_sha256"]
    if unrouted.verify_draw(bundle, plan, draw, **pins) != drawn:
        raise ValueError("installed sample selection did not reproduce")
    stdout = io.StringIO()
    with (patch.object(sys, "stdin", SyntheticTerminal(answers)),
          contextlib.redirect_stderr(SyntheticTerminal()), contextlib.redirect_stdout(stdout)):
        status = main([
            "audit-unrouted", "record", str(bundle), "--plan", str(plan),
            "--expected-plan-sha256", plan_pin, "--draw", str(draw),
            "--expected-draw-sha256", drawn["draw_sha256"], "--out", str(log),
        ])
    if status or "case-" in stdout.getvalue():
        raise ValueError("installed sample recording failed")
    pins["expected_labels_sha256"] = json.loads(stdout.getvalue())["labels_sha256"]
    inputs = bundle, plan, draw, log, work / "bound"
    result = unrouted.report(*inputs, **pins)
    checked = unrouted_inspection.inspect_report(
        inputs[-1], expected_report_sha256=result["report_sha256"],
    )
    if checked["sources_verified"] is not False or checked["bound"] != result["bound"]:
        raise ValueError("installed aggregate inspection misstates source verification")
    if result != unrouted.verify(*inputs, **pins):
        raise ValueError("installed sample audit did not reproduce")
    return (inputs[-1], result["report_sha256"]), checked["bound"]


def _check_unrouted(work):
    """A fixed six-case frame, real draw, two clean judgments and one missing."""
    from lurebench.routing_bounds import routing_bounds

    from lurescope.cli import main

    plan, plan_pin = _plan_unrouted(work, "Library", 6, 3)
    (report, report_pin), bound = _review_unrouted(plan, plan_pin, "b\nb\nq\n")
    if bound["upper_total"] != 4 or bound["unresolved"] != 1:
        raise ValueError("installed sample audit lost a missing review")

    routed = work / "routed.jsonl"
    routed.touch(mode=0o600, exist_ok=False)
    args = [
        "audit-unrouted", "routing", str(work / "shadow"), "--plan", str(plan),
        "--draw", str(work / "draw"), "--labels", str(work / "sample.jsonl"),
        "--report", str(report), "--expected-report-sha256", report_pin,
        "--routed-labels", str(routed), "--expected-routed-labels-sha256",
    ]
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        status = main([*args, hashlib.sha256(b"").hexdigest()])
    expected = routing_bounds(6, 3, 0, 1, routed_fraud=0, routed_benign=0, routed_unresolved=0)
    if status or json.loads(stdout.getvalue())["result"] != expected:
        raise ValueError("installed routing assessment disagrees with LureBench")
    # No referrals; fraud may be absent, but recall is zero whenever defined.
    rates = expected["rates"]
    zero = {"numerator": 0, "denominator": 1}
    if (rates["precision"] != {"low": None, "high": None, "undefined_possible": True}
            or rates["recall"] != {"low": zero, "high": zero, "undefined_possible": True}):
        raise ValueError("installed routing assessment lost undefined denominators")

    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
        status = main([*args, "0" * 64])
    if status != 2 or stdout.getvalue():
        raise ValueError("installed routing assessment accepted a wrong routed log pin")


def _check_command_guide():
    """Exercise the packaged index and task search without starting the service."""
    from lurescope.cli import main

    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        status = main(["commands", "--find", "audit missed fraud", "--json"])
    if status != 0 or stderr.getvalue():
        raise ValueError("installed command search failed")
    guide = json.loads(stdout.getvalue())
    if (guide["schema"] != "lure-command-guide-v1" or guide["tool"] != "lurescope"
            or "audit-unrouted" not in {entry["name"] for entry in guide["commands"]}):
        raise ValueError("installed command search missed the unrouted audit")


def _check_review_delay():
    from lurescope.cli import main
    from lurescope.review_burst import review_burst
    from lurescope.review_outage import review_outage
    from lurescope.review_reserve import verify_reserve
    from lurescope.review_schedule import verify_plan

    scenario = {"schema": "lure-review-capacity-v1", "within": 1, "periods": [
        {"arrived": a, "base": b, "standby": s}
        for a, b, s in [(0, 3, 0), (3, 1, 0), (0, 1, 0)]
    ]}
    plan = {"schema": "lure-review-plan-v1", "within": 1, "periods": 3, "arrived": 3,
            "feasible": False, "minimum_added": None, "schedule": None,
            "bottleneck": {"start": 1, "end": 2, "required": 3, "available": 2, "shortfall": 1}}
    if verify_plan(scenario, plan)["shortfall"] != 1:
        raise ValueError("installed verifier lost the overloaded period")

    scenario["periods"][1].update(base=3)
    scenario["periods"][2].update(standby=2)
    plan.update(feasible=True, minimum_added=0, bottleneck=None, schedule=[
        {"closed": n, "open": 0, "added": 0} for n in (0, 3, 0)
    ])
    replay = review_outage(scenario, plan, start=1, length=1)
    if replay["committed"]["due_shortfall"] != 2 or not replay["surge"]["met"]:
        raise ValueError("installed outage replay lost the standby recovery")
    burst = review_burst(scenario, plan, {"schema": "lure-review-burst-v1", "extra": [0, 2]})
    if burst["committed"]["due_shortfall"] != 1 or not burst["surge"]["met"]:
        raise ValueError("installed demand replay credited expired slots")
    reserve = {"schema": "lure-review-reserve-v1", "periods": 3, "within": 1,
               "arrived": 3, "extra": 2, "feasible": True, "minimum_reserved": 1,
               "reserved": [0, 0, 1], "lower_bound": [[1, 2, 2]], "bottleneck": None}
    check = verify_reserve(scenario, reserve)
    if check["guaranteed_extra"] != 2 or check["first_binding_deadline"] != 2:
        raise ValueError("installed reservation lost the limiting deadline")

    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        source, output = folder / "cohort.json", folder / "counts.json"
        cases = [{"id": f"{k:032x}", "arrived": i, "closed": j}
                 for k, (i, j) in enumerate([(0, 1), (0, 2), (1, 2), (1, None)])]
        raw = json.dumps({"schema": "lurescope-review-cohort-v1", "periods": 3, "within": 1,
                          "target_bps": 7500, "cases": cases}).encode()
        source.write_bytes(raw)
        source.chmod(0o600)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main(["review-delay", str(source), "--expected-sha256",
                           hashlib.sha256(raw).hexdigest(), "--counts-out", str(output)])
        if status:
            raise ValueError("installed review delay failed")
        result = json.loads(stdout.getvalue())
        if (result["on_time"] != 2 or result["overdue_open"] != 1
                or result["target_status"] != "missed"
                or result["counts_sha256"] != hashlib.sha256(output.read_bytes()).hexdigest()
                or result["counts_sha256"] !=
                "02a965fc2e63cfd3886cfe3b10f9cca42a017f67e862b9fc635caafd1fffc8d8"):
            raise ValueError("installed review delay changed the reference counts")


def _check_review_rollover():
    from lurescope.cli import main

    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        sheet = folder / "staffing.html"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main(["review-worksheet", "--out", str(sheet)])
        if status or json.loads(stdout.getvalue()) != {
            "schema": "lurescope-review-worksheet-v1", "languages": ["en"],
            "bytes": sheet.stat().st_size, "sha256": hashlib.sha256(sheet.read_bytes()).hexdigest(),
        }:
            raise ValueError("installed worksheet copy or receipt failed")

        left, right = folder / "left.json", folder / "right.json"
        shared = {"within": 1, "periods": 1, "target_bps": 10000}
        left.write_bytes(json.dumps({
            **shared, "schema": "lurescope-review-cohort-v1",
            "cases": [{"id": "a" * 32, "arrived": 0, "closed": 0},
                      {"id": "b" * 32, "arrived": 0, "closed": None}],
        }).encode())
        right.write_bytes(json.dumps({
            **shared, "schema": "lurescope-review-window-v1",
            "cases": [{"id": "b" * 32, "arrived": -1, "closed": 0}],
        }).encode())
        left.chmod(0o600)
        right.chmod(0o600)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main([
                "review-rollover", str(left), str(right),
                "--expected-left-sha256", hashlib.sha256(left.read_bytes()).hexdigest(),
                "--expected-right-sha256", hashlib.sha256(right.read_bytes()).hexdigest(),
            ])
        if status:
            raise ValueError("installed review rollover failed")
        report = json.loads(stdout.getvalue())
        if report["closed_ahead"] != 1 or report["on_time"] != 2 or report["carried"] != 1:
            raise ValueError("installed rollover lost an early closure")


def _check_scorecard_report():
    """Keep uncertain, private v2 observations usable in an installed wheel."""
    from lurescope.cli import main
    from lurescope.scorecard_metrics import MEASUREMENT_VERSION, clean_summary, summarize_attacked

    _, row = clean_summary([.8, .9, .7], .5)
    row["attacks"] = {"private-test": summarize_attacked([.2, .8, None], .5)}
    data = {"measurement_version": MEASUREMENT_VERSION, "n_fraud": 3, "threshold": .5,
            "attacks": ["private-test"], "detectors": {"private-detector": row}}
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        source, output = folder / "card.json", folder / "review.html"
        source.write_bytes(json.dumps(data).encode())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            status = main(["scorecard-report", str(source), "--out", str(output)])
        if status:
            raise ValueError("installed v2 report failed")
        html = output.read_bytes()
        if (json.loads(buf.getvalue())["html_sha256"] != hashlib.sha256(html).hexdigest()
                or b"private-" in html or "33.3%–66.7%".encode() not in html):
            raise ValueError("installed v2 report lost bounds, provenance or privacy")


def _check_referral_shift():
    """Equal referral volume can hide a change in the cases referred."""
    from lurescope.shift_bounds import referral_shift

    added = {"population": 10, "sample": 10, "confirmed": 7, "unresolved": 1}
    removed = {"population": 10, "sample": 10, "confirmed": 2, "unresolved": 1}
    result = referral_shift(added, removed, both=25, neither=955)
    if (result["schema"] != "lurebench-referral-shift-v1"
            or result["processed"] != 1000 or result["changed"] != 20
            or result["tail_confidence_bps"] != 9875 or result["delta"] != {
                "referrals": 0,
                "fraud_referred": {"low": 4, "high": 6},
                "legitimate_referred": {"low": -6, "high": -4},
                "missed_fraud": {"low": -6, "high": -4},
            }):
        raise ValueError("installed referral shift lost the paired changes")


def _check_payment_exposure():
    """Fewer missed fraud payments can carry more face value."""
    from lurescope.cli import main

    added = {"baseline": "not_referred", "candidate": "referred", "label": "fraud"}
    removed = {"baseline": "referred", "candidate": "not_referred", "label": "fraud"}
    register = {"schema": "lurescope-payment-register-v1", "payments": [
        {**added, "id": "1" * 32, "usd_cents": 1000},
        {**added, "id": "2" * 32, "usd_cents": 2000},
        {**removed, "id": "3" * 32, "usd_cents": 50000},
    ]}
    cells = {"schema": "lure-payment-cells-v1", "cells": [
        {**added, "payments": 2, "usd_cents": 3000},
        {**removed, "payments": 1, "usd_cents": 50000},
    ]}
    expected = (json.dumps(cells, sort_keys=True, separators=(",", ":")) + "\n").encode()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        source, output = folder / "register.json", folder / "cells.json"
        source.touch(mode=0o600, exist_ok=False)

        def invoke(*args):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(list(args))
            receipt = stdout.getvalue()
            if (status or stderr.getvalue() or str(folder) in receipt
                    or any(row["id"] in receipt for row in register["payments"])):
                raise ValueError("installed payment command failed or leaked private data")
            return json.loads(receipt)

        def run(*options, path=source):
            raw = json.dumps(register).encode()
            path.write_bytes(raw)
            return invoke("payment-exposure", str(path), "--expected-sha256",
                          hashlib.sha256(raw).hexdigest(), "--missed-change", "-1", *options)

        report = run("--cells-out", str(output))
        if (report["schema"] != "lure-payment-exposure-v1"
                or report["tradeoff"]["basis"] != "register"
                or report["tradeoff"]["usd_cents"] != {"low": 47000, "high": 47000}
                or not report["tradeoff"]["fewer_misses_more_value_possible"]
                or report["change"]["missed_fraud"] != {
                    "payments": {"low": -1, "high": -1},
                    "usd_cents": {"low": 47000, "high": 47000},
                }):
            raise ValueError("installed payment exposure lost the paired change")
        if (output.read_bytes() != expected
                or report["cells_sha256"] != hashlib.sha256(expected).hexdigest()):
            raise ValueError("installed payment exposure changed the aggregate export")

        # The 500-cent row removes two counts but loses to both larger value gains.
        pending = {**added, "label": "unresolved"}
        register["payments"].extend([
            {**pending, "id": "4" * 32, "usd_cents": 1000},
            {**pending, "id": "5" * 32, "usd_cents": 2000},
            {**pending, "id": "6" * 32, "usd_cents": 3000},
            {"baseline": "unknown", "candidate": "unknown", "label": "fraud",
             "id": "7" * 32, "usd_cents": 500},
        ])
        original = run()
        reviewed = run("--review-budget", "2")
        review = {
            "schema": "lure-payment-review-v1", "basis": "register",
            "budget": 2, "informative": 4, "selected": 2,
            "initial_width": {"payments": 5, "usd_cents": 7000},
            "best_reduction": {"payments": {"low": 3, "high": 3},
                               "usd_cents": {"low": 5000, "high": 5000}},
            "remaining_width": {"payments": {"low": 2, "high": 2},
                                "usd_cents": {"low": 2000, "high": 2000}},
        }
        if ("review" in original or "cells_sha256" not in original
                or "review_list_sha256" in reviewed or reviewed != {**original, "review": review}):
            raise ValueError("installed payment review changed the register bounds")

        # At -1 at most one pending referral can be fraud. Even excluding the
        # largest leaves the 1000- and 2000-cent payments as benign referrals.
        burdened = run("--review-budget", "2", "--include-burden")
        burden = {
            "schema": "lure-payment-burden-v1", "basis": "register",
            "missed_change": -1, "feasible": True,
            "benign_referred": {"payments": {"low": 2, "high": 3},
                                "usd_cents": {"low": 3000, "high": 6000}},
        }
        if "burden" in reviewed or burdened != {**reviewed, "burden": burden}:
            raise ValueError("installed payment burden changed the register bounds or report")

        worklist = folder / "private-list.json"
        listed = run("--review-budget", "2", "--review-list-out", str(worklist))
        payload = worklist.read_bytes()
        if (worklist.stat().st_mode & 0o777 != 0o600
                or listed != {**reviewed, "review_list_sha256": hashlib.sha256(payload).hexdigest()}
                or json.loads(payload) != {
                    "schema": "lurescope-payment-review-list-v1",
                    "register_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                    "budget": 2, "ids": ["6" * 32, "5" * 32],
                }):
            raise ValueError("installed private review list lost ranking, privacy or provenance")

        # Resolve only the 3000-cent payment. The list optimizes cents, not count.
        after, changes = folder / "after.json", folder / "changes.json"
        after.touch(mode=0o600, exist_ok=False)
        reviewed_payment = next(row for row in register["payments"] if row["id"] == "6" * 32)
        reviewed_payment["label"] = "fraud"
        updated = run(path=after)
        followup = invoke(
            "payment-followup", str(source), str(worklist), str(after),
            "--before-sha256", hashlib.sha256(source.read_bytes()).hexdigest(),
            "--list-sha256", listed["review_list_sha256"],
            "--after-sha256", hashlib.sha256(after.read_bytes()).hexdigest(),
            "--changes-out", str(changes),
        )
        exported = changes.read_bytes()
        if (changes.stat().st_mode & 0o777 != 0o600
                or any(row["id"].encode() in exported for row in register["payments"])
                or followup != {
                    "schema": "lure-payment-followup-v1", "budget": 2, "total": 7,
                    "selected": 2, "completed": 1, "partial": 0, "unchanged": 1,
                    "before_cells_sha256": original["cells_sha256"],
                    "after_cells_sha256": updated["cells_sha256"],
                    "before": original["change"]["missed_fraud"],
                    "after": updated["change"]["missed_fraud"],
                    "planned_reduction": {"payments": 2, "usd_cents": 5000},
                    "observed_reduction": {"payments": 1, "usd_cents": 3000},
                    "changes_sha256": hashlib.sha256(exported).hexdigest(),
                }):
            raise ValueError("installed payment follow-up lost review progress or privacy")


def _check_evidence_validators():
    """Check CSV quote boundaries and per-source counts with unchanged totals."""
    from lurescope.defender_csv import validate_quotes
    from lurescope.shadow_consistency import validate_sources

    validate_quotes('id,"notes, ""quoted"""\r\n')
    try:
        validate_quotes('id,unquoted"notes\r\n')
    except ValueError:
        pass
    else:
        raise ValueError("installed Defender CSV accepted a quote in an unquoted field")

    run = {
        "source_type_counts": {"eml": 3, "mbox": 1},
        "unique_source_type_counts": {"eml": 2, "mbox": 1},
    }
    validate_sources(run)
    run["unique_source_type_counts"] = {"eml": 1, "mbox": 2}
    try:
        validate_sources(run)
    except ValueError:
        pass
    else:
        raise ValueError("installed Shadow Inbox accepted more unique mbox messages than inputs")


def _check_defender_preflight():
    """Count repeated events separately; the user action survives dropping latest fields."""
    from lurescope.cli import main

    with tempfile.TemporaryDirectory(prefix="lurescope-preflight-") as directory:
        path = Path(directory) / "events.csv"
        path.touch(mode=0o600, exist_ok=False)
        for original, latest, dependent in (("None", "Blocked", 1), ("", "Delivered", 0)):
            raw = (
                "NetworkMessageId,ThreatTypes,OriginalThreatTypes,DeliveryAction,"
                "DeliveryLocation,LatestDeliveryAction,LatestDeliveryLocation,UserLevelAction\n"
                f"synthetic-a,None,{original},Delivered,Inbox,{latest},Inbox,\n"
                "synthetic-a,None,,Delivered,Inbox,,Quarantine,Deleted\n"
                "synthetic-b,None,None,Delivered,Junk,,,\n"
            ).encode()
            path.write_bytes(raw)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(["defender", "preflight", str(path)])
            if status != 0 or stderr.getvalue() or json.loads(stdout.getvalue()) != {
                "schema": "lurescope-defender-preflight-v1", "unit": "event_rows_not_messages",
                "source_csv_sha256": hashlib.sha256(raw).hexdigest(), "rows": 3,
                "attention_v1": 1 + dependent, "latest_dependent": dependent, "junk_extra": 1,
                "original_fields_present": True,
                "original_comparison": {
                    "both": 0, "original_only": 1, "v1_only": dependent,
                    "neither": 0, "unknown": 2 - dependent,
                },
            }:
                raise ValueError("installed Defender preflight changed the event summary")
            if list(path.parent.iterdir()) != [path] or path.read_bytes() != raw:
                raise ValueError("installed Defender preflight changed the input directory")


def _check_defender_ranges():
    """Two referrals change in opposite directions; three more may change."""
    from lurescope.defender_ranges import project

    paired = [(False, True, True), (True, False, False)]
    exact = project(paired)
    if (exact["changed"] != {"low": 2, "high": 2}
            or exact["delta"]["referrals"] != {"low": 0, "high": 0}):
        raise ValueError("installed Defender impact lost offsetting referral changes")

    if project(paired + [(None, True, True), (True, None, False), (True, None, None)]) != {
        "schema": "lurescope-defender-impact-v1",
        "scope": "all_unique_imported_messages",
        "baseline": "defender_attention_v1",
        "candidate": "lurescope_high_or_review",
        "cohort": {"total": 5, "unmatched": 1, "failed": 2, "unresolved": 1, "fully_observed": 2},
        "delta": {
            "referrals": {"low": -2, "high": 1},
            "fraud_referred": {"low": 0, "high": 2},
            "legitimate_referred": {"low": -3, "high": -1},
            "missed_fraud": {"low": -2, "high": 0},
        },
        "changed": {"low": 2, "high": 5},
    }:
        raise ValueError("installed Defender impact lost full-cohort bounds")


def _check_shift_precision():
    """One unsampled entrant and one unresolved exit give width two before the draw."""
    from lurescope.cli import main

    with tempfile.TemporaryDirectory(prefix="lurescope-shift-") as directory:
        frame = Path(directory) / "frame.json"
        frame.touch(mode=0o600, exist_ok=False)
        frame.write_bytes(json.dumps({
            "schema": "lurescope-referral-frame-v1", "protocol_sha256": "a" * 64,
            "confidence_bps": 9500, "sample_added": 1, "sample_removed": 1,
            "cases": [
                {"id": "a" * 32, "baseline": False, "candidate": True},
                {"id": "b" * 32, "baseline": False, "candidate": True},
                {"id": "c" * 32, "baseline": True, "candidate": False},
            ],
        }).encode())
        pin = hashlib.sha256(frame.read_bytes()).hexdigest()
        for target, expected_status in ((2, 0), (1, 1)):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main([
                    "referral-shift", "assess", "--frame", str(frame),
                    "--expected-frame-sha256", pin, "--reserve-added", "0",
                    "--reserve-removed", "1", "--max-width", str(target),
                ])
            if status != expected_status or stderr.getvalue() or json.loads(stdout.getvalue()) != {
                "schema": "lurescope-referral-shift-precision-v1",
                "confidence_bps": 9500, "tail_confidence_bps": 9875,
                "max_width": target, "meets_target": target == 2,
                "total_sample": 2, "worst_width": 2,
                "added": {"population": 2, "reserve": 0, "sample": 1, "worst_width": 1},
                "removed": {"population": 1, "reserve": 1, "sample": 1, "worst_width": 1},
            }:
                raise ValueError("installed referral shift assessment lost the fixed width")


def _check_audit_allocation(family, registered):
    """Compare fixed-reserve projections before either registered site draws."""
    from lurebench.audit_allocation import allocate_reviews

    from lurescope.cli import main

    budget = registered["budget"]
    pin = registered["family_sha256"]
    allocation = allocate_reviews([
        {"population": 10, "capacity": 6, "reserve": 0},
        {"population": 5, "capacity": 5, "reserve": 1},
    ], max_total=5, confidence_bps=budget["confidence_bps"])
    if (allocation["feasible"] is not True or allocation["budget"] != budget
            or [site["sample"] for site in allocation["sites"]] != [4, 5]
            or allocation["minimum_reviews"] != 9 or allocation["projected_upper_total"] != 5):
        raise ValueError("installed allocation lost the fixed two-site design")

    # Tighter limits must not reallocate the registered samples.
    first, second = allocation["sites"]
    for capacity, target in ((5, 5), (4, 5), (5, 4)):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main([
                "audit-family", "assess", "--family", str(family),
                "--expected-family-sha256", pin, "--site", "6", "0",
                "--site", str(capacity), "1", "--max-total", str(target),
            ])
        fits = second["sample"] <= capacity
        meets_target = allocation["projected_upper_total"] <= target
        ready = fits and meets_target
        if status != (0 if ready else 1) or json.loads(stdout.getvalue()) != {
            "schema": "lurescope-unrouted-assessment-v1", "family_sha256": pin,
            "budget": budget, "max_total": target, "within_capacity": fits,
            "within_target": meets_target, "ready": ready, "reviews": allocation["minimum_reviews"],
            "projected_upper_total": allocation["projected_upper_total"],
            "sites": [first, dict(second, capacity=capacity)],
            "optimality_verified": False, "sources_verified": False,
        }:
            raise ValueError("installed family assessment disagrees with the fixed projection")


def _check_audit_family(work):
    """Freeze both synthetic frames before either draw, including the census."""
    from lurebench.audit_family import family_bound, family_budget

    from lurescope import audit_family

    confidence = 9501  # One unused error basis point after the equal split.
    budget = family_budget(2, confidence)
    level = budget["site_confidence_bps"]
    plans = [
        _plan_unrouted(work / "first", "Museum", 10, 4, confidence_bps=level),
        _plan_unrouted(work / "second", "Gallery", 5, 5, confidence_bps=level),
    ]
    family = work / "family.json"
    registered = audit_family.register(plans, family, confidence_bps=confidence)
    if (registered["budget"] != budget or level != 9751
            or registered["family_sha256"] != hashlib.sha256(family.read_bytes()).hexdigest()):
        raise ValueError("installed family registration lost its budget or pin")

    _check_audit_allocation(family, registered)
    first, first_bound = _review_unrouted(*plans[0], "b\nb\nb\nq\n")
    second, second_bound = _review_unrouted(*plans[1], "b\nb\nb\nb\nu\n")
    reports = [first, second]
    # Use the scripted counts, not the reported counts, for the producer comparison.
    expected = family_bound([
        {"population": 10, "sample": 4, "confirmed": 0, "unresolved": 1},
        {"population": 5, "sample": 5, "confirmed": 0, "unresolved": 1},
    ], confidence)
    if (expected["budget"] != budget or expected["bounds"] != [first_bound, second_bound]
            or expected["totals"]["upper_fraction"] != {"numerator": 8, "denominator": 15}):
        raise ValueError("installed family lost the sum of separate site limits")

    summary = work / "summary.json"
    pins = {"expected_family_sha256": registered["family_sha256"]}
    receipt = audit_family.report(family, reports, summary, **pins)
    raw = summary.read_bytes()
    document = json.loads(raw)
    if (document["schema"] != "lurescope-unrouted-family-v1"
            or document["family_sha256"] != registered["family_sha256"]
            or document["report_sha256"] != [pin for _, pin in reports]
            or receipt["summary_sha256"] != hashlib.sha256(raw).hexdigest()):
        raise ValueError("installed family summary lost its ordered pins")
    for result in (document, receipt):
        if (result["budget"] != budget or result["totals"] != expected["totals"]
                or result["sources_verified"] is not False):
            raise ValueError("installed family disagrees with LureBench or overstates trust")
    if (audit_family.verify(family, reports, summary, **pins) != receipt
            or summary.read_bytes() != raw):
        raise ValueError("installed family summary did not replay unchanged")

    # Keep each genuine report with its correct pin, but bind it to the wrong plan.
    rejected = work / "mismatched.json"
    try:
        audit_family.report(family, reports[::-1], rejected, **pins)
    except ValueError:
        if rejected.exists():
            raise ValueError("installed family published rejected reports") from None
    else:
        raise ValueError("installed family accepted mismatched site reports")


def _check_review_assignments(work, dataset, scope_cli):
    """Exercise the two installed packages with a synthetic one-case terminal."""
    from lurebench.label_assignments import (
        merge_label_responses,
        prepare_label_assignments,
        verify_label_responses,
    )

    folder = work / "assignments"
    dispatch = prepare_label_assignments(
        dataset, folder, reviewers=["synthetic-a", "synthetic-b"],
        rubric="demo-v1", include_private_source=True,
    )
    replies = []
    for slot, answer in (("first", "b"), ("second", "f")):
        output = work / f"{slot}-reply.json"
        stdout, terminal = io.StringIO(), SyntheticTerminal()
        with (patch.object(sys, "stdin", SyntheticTerminal(answer + "\n")),
              contextlib.redirect_stderr(terminal), contextlib.redirect_stdout(stdout)):
            status = scope_cli([
                "review-assignment", "--assignment", str(folder / f"{slot}.json"),
                "--expected-sha256", dispatch[f"{slot}_sha256"],
                "--out", str(output), "--show-private-text",
            ])
        if (status or "Synthetic installed fixture" not in terminal.getvalue()
                or "Synthetic installed fixture" in stdout.getvalue()
                or "Synthetic installed fixture" in output.read_text(encoding="utf-8")):
            raise ValueError("installed assignment boundary failed")
        replies.append(output)
    sources = (dataset, folder / "coordinator.json", *replies, work / "merged.json")
    opts = {"expected_coordinator_sha256": dispatch["coordinator_sha256"]}
    merged = merge_label_responses(*sources, **opts)
    if (merged["coverage"]["pairs"]["benign/fraud"] != 1
            or not verify_label_responses(*sources, **opts)["matches_replay"]):
        raise ValueError("installed reviewer responses did not preserve ordered disagreement")


def _check_label_sensitivity():
    """Exercise both installed CLIs using synthetic inputs, never real inference."""
    from lurebench.label_evidence import prepare_label_evidence
    from lurebench.label_rates import write_label_rates
    from lurebench.label_review import export_label_review
    from lurebench.label_sensitivity import write_label_sensitivity
    from lurebench.schema import Lure, save_jsonl
    from lurebench.trials import prepare_trials

    from lurescope.cli import main as scope_cli

    with tempfile.TemporaryDirectory(prefix="lurescope-reference-install-") as directory:
        work = Path(directory)
        dataset = work / "messages.jsonl"
        save_jsonl([Lure("synthetic", "Synthetic installed fixture", 1, "human", "phishing")],
                   dataset)
        _check_review_assignments(work, dataset, scope_cli)
        sources = [dataset]
        for name, score in (("baseline", .1), ("candidate", .9)):
            study = work / name
            prepare_trials(dataset, study, task="fraud", name=name,
                           context="synthetic-installed-check", trials=2, threshold=.5)
            outcomes = json.loads((study / "outcomes.json").read_bytes())
            for row in outcomes["outcomes"]:
                row.update(status="scored", score=score)
            observed = work / f"{name}-observed.json"
            observed.write_text(json.dumps(outcomes))
            sources.extend((study / "plan.json", observed))
        evidence = work / "evidence.json"
        prepare_label_evidence(dataset, evidence, reviewers=["synthetic-a", "synthetic-b"],
                               rubric="synthetic-installed-check")
        report_path = work / "report.json"
        report = write_label_sensitivity(*sources, evidence, report_path)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = scope_cli(["inspect-label-sensitivity", str(report_path)])
        inspected = json.loads(captured.getvalue())
        if (result != 0 or inspected["status"] != "reported_unverified"
                or inspected["source_verified"] is not False
                or inspected["original"]["correct"] != 2
                or inspected["observed"]["correct"] != {
                    "lower": -2, "upper": 2, "direction": "unresolved",
                }):
            raise ValueError("installed reference inspector lost sensitivity or overstated trust")
        report["analysis"]["observed"]["correct"]["lower"] = 2
        report_path.write_text(json.dumps(report))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if scope_cli(["inspect-label-sensitivity", str(report_path)]) != 2:
                raise ValueError("installed reference inspector accepted forged arithmetic")
        rate_path = work / "rates.json"
        rates = write_label_rates(*sources, evidence, rate_path)
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = scope_cli(["inspect-label-rates", str(rate_path)])
        inspected = json.loads(captured.getvalue())
        false_alarm = inspected["analysis"]["metrics"]["false_positive_response"]
        if (result != 0 or inspected["status"] != "reported_unverified"
                or inspected["source_verified"] is not False
                or false_alarm["class_presence"] != "sometimes_absent"
                or false_alarm["observed"]["lower"] != {"numerator": 2, "denominator": 2}):
            raise ValueError("installed rate inspector lost conditional class or neutral trust")
        bundle = work / "private-handoff"
        receipt = export_label_review(*sources, evidence, rate_path, bundle, kind="rates",
                                      include_private_source=True)
        args = ["check-review-transfer", "--bundle", str(bundle), "--kind", "rates",
                "--expected-manifest-sha256", receipt["manifest_sha256"]]
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            status = scope_cli(args)
        received = json.loads(captured.getvalue())
        if (status != 0 or received["status"] != "bytes_match"
                or received["source_replayed"] is not False
                or received["origin_authenticated"] is not False):
            raise ValueError("installed transfer check lost its independent byte-only boundary")
        (bundle / "report.json").write_bytes(rate_path.read_bytes() + b" ")
        with contextlib.redirect_stdout(io.StringIO()):
            if scope_cli(args) != 1:
                raise ValueError("installed transfer check missed changed report bytes")
        rates["analysis"]["metrics"]["false_positive_response"]["class_presence"] = "always_present"
        rate_path.write_text(json.dumps(rates))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if scope_cli(["inspect-label-rates", str(rate_path)]) != 2:
                raise ValueError("installed rate inspector accepted a fabricated class guarantee")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--installed-root", type=Path, required=True)
    args = parser.parse_args(argv)
    root = args.installed_root.resolve(strict=True)
    checkout = Path(__file__).resolve().parents[1]
    if Path.cwd().resolve().is_relative_to(checkout):
        parser.error("run outside the source checkout")
    forbidden = {"lurescope", "joblib", "pickle", "sklearn", "numpy", "torch"}
    if any(name.split(".")[0] in forbidden for name in sys.modules):
        parser.error("use a fresh interpreter without model frameworks")
    if not (root / "lurescope/__init__.py").is_file():
        parser.error("installed LureScope initializer is missing")
    sys.path.insert(0, str(root))
    sys.meta_path.insert(0, ForbidModelFrameworks())
    service = importlib.import_module("lurescope.service")
    policy_module = importlib.import_module("lurescope.policy")
    calibration = importlib.import_module("lurebench.calibration")
    portable = importlib.import_module("lurescope.portable_tfidf")
    compatibility = importlib.import_module("lurescope.compatibility")
    with patch.object(service, "_detector", side_effect=AssertionError("probe loaded a model")):
        report = compatibility.check_compatibility()
        if (report["profile"] != "lurescope-producer-capabilities-v5"
                or len(report["checks"]) != 14 or report["compatible"] is not True
                or [row["capability"] for row in report["checks"][9:]] != [
                    "reference-label-sensitivity", "conditional-reference-rates",
                    "private-label-review", "private-trial-review", "finite-population-audit",
                ] or any(row["status"] != "supported" for row in report["checks"])):
            raise ValueError("installed producer lacks required evaluation capabilities")
        _check_command_guide()
        _check_review_delay()
        _check_review_rollover()
        _check_scorecard_report()
        _check_label_sensitivity()
        _check_referral_shift()
        _check_payment_exposure()
        _check_shift_precision()
        _check_evidence_validators()
        _check_defender_preflight()
        _check_defender_ranges()
    with tempfile.TemporaryDirectory(prefix="lurescope-policy-check-") as directory:
        for objective in ("max_mcc", "target_fpr", "risk_controlled_fpr"):
            policy, _ = calibration.build_policy(
                "tfidf-logreg", "fraud", [str(i) for i in range(401)],
                [0] * 400 + [1], [.1] * 400 + [.9], objective, .01,
            )
            path = Path(directory) / f"{objective}.json"
            policy.save(str(path))
            loaded = policy_module.load_policy(str(path))
            status = policy_module.policy_status(loaded)
            if (loaded.policy_id != policy.policy_id or status["detector_binding"] != "name_only"
                    or status["detector_configuration_verified"] is not False):
                raise ValueError("installed policy lost evidence identity or binding limitation")
            binding = calibration.DetectorBinding(**portable.detector_binding(
                service._detector("tfidf-logreg"),
            ))
            bound, _ = calibration.build_policy(
                "tfidf-logreg", "fraud", [str(i) for i in range(401)],
                [0] * 400 + [1], [.1] * 400 + [.9], objective, .01, detector_binding=binding,
            )
            bound.save(str(path))
            loaded = policy_module.load_policy(str(path))
            if (loaded.schema_version != 3 or not service.policy_status_for_deployment(loaded)[
                    "detector_configuration_verified"]):
                raise ValueError("installed bound policy did not match actual detector")
            changed = replace(loaded, detector_binding=replace(
                loaded.detector_binding, runtime_sha256="f" * 64,
            ))
            try:
                service._check_policy_binding(changed, service._detector("tfidf-logreg"))
            except RuntimeError:
                pass
            else:
                raise ValueError("installed runtime mismatch was accepted")
        # The final loop artifact is an actual v3 risk-controlled policy.
        with patch.dict(os.environ, {
            "LURESCOPE_POLICY_PATH": str(path),
            "LURESCOPE_POLICY_SHA256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "LURESCOPE_POLICY_ENFORCEMENT": "risk_controlled_bound",
        }, clear=True):
            if not service.policy_readiness()["ready"]:
                raise ValueError("installed enforced policy was not ready")
            if service.score("Synthetic notes").policy_id != bound.policy_id:
                raise ValueError("installed scoring bypassed approved policy")
            for options in ({"threshold": .5}, {"detector_name": "heuristic-v0"},
                            {"engine": "ignored"}):
                try:
                    service.score("Synthetic notes", **options)
                except policy_module.PolicyRequestError:
                    pass
                else:
                    raise ValueError("installed enforcement accepted a client override")
            try:
                service.attack("Synthetic notes", "homoglyph")
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed enforcement accepted exploration")
            os.environ.pop("LURESCOPE_POLICY_SHA256")
            if service.policy_readiness()["ready"]:
                raise ValueError("installed readiness ignored missing trust pin")
            try:
                service.score("Synthetic notes")
            except policy_module.PolicyRequirementError:
                pass
            else:
                raise ValueError("installed worker reused an unpinned policy")
    try:
        service.score("Synthetic input", detector_name="binoculars")
    except service.DetectorUnavailable:
        pass
    else:
        raise ValueError("installed fraud service accepted a provenance-only detector")
    detector = service._detector("tfidf-logreg")
    if not isinstance(detector, portable.PortableTfidfDetector):
        raise ValueError("default serving did not select the data-only model")
    for index in range(32):
        if service._detector("tfidf-logreg", f"unused-{index}", f"unused-{index}") is not detector:
            raise ValueError("ignored provider options multiplied installed local models")
    if len(service._LOCAL_DETECTORS) != 1:
        raise ValueError("installed detector cache retained unexpected entries")
    original_constructor = service.get_detector
    guard_env = ("LURESCOPE_ALLOW_UNSAFE_LLAMA_GUARD", "LURESCOPE_LLAMA_GUARD_REVISION")
    original_guard_env = {name: os.environ.get(name) for name in guard_env}
    try:
        service.get_detector = lambda *args, **kwargs: object()
        os.environ.pop(guard_env[0], None)
        try:
            service._detector("llama-guard-3")
        except service.DetectorUnavailable:
            pass
        else:
            raise ValueError("installed HTTP service allowed implicit optional model loading")
        os.environ[guard_env[0]] = "1"
        os.environ[guard_env[1]] = "a" * 40
        service._detector("llama-guard-3")  # Synthetic constructor only.
        os.environ.pop(guard_env[0])
        try:
            service._detector("llama-guard-3")
        except service.DetectorUnavailable:
            pass
        else:
            raise ValueError("installed warm model cache bypassed operator revocation")
        for name in ("llm-judge", "openai-moderation"):
            first = service._detector(name, "synthetic")
            if service._detector(name, "synthetic") is first:
                raise ValueError("installed service retained a provider detector")
        for name in ("unknown", "llm-judge-provenance"):
            try:
                service._detector(name)
            except KeyError:
                pass
            else:
                raise ValueError("installed service constructed an unserved detector")
    finally:
        service.get_detector = original_constructor
        for name, value in original_guard_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        service._detector.cache_clear()
    # Fixed historical-model anchor plus threshold and signal smoke checks.
    result = service.score("Please verify your bank account", threshold=.5)
    if (
        not math.isclose(result.fraud_probability, .8944714598915419, abs_tol=1e-12,
                         rel_tol=0.)
        or result.label != "fraud" or not result.signals
    ):
        raise ValueError("installed default scoring changed from its reviewed anchor")
    proof_module = importlib.import_module("lurescope.proof")
    statement = proof_module.create_email_proof(
        b"Subject: Team notes\n\nPlease review the project notes.",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    if not proof_module.verify_proof(statement)["valid"]:
        raise ValueError("installed data-only proof failed verification")
    repeated = proof_module.create_email_proof(
        b"Subject: Notes\n\nLinks http://192.0.2.1/ and http://192.0.2.2/",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    assessment = repeated["predicate"]["assessment"]
    if (not proof_module.verify_proof(repeated)["valid"]
            or assessment["evidence_codes"] != ["ip_literal_url"]
            or assessment["url_count"] != 2):
        raise ValueError("installed proof lost repeated findings or emitted duplicate categories")
    with tempfile.TemporaryDirectory(prefix="lurescope-proof-write-") as directory:
        output = Path(directory) / "proof.json"
        publication = proof_module.write_proof(output, repeated)
        before = output.read_bytes()
        if not publication["valid"] or proof_module.load_proof(output) != repeated:
            raise ValueError("installed proof publication changed the artifact")
        if os.name == "posix" and output.stat().st_mode & 0o077:
            raise ValueError("installed proof publication granted group/world access")
        try:
            proof_module.write_proof(output, statement)
        except FileExistsError:
            pass
        else:
            raise ValueError("installed proof publication replaced existing evidence")
        if output.read_bytes() != before or list(Path(directory).glob(".lureproof-*.tmp")):
            raise ValueError("installed proof publication changed evidence or leaked staging files")
    triage = importlib.import_module("lurescope.triage")
    for header, codes in (
        ('mx.example; spf=pass reason="example spf=fail"', []),
        ("mx.example; spf = fail", ["email_authentication_failed"]),
        ("mx.example; spf/2=fail", ["authentication_results_uninterpreted"]),
    ):
        raw = ("Subject: Synthetic notes\nAuthentication-Results: " + header
               + "\n\nRoutine notes.").encode()
        observed_codes = [item.code for item in triage._context_evidence(triage.parse_email(raw))]
        if observed_codes != codes:
            raise ValueError("installed authentication header interpretation changed")
    auth_proof = proof_module.create_email_proof(
        b"Subject: Notes\nAuthentication-Results: mx.example; spf/2=fail\n\nRoutine notes.",
        created_at="2026-10-02T00:00:00Z", subject_salt=bytes(range(32)),
    )
    if (not proof_module.verify_proof(auth_proof)["valid"]
            or "authentication_results_uninterpreted" not in
            auth_proof["predicate"]["assessment"]["evidence_codes"]):
        raise ValueError("installed proof lost authentication interpretation gap")
    auth_proof["predicate"]["assessment"]["risk_tier"] = "low"
    if proof_module.verify_proof(auth_proof)["valid"]:
        raise ValueError("installed proof accepted a hidden context review cue")
    nested = (b"Content-Type: message/rfc822\n\n" * 1200
              + b"Subject: Notes\n\nOrdinary notes")
    wide = (b"Content-Type: multipart/mixed; boundary=wide\n\n"
            + b"--wide\nContent-Type: text/plain\n\nNotes\n" * 256
            + b"--wide--\n")
    nested_header = (b"From: " + b"(" * 1200 + b"comment" + b")" * 1200
                     + b" <sender@example.test>\n\nNotes")
    oversized_header = b"X-Padding: " + b"x" * 16384 + b"\n\nNotes"
    for raw in (nested, wide, nested_header, oversized_header):
        try:
            proof_module.create_email_proof(raw)
        except triage.EmailTooComplex:
            pass
        else:
            raise ValueError("installed proof creation accepted over-complex email")
    from lurebench.schema import Lure, save_jsonl

    from lurescope.regressions import run_local_regressions, verify_local_regressions

    with tempfile.TemporaryDirectory(prefix="lurescope-regression-check-") as directory:
        if not (root / "share/lurescope/spec/local-regression-run-v1.schema.json").is_file():
            raise ValueError("installed local regression schema missing")
        dataset, bundle = Path(directory) / "cases.jsonl", Path(directory) / "run"
        record = Lure(
            "synthetic", "Synthetic routine appointment reminder.", 0, "ai", "benign",
            generator="synthetic-fixture",
            meta={"evaluation_role": "development_regression", "synthetic": True,
                  "license": "Apache-2.0", "family_id": "synthetic",
                  "label_review": "synthetic_fixture"},
        )
        save_jsonl([record], dataset)
        from lurescope import calibrate

        policy_output = Path(directory) / "preserved-policy.json"
        policy_output.write_bytes(b"previous reviewed evidence")
        with patch.object(
            calibrate, "PortableTfidfDetector",
            side_effect=AssertionError("model constructed before metadata admission"),
        ):
            for meta in ({**record.meta, "review": "approved"}, {"review": "pending"}):
                save_jsonl([replace(record, meta=meta)], dataset)
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    code = calibrate.main(["-d", str(dataset), "-o", str(policy_output)])
                if (code != 2 or error.getvalue() != "! calibration inputs rejected (ValueError)\n"
                        or policy_output.read_bytes() != b"previous reviewed evidence"):
                    raise ValueError("installed calibration metadata admission failed")
        save_jsonl([record], dataset)
        with patch.dict(os.environ, {}, clear=True):
            result = run_local_regressions(dataset, bundle, threshold=0.)
            if result["expectations_met"] or result["counts"]["mismatched"] != 1:
                raise ValueError("installed local regression hid a model mismatch")
            if verify_local_regressions(bundle) != result:
                raise ValueError("installed local regression did not reproduce")
            (bundle / "predictions.json").write_bytes(b"{}")
            try:
                verify_local_regressions(bundle)
            except ValueError:
                pass
            else:
                raise ValueError("installed regression admitted altered predictions")
        with patch.dict(os.environ, {"LURESCOPE_POLICY_ENFORCEMENT": "bound"}, clear=True):
            try:
                run_local_regressions(dataset, Path(directory) / "blocked", threshold=.5)
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed regression bypassed enforced policy mode")

    from lurebench.trial_handoff import (
        convert_trial_handoff,
        prepare_trial_handoff,
        verify_trial_handoff_outcomes,
    )
    from lurebench.trials import evaluate_trials, prepare_trials

    from lurescope.trial_handoff import describe_evaluator, run_trial_handoff, verify_trial_handoff

    with tempfile.TemporaryDirectory(prefix="lurescope-handoff-check-") as directory:
        work = Path(directory)
        dataset = work / "private.jsonl"
        dataset.write_text(
            '{"id":"private-a","text":"Please verify your bank account","label":1,'
            '"source":"ai","typology":"phishing"}\n'
            '{"id":"private-b","text":"Tomorrow is the weekly meeting","label":0,'
            '"source":"human","typology":"benign"}\n'
        )
        with patch.dict(os.environ, {}, clear=True):
            declaration = describe_evaluator()["detector"]
            prepare_trials(dataset, work / "study", task="fraud", name=declaration["name"],
                           context=declaration["context"], trials=3, threshold=.5)
            plan = work / "study/plan.json"
            prepare_trial_handoff(dataset, plan, work / "handoff")
            result = run_trial_handoff(
                work / "handoff/share/request.json",
                work / "handoff/share/response-template.json", work / "evaluated",
            )
            if result["scoring_calls"] != 6 or result["counts"] != {
                "scored": 6, "error": 0, "abstained": 0, "pending": 0,
            }:
                raise ValueError("installed handoff did not account for six actual local calls")
            if not verify_trial_handoff(work / "evaluated")["matches_replay"]:
                raise ValueError("installed local handoff scores did not reproduce")
            inputs = (dataset, plan, work / "handoff", work / "evaluated/response.json")
            convert_trial_handoff(*inputs, work / "converted")
            if not verify_trial_handoff_outcomes(*inputs, work / "converted")["matches_replay"]:
                raise ValueError("installed assessor rejoin did not reproduce")
            assessed = evaluate_trials(dataset, plan, work / "converted/outcomes.json")
            if assessed["state"] != "completed":
                raise ValueError("installed local handoff lost a completed coordinate")
            response = work / "evaluated/response.json"
            response.write_bytes(response.read_bytes() + b" ")
            if verify_trial_handoff(work / "evaluated")["matches_replay"]:
                raise ValueError("installed handoff replay accepted changed evidence")
        with patch.dict(os.environ, {"LURESCOPE_POLICY_ENFORCEMENT": "bound"}, clear=True):
            try:
                describe_evaluator()
            except policy_module.PolicyRequestError:
                pass
            else:
                raise ValueError("installed trial handoff bypassed enforced policy mode")

    with tempfile.TemporaryDirectory(prefix="lurescope-audit-") as directory:
        with patch.dict(os.environ, {}, clear=True):
            _check_unrouted(Path(directory))
            _check_audit_family(Path(directory))
    for name, module in list(sys.modules.items()):
        if name == "lurescope" or name.startswith("lurescope."):
            location = getattr(module, "__file__", None)
            if location is None or not Path(location).resolve().is_relative_to(root):
                raise ValueError("LureScope import escaped the installed root")
    print("PASS installed data-only scoring, regression and trial handoff replay, "
          "two-site audit replay, private proof publication, "
          "and MIME/header limits "
          "with model frameworks blocked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
