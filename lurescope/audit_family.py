"""Register a fixed set of site plans, then reconcile their private reports.

Only aggregate documents are needed. Never follow paths from a document or
infer disjointness from different file hashes. This module intentionally
does not need LureBench, message parsers, models or an installed web service.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .audit_io import _MAX_ARTIFACT, _digest, _encode, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import read_regular_file
from .unrouted_inspection import _counts, _endpoint, _exact, _inspect

_MAX_SITES = 32
_FRAME = {"candidates", "duplicates", "failed", "routed", "unrouted"}
_SOURCES = {"run", "summary", "manifest"}


def _budget(sites, confidence_bps):
    if (not 2 <= sites <= _MAX_SITES or type(confidence_bps) is not int
            or not 1 <= confidence_bps <= 10_000 - sites):
        raise ValueError("expected 2–32 sites and at least one error basis point per site")
    # Round confidence up so the sum of marginal error allowances stays
    # within the registered family-wide budget.
    level = 10_000 - (10_000 - confidence_bps) // sites
    floor = 10_000 - sites * (10_000 - level)
    return {
        "sites": sites, "confidence_bps": confidence_bps,
        "site_confidence_bps": level, "coverage_floor_bps": floor,
        "unused_alpha_bps": floor - confidence_bps,
    }


def _private(path):
    if os.name == "posix" and stat.S_IMODE(path.lstat().st_mode) != 0o600:
        raise ValueError("expected a private mode-0600 audit file")
    return read_regular_file(path, maximum=_MAX_ARTIFACT, private=True)


class _Inputs:
    """Bind each digest to the exact bytes parsed and detect observed drift."""

    def __init__(self):
        self.artifacts = []

    def read(self, path):
        if not isinstance(path, (str, Path)):
            raise ValueError("expected a local audit path")
        path = Path(path)
        raw = _private(path)
        self.artifacts.append((path, raw))
        return raw

    def pinned(self, path, pin):
        _pin(pin)
        raw = self.read(path)
        if _digest(raw) != pin:
            raise ValueError("wrong audit artifact digest")
        return strict_json_loads(raw)

    def check(self):
        for path, original in self.artifacts:
            if _private(path) != original:
                raise ValueError("audit source changed during processing")


def _members(items):
    if not isinstance(items, list) or not 2 <= len(items) <= _MAX_SITES:
        raise ValueError("expected an ordered list of 2–32 inputs")
    seen = set()
    for pair in items:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError("expected a path and a protected digest")
        _pin(pair[1])
        if pair[1] in seen:
            raise ValueError("a member cannot appear twice")
        seen.add(pair[1])


def _check_plan(plan, level):
    _exact(plan, {"schema", "method", "population", "frame", "sample",
                  "confidence_bps", "protocol_sha256", "source_sha256"})
    if (plan["schema"] != "lurescope-unrouted-plan-v1"
            or plan["method"] != "fixed-srswor-sorted-case-id-forward-swaps-v1"
            or type(plan["confidence_bps"]) is not int or plan["confidence_bps"] != level):
        raise ValueError("unexpected site design or confidence level")
    _pin(plan["protocol_sha256"])
    _exact(plan["source_sha256"], _SOURCES)
    for pin in plan["source_sha256"].values():
        _pin(pin)
    frame = plan["frame"]
    _counts(frame, _FRAME, 1000)
    if (type(plan["population"]) is not int or plan["population"] != frame["unrouted"]
            or type(plan["sample"]) is not int or not 1 <= plan["sample"] <= plan["population"]
            or frame["candidates"] != sum(frame[key] for key in _FRAME - {"candidates"})):
        raise ValueError("inconsistent site frame")


def _registration(plans, confidence_bps):
    if not isinstance(plans, list):
        raise ValueError("invalid family plan")
    budget = _budget(len(plans), confidence_bps)
    for plan in plans:
        _check_plan(plan, budget["site_confidence_bps"])
    if len({p["protocol_sha256"] for p in plans}) != 1:
        raise ValueError("all sites must use the same registered protocol")
    if len({p["source_sha256"]["manifest"] for p in plans}) != len(plans):
        raise ValueError("duplicate site manifest")
    return {"schema": "lurescope-unrouted-registration-v1", "budget": budget, "plans": plans}


def register(plans, output, *, confidence_bps=9500):
    """Freeze site plans in protocol order before any draws or review outcomes."""
    _members(plans)
    inputs = _Inputs()
    documents = []
    for path, pin in plans:
        plan = inputs.pinned(path, pin)
        if _digest(_encode(plan)) != pin:
            raise ValueError("original canonical plan bytes required")
        documents.append(plan)
    family = _registration(documents, confidence_bps)
    raw = _encode(family)
    inputs.check()
    _publish(Path(output), raw)
    return {"family_sha256": _digest(raw), "budget": family["budget"]}


def _load_registration(inputs, path, pin):
    document = inputs.pinned(path, pin)
    _exact(document, {"schema", "budget", "plans"})
    if not isinstance(document["budget"], dict):
        raise ValueError("invalid budget")
    rebuilt = _registration(document["plans"], document["budget"].get("confidence_bps"))
    if _digest(_encode(rebuilt)) != pin:
        raise ValueError("registration does not reproduce")
    return rebuilt


def assess(family, limits, *, expected_family_sha256, max_total):
    """Check a registered design before drawing, not its optimality or outcomes.

    Capacities and reserves are independent inputs in protocol order, not
    extracted from a producer's proposed allocation or from observed labels.
    """
    inputs = _Inputs()
    registration = _load_registration(inputs, family, expected_family_sha256)
    plans = registration["plans"]
    if type(limits) is not list or len(limits) != len(plans):
        raise ValueError("one capacity and reserve required for every site")
    if type(max_total) is not int or not 0 <= max_total <= min(
        512, sum(plan["population"] for plan in plans)
    ):
        raise ValueError("invalid target for this family")

    rows = []
    for plan, limit in zip(plans, limits, strict=True):
        if type(limit) is not dict or limit.keys() != {"capacity", "reserve"}:
            raise ValueError("invalid site constraints")
        capacity, reserve = limit["capacity"], limit["reserve"]
        population, sample = plan["population"], plan["sample"]
        if (type(capacity) is not int or not 1 <= capacity <= population
                or type(reserve) is not int or not 0 <= reserve <= min(10, capacity, sample)):
            raise ValueError("invalid site capacity or reserve")
        upper = _endpoint(population, sample, reserve, plan["confidence_bps"], reserve)
        rows.append({
            "population": population, "capacity": capacity, "reserve": reserve,
            "sample": sample, "upper_total": upper,
        })

    projected = sum(row["upper_total"] for row in rows)
    fits = all(row["sample"] <= row["capacity"] for row in rows)
    inputs.check()
    return {
        "schema": "lurescope-unrouted-assessment-v1",
        "family_sha256": expected_family_sha256, "budget": registration["budget"],
        "max_total": max_total, "within_capacity": fits,
        "within_target": projected <= max_total, "ready": fits and projected <= max_total,
        "reviews": sum(row["sample"] for row in rows),
        "projected_upper_total": projected, "sites": rows,
        "optimality_verified": False, "sources_verified": False,
    }


def _sum(rows, fields):
    return {field: sum(row[field] for row in rows) for field in fields}


def _aggregate(inputs, family, reports, pin):
    _members(reports)
    registration = _load_registration(inputs, family, pin)
    if len(reports) != len(registration["plans"]):
        raise ValueError("one report is required for every registered site")
    draws, bounds, reviews = set(), [], []
    for plan, (path, report_pin) in zip(registration["plans"], reports, strict=True):
        document = inputs.pinned(path, report_pin)
        # Checks exact types, event accounting and both discrete endpoints
        # independently. The validated counts still are reported assertions.
        bound = _inspect(document)["bound"]
        if (document["plan_sha256"] != _digest(_encode(plan))
                or document["protocol_sha256"] != plan["protocol_sha256"]
                or document["frame"] != plan["frame"]
                or bound["population"] != plan["population"]
                or bound["sample"] != plan["sample"]
                or bound["confidence_bps"] != plan["confidence_bps"]):
            raise ValueError("report does not match this registered site")
        if document["draw_sha256"] in draws:
            raise ValueError("repeated draw digest")
        draws.add(document["draw_sha256"])
        bounds.append(bound)
        reviews.append(document["reviews"])

    totals = _sum(bounds, ("population", "sample", "confirmed", "unresolved", "cleared",
                           "possible", "upper_total"))
    totals["upper_fraction"] = {
        "numerator": totals["upper_total"], "denominator": totals["population"],
    }
    return {
        "schema": "lurescope-unrouted-family-v1",
        "family_sha256": pin,
        "report_sha256": [digest for _, digest in reports],
        "budget": registration["budget"],
        "totals": totals,
        "frame": _sum([p["frame"] for p in registration["plans"]], sorted(_FRAME)),
        "reviews": _sum(reviews, ("fraud", "benign", "uncertain", "missing",
                                  "events", "revisions")),
        "sources_verified": False,
        "disjointness_verified": False,
        "randomness_verified": False,
        "scope": "registered_disjoint_unrouted_populations_only",
    }


def _reconcile(family, reports, output, pin, *, replay):
    inputs = _Inputs()
    data = _aggregate(inputs, family, reports, pin)
    raw = _encode(data)
    if replay and inputs.read(output) != raw:
        raise ValueError("family summary differs from the registered inputs")
    inputs.check()
    if not replay:
        _publish(Path(output), raw)
    return {"summary_sha256": _digest(raw), "budget": data["budget"],
            "totals": data["totals"], "sources_verified": False}


def report(family, reports, output, *, expected_family_sha256):
    """Reconcile a complete ordered family and write a fresh private summary."""
    return _reconcile(family, reports, output, expected_family_sha256, replay=False)


def verify(family, reports, output, *, expected_family_sha256):
    """Read-only exact summary replay; not verification of site-level source logs."""
    return _reconcile(family, reports, output, expected_family_sha256, replay=True)
