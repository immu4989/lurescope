"""Private, fixed-size sample audit of one Shadow Inbox run's unrouted cases.

Keep the protocol, plan and witnessed draw pinned outside the operator's
workspace. Replay verifies selection arithmetic, not honest randomization,
frame completeness, custody, adjudication or permission to deploy.
"""

from __future__ import annotations

import importlib
import os
import secrets
import stat
import sys
from collections import Counter
from pathlib import Path

from .audit_io import _MAX_ARTIFACT, _digest, _encode, _pin, _publish
from .integrations import MAX_MANIFEST_BYTES
from .json_limits import strict_json_loads
from .local_io import read_regular_file
from .shadow import (
    ANALYST_LABELS,
    MAX_LABEL_BYTES,
    MAX_LABEL_EVENTS,
    SHADOW_LABEL_SCHEMA,
    _timestamp,
    parse_analyst_labels,
    parse_bound_shadow_manifest,
    parse_shadow_run,
)
from .unrouted_inspection import REPORT_FIELDS, _inspect, check_endpoint

_MAX_SOURCE = 2 * 1024 * 1024


class _Study:
    """Bind parsing, rechecks and hashes to the same bounded local bytes."""

    def __init__(self, bundle: Path):
        self.bundle = Path(bundle)
        self.inputs = []
        sources = {
            "run": self.capture(self.bundle / "shadow-run.json", _MAX_SOURCE, private=False),
            "summary": self.capture(self.bundle / "summary.json", _MAX_SOURCE, private=False),
            "manifest": self.capture(self.bundle / "manifest.jsonl", MAX_MANIFEST_BYTES,
                                     private=False),
        }
        self.digests = {key: _digest(raw) for key, raw in sources.items()}
        run = parse_shadow_run(sources["run"])
        entries = parse_bound_shadow_manifest(sources["manifest"], sources["summary"], run)
        processed = [row for row in entries if row["status"] == "processed"]
        tiers = Counter(row["risk_tier"] for row in processed)
        self.cases = sorted(row["case_id"] for row in processed if row["risk_tier"] == "low")
        self.routed = sorted(row["case_id"] for row in processed
                             if row["risk_tier"] in {"high", "review"})
        if not self.cases:
            raise ValueError("no processed unrouted cases")
        self.frame = {
            "candidates": run["candidate_count"], "duplicates": run["duplicate_count"],
            "failed": len(entries) - len(processed), "routed": tiers["high"] + tiers["review"],
            "unrouted": len(self.cases),
        }

    def capture(self, path, maximum=_MAX_ARTIFACT, *, private=True, allow_empty=False):
        args = {"maximum": maximum, "private": private, "allow_empty": allow_empty}
        raw = read_regular_file(Path(path), **args)
        self.inputs.append((Path(path), args, raw))
        return raw

    def pinned(self, path, expected):
        _pin(expected)
        raw = self.capture(path)
        if _digest(raw) != expected:
            raise ValueError("audit artifact does not match the expected digest")
        document = strict_json_loads(raw)
        if not isinstance(document, dict):
            raise ValueError("expected an audit object")
        return raw, document

    def finish(self, output=None, raw=None, *, log=False):
        for path, args, original in self.inputs:
            if read_regular_file(path, **args) != original:
                raise ValueError("audit input changed during processing")
        if raw is not None:
            if output is None:
                raise ValueError("expected a new audit output")
            if self.bundle.resolve() in Path(output).resolve().parents:
                raise ValueError("keep audit outputs separate from the pilot")
            maximum = MAX_LABEL_BYTES if log else _MAX_ARTIFACT
            _publish(Path(output), raw, maximum=maximum, allow_empty=log)

    def design(self, sample, protocol_sha256, confidence_bps):
        _pin(protocol_sha256)
        if type(sample) is not int or not 1 <= sample <= len(self.cases):
            raise ValueError("sample must fit the unrouted population")
        if type(confidence_bps) is not int or not 1 <= confidence_bps <= 9999:
            raise ValueError("confidence must be 1 through 9999 basis points")
        return {
            "schema": "lurescope-unrouted-plan-v1",
            "method": "fixed-srswor-sorted-case-id-forward-swaps-v1",
            "population": len(self.cases), "frame": self.frame, "sample": sample,
            "confidence_bps": confidence_bps, "protocol_sha256": protocol_sha256,
            "source_sha256": self.digests,
        }

    def load_plan(self, path, expected):
        raw, document = self.pinned(path, expected)
        design = self.design(document.get("sample"), document.get("protocol_sha256"),
                             document.get("confidence_bps"))
        if raw != _encode(design):
            raise ValueError("plan does not reproduce from this Shadow frame")
        return design


def plan(bundle, output, *, sample, protocol_sha256, confidence_bps=9500):
    """Freeze the exact eligible frame and the approved fixed-sample design."""
    study = _Study(bundle)
    raw = _encode(study.design(sample, protocol_sha256, confidence_bps))
    study.finish(output, raw)
    return {"population": len(study.cases), "sample": sample, "plan_sha256": _digest(raw)}


def _selection(study, design, plan_pin, offsets):
    pool = study.cases.copy()
    if not isinstance(offsets, list) or len(offsets) != design["sample"]:
        raise ValueError("incomplete draw transcript")
    for i, offset in enumerate(offsets):
        if type(offset) is not int or not 0 <= offset < len(pool) - i:
            raise ValueError("invalid draw offset")
        j = i + offset
        pool[i], pool[j] = pool[j], pool[i]
    return {
        "schema": "lurescope-unrouted-draw-v1", "plan_sha256": plan_pin,
        "offsets": offsets, "case_ids": pool[:design["sample"]],
    }


def draw(bundle, plan_path, output, *, expected_plan_sha256):
    """Draw once under observation, and separately register the returned digest."""
    study = _Study(bundle)
    design = study.load_plan(plan_path, expected_plan_sha256)
    if os.path.lexists(output) or Path(output).parent.is_symlink():
        raise ValueError("choose a new private draw path")
    # At step i each remaining item has probability 1/(N-i). Store the
    # bounded choices themselves so verification never calls the RNG.
    offsets = [secrets.randbelow(len(study.cases) - i) for i in range(design["sample"])]
    raw = _encode(_selection(study, design, expected_plan_sha256, offsets))
    study.finish(output, raw)
    return {"population": len(study.cases), "sample": design["sample"], "draw_sha256": _digest(raw)}


def _replay(study, plan_path, draw_path, plan_pin, draw_pin):
    design = study.load_plan(plan_path, plan_pin)
    raw, document = study.pinned(draw_path, draw_pin)
    selection = _selection(study, design, plan_pin, document.get("offsets"))
    if _encode(selection) != raw:
        raise ValueError("draw does not reproduce from the registered plan")
    return design, selection["case_ids"]


def verify_draw(bundle, plan_path, draw_path, *, expected_plan_sha256, expected_draw_sha256):
    """Reconstruct the entire selected list before review, without drawing again."""
    study = _Study(bundle)
    design, _ = _replay(study, plan_path, draw_path, expected_plan_sha256, expected_draw_sha256)
    study.finish()
    return {"population": len(study.cases), "sample": design["sample"],
            "draw_sha256": expected_draw_sha256}


def _log(study, labels, ids, pin):
    _pin(pin)
    if Path(labels).resolve() == (study.bundle / "analyst-labels.jsonl").resolve():
        raise ValueError("use a dedicated sample log, not the pilot log")
    info = Path(labels).lstat()
    if info.st_nlink != 1 or (os.name == "posix" and stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("expected a private, single-link sample log")
    raw = study.capture(labels, MAX_LABEL_BYTES, allow_empty=True)
    if _digest(raw) != pin:
        raise ValueError("sample log does not match its registered digest")
    events, latest = parse_analyst_labels(raw, allowed_case_ids=set(ids))
    return raw, events, latest


def _choice(case_id):
    print(f"Sample case: {case_id}", file=sys.stderr)
    while True:
        print("[b]enign [f]raud [u]ncertain [s]kip [q]uit and save > ",
              file=sys.stderr, end="", flush=True)
        line = sys.stdin.readline(64)
        if not line.endswith("\n"):
            raise EOFError
        choice = line.strip().lower()
        if choice in {"b", "f", "u", "s", "q"}:
            return choice
        print("Enter one of b, f, u, s or q.", file=sys.stderr)


def record(bundle, plan_path, draw_path, output, *, expected_plan_sha256, expected_draw_sha256,
           previous=None, expected_previous_sha256=None, routed=False):
    """Record externally adjudicated outcomes in a separate, resumable private log."""
    if type(routed) is not bool:
        raise ValueError("invalid queue")
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("a private terminal is required")
    if (previous is None) != (expected_previous_sha256 is None):
        raise ValueError("previous log and digest must be provided together")
    study = _Study(bundle)
    _, ids = _replay(study, plan_path, draw_path, expected_plan_sha256, expected_draw_sha256)
    if routed:
        ids = study.routed
        print("ROUTED QUEUE: review all high and review cases.", file=sys.stderr)
    if (os.path.lexists(output) or Path(output).parent.is_symlink()
            or study.bundle.resolve() in Path(output).resolve().parents):
        raise ValueError("choose a new private log outside the pilot")
    raw, events, latest = (b"", [], {})
    if previous is not None:
        raw, events, latest = _log(study, previous, ids, expected_previous_sha256)

    print("PRIVATE: use only the approved case mapping and adjudication evidence.\n"
          "Skip leaves a case missing. Ctrl-C cancels without saving.", file=sys.stderr)
    additions = []
    for case_id in ids:
        if case_id in latest:
            continue
        choice = _choice(case_id)
        if choice == "q":
            break
        if choice == "s":
            continue
        if len(events) + len(additions) >= MAX_LABEL_EVENTS:
            raise ValueError("sample log exceeds the event limit")
        additions.append(_encode({
            "schema": SHADOW_LABEL_SCHEMA, "schema_version": 1, "case_id": case_id,
            "labeled_at": _timestamp(), "reason_code": "other",
            "label": {"b": "benign", "f": "fraud", "u": "uncertain"}[choice],
        }))
    if additions and raw and not raw.endswith(b"\n"):
        raw += b"\n"
    raw += b"".join(additions)
    _, latest = parse_analyst_labels(raw, allowed_case_ids=set(ids))
    study.finish(output, raw, log=True)
    return {"sample": len(ids), "recorded": len(latest), "missing": len(ids) - len(latest),
            "labels_sha256": _digest(raw)}


def _producer():
    # Probe before passing any real counts. Other commands need no new API.
    from .compatibility import require_finite_audit

    module = importlib.import_module("lurebench.finite_audit")
    try:
        require_finite_audit(module)
    except Exception:
        raise ValueError("incompatible finite-audit producer") from None
    return module


def _bound(finite_audit, design, reviews):
    # Reject extra producer output, numeric coercions and inconsistent counts.
    n, size = design["population"], design["sample"]
    confirmed = reviews["fraud"]
    unresolved = reviews["uncertain"] + reviews["missing"]
    confidence = design["confidence_bps"]
    bound = finite_audit.audit_bound(n, size, confirmed, unresolved, confidence)
    upper = bound.get("upper_total") if isinstance(bound, dict) else None
    possible = confirmed + unresolved
    check_endpoint(n, size, possible, confidence, upper)
    expected = {
        "schema": "lurebench-finite-audit-v1", "population": n, "sample": size,
        "confirmed": confirmed, "unresolved": unresolved, "cleared": reviews["benign"],
        "possible": possible, "confidence_bps": confidence, "upper_total": upper,
        "upper_fraction": {"numerator": upper, "denominator": n},
    }
    if _encode(bound) != _encode(expected):
        raise ValueError("inconsistent finite-audit result")
    return expected


def _reviews(ids, events, latest):
    counts = Counter(event["label"] for event in latest.values())
    return {
        **{key: counts[key] for key in ANALYST_LABELS},
        "missing": len(ids) - len(latest), "events": len(events),
        "revisions": len(events) - len(latest),
    }


def _evaluate(bundle, plan_path, draw_path, labels, output, plan_pin, draw_pin, labels_pin,
              *, replay):
    study = _Study(bundle)
    design, ids = _replay(study, plan_path, draw_path, plan_pin, draw_pin)
    supplied = study.capture(output) if replay else None
    raw, events, latest = _log(study, labels, ids, labels_pin)
    producer = _producer()
    reviews = _reviews(ids, events, latest)
    bound = _bound(producer, design, reviews)
    result = _encode({
        **REPORT_FIELDS,
        "plan_sha256": plan_pin, "draw_sha256": draw_pin, "labels_sha256": _digest(raw),
        "protocol_sha256": design["protocol_sha256"], "frame": study.frame,
        "reviews": reviews, "bound": bound,
    })
    if replay:
        if supplied != result:
            raise ValueError("audit report did not reproduce")
        study.finish()
    else:
        study.finish(output, result)
    return {"report_sha256": _digest(result), "bound": bound}


def report(bundle, plan_path, draw_path, labels, output, *,
           expected_plan_sha256, expected_draw_sha256, expected_labels_sha256):
    """Create a private aggregate report without altering pilot labels or gates."""
    return _evaluate(bundle, plan_path, draw_path, labels, output,
                     expected_plan_sha256, expected_draw_sha256, expected_labels_sha256,
                     replay=False)


def verify(bundle, plan_path, draw_path, labels, output, *,
           expected_plan_sha256, expected_draw_sha256, expected_labels_sha256):
    """Require a byte-for-byte reconstruction of the saved report, read-only."""
    return _evaluate(bundle, plan_path, draw_path, labels, output,
                     expected_plan_sha256, expected_draw_sha256, expected_labels_sha256,
                     replay=True)


def routing(bundle, plan_path, draw_path, labels, report_path, routed_labels, *,
            expected_report_sha256, expected_routed_labels_sha256):
    """Reconcile the pinned low-tier audit and separate full referral log, read-only."""
    from .routing_ranges import project

    study = _Study(bundle)
    raw, document = study.pinned(report_path, expected_report_sha256)
    bound = _inspect(document)["bound"]
    design, ids = _replay(study, plan_path, draw_path, document["plan_sha256"],
                          document["draw_sha256"])
    _, events, final = _log(study, labels, ids, document["labels_sha256"])
    reviews = _reviews(ids, events, final)
    if (raw != _encode(document) or document["reviews"] != reviews
            or document["frame"] != study.frame
            or document["protocol_sha256"] != design["protocol_sha256"]
            or bound["sample"] != design["sample"]
            or bound["confidence_bps"] != design["confidence_bps"]):
        raise ValueError("audit evidence does not correspond to the original report")
    if Path(labels).samefile(routed_labels):
        raise ValueError("use separate logs for the two populations")
    _, events, final = _log(study, routed_labels, study.routed, expected_routed_labels_sha256)
    routed_reviews = _reviews(study.routed, events, final)
    result = project(bound, routed_reviews)
    study.finish()
    return {
        "schema": "lurescope-routing-assessment-v1",
        "frame": study.frame, "sample_reviews": reviews, "routed_reviews": routed_reviews,
        "result": result, "scope": "processed_unique_in_this_frozen_run_only",
        "sources_authenticated": False,
    }
