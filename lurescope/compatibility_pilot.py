"""Tiny, independently scored examples for the imported pilot APIs.

No roster is collected here. The synthetic verified row tests accounting,
not evidence creation; the setup failure comes from the real Scope emitter.
"""

import hashlib
import json

from .pilot_attempt import make_attempt


def _pin(doc):
    raw = (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode()
    return raw, hashlib.sha256(raw).hexdigest()


def _equal(actual, expected):
    # A bool in place of 1, an extra private field, or a changed slot order
    # must not pass ordinary Python equality.
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError("unexpected pilot response")
    if type(expected) is dict:
        for key, value in expected.items():
            _equal(actual[key], value)
    elif type(expected) in (tuple, list):
        for left, right in zip(actual, expected, strict=True):
            _equal(left, right)


def _reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError("pilot accepted an invalid handoff")


def _roster(study="a", manifest="c", seconds=None):
    plan = _pin({"schema": "lure-pilot-replication-plan-v1", "study_id": study * 32,
                 "slots": 3, "target_seconds": 60})
    verified = _pin({"schema": "lure-pilot-attempt-v1", "plan_sha256": plan[1],
                     "slot": 1, "outcome": "verified", "elapsed_seconds": seconds,
                     "manifest_sha256": manifest * 64})
    failed = _pin(make_attempt(*plan, 2, outcome="setup_failed"))
    late = _pin(make_attempt(*plan, 3, outcome="run_failed"))
    return plan, [verified, failed, late]


def _summary(plan, rows, *, within=0, over=0):
    # All three answers have one verification, one setup failure and
    # optionally a returned run failure. The slot numbers are 1, 2, 3.
    lines = "".join(f"{slot}:{pin}\n" for slot, (_, pin) in enumerate(rows, 1))
    incomplete = len(rows) == 2
    return {
        "schema": "lure-pilot-replication-v1", "plan_sha256": plan[1],
        "evidence_sha256": hashlib.sha256(lines.encode()).hexdigest(),
        "slots": 3, "target_seconds": 60, "reported": len(rows),
        "missing": 1 if incomplete else 0,
        "outcomes": {"verified": 1, "setup_failed": 1, "run_failed": 0 if incomplete else 1,
                     "verification_failed": 0, "stopped": 0},
        "verified_timing": {"within_target": within, "over_target": over,
                            "unknown": 1 if incomplete else 0},
        "possible_verified": {"low": 1, "high": 2 if incomplete else 1},
        "possible_within_target": {"low": within, "high": 2 if incomplete else within},
    }


def replication(module):
    plan, rows = _roster()
    before = _summary(plan, rows[:2])
    private = {"schema": "lure-pilot-followup-v1", "plan_sha256": plan[1],
               "evidence_sha256": before["evidence_sha256"],
               "missing_slots": [3], "untimed_verified_slots": [1]}
    _equal(module.replication_report(*plan, rows[:2]), before)
    _equal(module.replication_accounting(*plan, [rows[1], rows[0]]), (before, private))
    _reject(module.replication_report, *plan, [rows[1], rows[1]])
    _reject(module.replication_accounting, *plan, [(rows[0][0] + b" ", rows[0][1])])


def addendum(module):
    plan, rows = _roster()
    _, updated = _roster(seconds=61)
    before = _summary(plan, rows[:2])
    cutoff = _pin(before)
    args = (*plan, rows[:2], *cutoff)
    result = module.addendum_report(*args, [updated[2], updated[0]])
    _equal(result, {"schema": "lure-pilot-addendum-v1", "cutoff_sha256": cutoff[1],
                    "cutoff": before, "supplemented": _summary(plan, updated, over=1),
                    "late_returns": 1, "times_supplied": 1})
    # Neither a substituted manifest with the same counts nor a subsequently
    # withheld failure can be part of the original pinned report.
    _, other = _roster(manifest="d", seconds=61)
    _reject(module.addendum_report, *args, [updated[2], other[0]])
    _reject(module.addendum_report, *plan, rows[:1], *cutoff, [rows[1], rows[2]])


def comparison(module):
    a, left = _roster()
    b, right = _roster("b", "d", 60)
    pairing = _pin({
        "schema": "lure-pilot-pairing-v1", "baseline_plan_sha256": a[1],
        "candidate_plan_sha256": b[1], "baseline_revision_sha256": "e" * 64,
        "candidate_revision_sha256": "f" * 64,
        "pairs": [{"baseline_slot": i, "candidate_slot": j, "first": first}
                  for i, j, first in ((1, 2, "baseline"), (2, 1, "candidate"), (3, 3, "baseline"))],
    })
    # Cross the first two slots. Joining on equal slot numbers would erase
    # both a guaranteed loss and a gain, without changing either arm's totals.
    args = (*pairing, a[0], b[0], left[:2])
    _equal(module.comparison_report(*args, right), {
        "schema": "lure-pilot-comparison-v1", "pairing_sha256": pairing[1],
        "slots": 3, "target_seconds": 60, "planned_first": {"baseline": 2, "candidate": 1},
        "baseline": _summary(a, left[:2]), "candidate": _summary(b, right, within=1),
        "verified": {"gains": {"low": 1, "high": 1}, "losses": {"low": 1, "high": 2},
                     "change": {"low": -1, "high": 0}, "both": 0, "neither": 0, "unresolved": 1},
        "within_target": {"gains": {"low": 1, "high": 1}, "losses": {"low": 0, "high": 2},
                          "change": {"low": -1, "high": 1}, "both": 0, "neither": 0,
                          "unresolved": 2},
    })
    _, reused = _roster("b", "c", 60)
    _reject(module.comparison_report, *args, reused)
