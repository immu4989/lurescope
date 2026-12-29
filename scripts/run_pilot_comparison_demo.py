"""Rehearse six matched offline pilots with a reviewed LureBench checkout.

From LureScope: PYTHONPATH=../lurebench python -B -m scripts.run_pilot_comparison_demo
Both arms run the same code. Synthetic revision pins stand in for externally
approved artifact identifiers, not proof of versions, identity or run order.
Times and failures are examples, not measurements. All evidence is temporary.
"""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from lurescope import cli
from lurescope.audit_io import _digest, _encode, _publish
from lurescope.local_io import read_regular_file

if __package__:
    from .run_replication_demo import _call, _write_demo_output
else:
    from run_replication_demo import _call, _write_demo_output

_ROSTER = {"slots": 6, "target_seconds": 60}
_PAIRS = [(1, 2), (2, 1), (3, 4), (4, 3), (5, 6), (6, 5)]
_RETURNS = {
    "baseline": [(1, "verified", 60), (2, "setup_failed", None), (3, "run_failed", None),
                 (4, "verified", 55), (5, "verified", 45), (6, "verified", None)],
    # Candidate slots 3 and 6 have no return.
    "candidate": [(1, "verified", 55), (2, "verification_failed", None),
                  (4, "verified", 60), (5, "verified", 40)],
}

# Hand-counted expectations, independent of the producer's comparison and replay.
_ARMS = {
    "baseline": {
        "reported": 6, "missing": 0,
        "outcomes": {"verified": 4, "setup_failed": 1, "run_failed": 1,
                     "verification_failed": 0, "stopped": 0},
        "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 1},
        "possible_verified": {"low": 4, "high": 4},
        "possible_within_target": {"low": 3, "high": 4},
    },
    "candidate": {
        "reported": 4, "missing": 2,
        "outcomes": {"verified": 3, "setup_failed": 0, "run_failed": 0,
                     "verification_failed": 1, "stopped": 0},
        "verified_timing": {"within_target": 3, "over_target": 0, "unknown": 0},
        "possible_verified": {"low": 3, "high": 5},
        "possible_within_target": {"low": 3, "high": 5},
    },
}
_MATCHED = {
    "planned_first": {"baseline": 3, "candidate": 3},
    "verified": {
        "gains": {"low": 2, "high": 2}, "losses": {"low": 1, "high": 3},
        "change": {"low": -1, "high": 1}, "both": 1, "neither": 0, "unresolved": 2,
    },
    "within_target": {
        "gains": {"low": 2, "high": 3}, "losses": {"low": 1, "high": 3},
        "change": {"low": -1, "high": 2}, "both": 0, "neither": 0, "unresolved": 3,
    },
}


def _supports_comparison() -> bool:
    try:
        from lurebench.cli import main
        from lurebench.pilot_comparison import comparison_report
    except ImportError:
        return False
    return callable(main) and callable(comparison_report)


def _save(path: Path, data: dict) -> tuple[str, str]:
    raw = _encode(data)
    _publish(path, raw)
    return str(path), _digest(raw)


def _register(root: Path):
    plans = {
        arm: _save(root / f"{arm}.json", {
            "schema": "lure-pilot-replication-plan-v1", "study_id": study_id, **_ROSTER,
        })
        for arm, study_id in (("baseline", "ab" * 16), ("candidate", "cd" * 16))
    }
    pairing = _save(root / "pairing.json", {
        "schema": "lure-pilot-pairing-v1",
        "baseline_plan_sha256": plans["baseline"][1],
        "candidate_plan_sha256": plans["candidate"][1],
        "baseline_revision_sha256": _digest(b"synthetic baseline artifact"),
        "candidate_revision_sha256": _digest(b"synthetic candidate artifact"),
        "pairs": [{"baseline_slot": a, "candidate_slot": b,
                   "first": "baseline" if a % 2 else "candidate"} for a, b in _PAIRS],
    })
    return plans, pairing


def _attempt(root, arm, plan, slot, outcome, seconds, *, reuse=None):
    name = f"{arm}-{slot}" if reuse is None else "reused"
    path = root / f"{name}.json"
    args = ["pilot-attempt", plan[0], "--expected-sha256", plan[1],
            "--slot", str(slot), "--out", str(path)]
    manifest = None
    if outcome == "verified":
        from lurescope.operational_pilot import MAX_ARTIFACT_BYTES

        bundle = reuse
        if bundle is None:
            bundle = root / f"pilot-{name}"
            _call(cli.main, ["pilot", "run", "--out", str(bundle), "--json"])
        receipt = read_regular_file(bundle / "operational-pilot-receipt.json",
                                    maximum=MAX_ARTIFACT_BYTES, private=True)
        manifest = _digest(read_regular_file(bundle / "manifest.jsonl",
                                             maximum=MAX_ARTIFACT_BYTES, private=True))
        args += ["--bundle", str(bundle), "--receipt-sha256", _digest(receipt)]
        if seconds is not None:
            args += ["--elapsed-seconds", str(seconds)]
    else:
        args += ["--outcome", outcome]
    result = _call(cli.main, args)
    raw = read_regular_file(path, maximum=4096, private=True)
    if raw != _encode({
        "schema": "lure-pilot-attempt-v1", "plan_sha256": plan[1], "slot": slot,
        "outcome": outcome, "elapsed_seconds": seconds, "manifest_sha256": manifest,
    }):
        raise ValueError("attempt does not match the assigned evidence")
    pin = _digest(raw)
    if result != _encode({"attempt_sha256": pin, "outcome": outcome}):
        raise ValueError("unexpected attempt")
    return [f"--{arm}-attempt", str(path), pin]


def _expected(pairing_pin, plans, attempts):
    report = {"schema": "lure-pilot-comparison-v1", "pairing_sha256": pairing_pin,
              **_ROSTER, **_MATCHED}
    for arm, counts in _ARMS.items():
        evidence = "".join(f"{slot}:{args[2]}\n" for (side, slot), args in sorted(attempts.items())
                           if side == arm)
        report[arm] = {
            "schema": "lure-pilot-replication-v1", "plan_sha256": plans[arm][1],
            "evidence_sha256": _digest(evidence.encode("ascii")), **_ROSTER, **counts,
        }
    return _encode(report)


def _arguments(groups):
    return [arg for group in groups for arg in group]


def _run(root: Path) -> dict:
    from lurebench.cli import main as compare

    plans, (pairing, pin) = _register(root)
    bench = ["pilot-comparison", pairing, "--expected-sha256", pin,
             "--baseline-plan", plans["baseline"][0], "--candidate-plan", plans["candidate"][0]]
    attempts = {
        (arm, slot): _attempt(root, arm, plans[arm], slot, outcome, seconds)
        for arm, rows in _RETURNS.items() for slot, outcome, seconds in rows
    }
    args = [*bench, *_arguments(attempts.values())]
    summary = _call(compare, args)
    if summary != _expected(pin, plans, attempts):
        raise ValueError("unexpected comparison")

    saved = root / "summary.json"
    _publish(saved, summary, maximum=4096)
    replay = [*bench, *_arguments(reversed(attempts.values())), "--verify", str(saved)]
    if _call(compare, replay) != summary:
        raise ValueError("replay mismatch")
    # The same JSON without the final LF must fail an exact-byte replay.
    changed = root / "changed.json"
    _publish(changed, summary[:-1])
    _call(compare, [*args, "--verify", str(changed)], reject=True)

    # Replace, don't append: the slot and plan are valid. Omit --verify so
    # only cross-arm manifest reuse, not a stale summary, can explain rejection.
    attempts["candidate", 5] = _attempt(
        root, "candidate", plans["candidate"], 5, "verified", 40, reuse=root / "pilot-baseline-1",
    )
    _call(compare, [*bench, *_arguments(attempts.values())], reject=True)
    # Emit only the checked aggregate counts, never the producer's raw report.
    result = {"synthetic": True, "synthetic_revision_pins": True, "same_running_code": True,
              **_ROSTER, **_MATCHED}
    for arm, counts in _ARMS.items():
        result[arm] = {
            "reported": counts["reported"], "missing": counts["missing"],
            "verified": counts["outcomes"]["verified"],
            "within_target": counts["verified_timing"]["within_target"],
            "untimed_verified": counts["verified_timing"]["unknown"],
        }
    return result


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args:
        print("This synthetic comparison takes no inputs.", file=sys.stderr)
        return 2
    try:
        if not _supports_comparison():
            print("A reviewed LureBench with pilot-comparison is required.", file=sys.stderr)
            return 2
        with TemporaryDirectory() as directory:
            result = _run(Path(directory).resolve())
    except (Exception, KeyboardInterrupt):
        print("Synthetic pilot comparison failed. Check both source versions and "
              "private temporary storage.", file=sys.stderr)
        return 2
    return _write_demo_output(_encode(result))


if __name__ == "__main__":
    raise SystemExit(main())
