"""Rehearse an offline handoff with two synthetic pilot runs and five slots.

Run as a module from LureScope with a reviewed LureBench candidate. Coordinator
follow-up stays private. Use --addendum to replay late evidence and check that
a different pilot cannot replace an original run. Times and failed outcomes
are examples, not measurements. Local hashes do not authenticate participants.
"""

import sys
from contextlib import redirect_stderr, redirect_stdout, suppress
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from lurescope import cli
from lurescope.audit_io import _digest, _encode, _publish
from lurescope.local_io import read_regular_file


def _supports_followup() -> bool:
    try:
        from lurebench.pilot_replication import replication_accounting
    except ImportError:
        return False
    return callable(replication_accounting)


def _supports_addendum() -> bool:
    try:
        from lurebench.pilot_replication import addendum_report
    except ImportError:
        return False
    return callable(addendum_report)


def _call(entry, args, *, reject=False):
    # Show nothing from an intermediate step, including temporary paths.
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        try:
            status = entry(args)
        except SystemExit as exc:
            raise ValueError("unexpected CLI exit") from exc
    if reject:
        if status != 2 or out.getvalue() or not err.getvalue():
            raise ValueError("expected the negative control to fail cleanly")
    elif status != 0 or err.getvalue():
        raise ValueError("handoff command failed")
    return out.getvalue().encode("utf-8")


def _write_demo_output(encoded: bytes) -> int:
    stdout = sys.stdout
    try:
        stream = getattr(stdout, "buffer", stdout)
        data = encoded.decode("utf-8") if stream is stdout else encoded
        if stream.write(data) != len(data):
            raise OSError("incomplete output")
        stdout.flush()
    except (Exception, KeyboardInterrupt):
        # Prevent a failed flush from being retried at shutdown (exit 120).
        # Never close a stream supplied by the caller.
        if stdout is sys.__stdout__ and stdout is not None:
            with suppress(OSError, ValueError):
                stdout.close()
        print("Cannot write pilot demo output.", file=sys.stderr)
        return 2
    return 0


class _Pilot(NamedTuple):
    bundle: Path
    receipt_pin: str
    manifest_pin: str


def _pilot(bundle: Path) -> _Pilot:
    from lurescope.operational_pilot import MAX_ARTIFACT_BYTES

    _call(cli.main, ["pilot", "run", "--out", str(bundle), "--json"])
    receipt = read_regular_file(bundle / "operational-pilot-receipt.json",
                                maximum=MAX_ARTIFACT_BYTES, private=True)
    manifest = read_regular_file(bundle / "manifest.jsonl",
                                 maximum=MAX_ARTIFACT_BYTES, private=True)
    return _Pilot(bundle, _digest(receipt), _digest(manifest))


def _attempt(path, inputs, slot, outcome, *, pilot=None, seconds=None, flag="--attempt"):
    args = ["pilot-attempt", *inputs, "--slot", str(slot), "--out", str(path)]
    if pilot is not None:
        args += ["--bundle", str(pilot.bundle), "--receipt-sha256", pilot.receipt_pin]
    else:
        args += ["--outcome", outcome]
    if seconds is not None:
        args += ["--elapsed-seconds", str(seconds)]
    result = _call(cli.main, args)
    raw = read_regular_file(path, maximum=4096, private=True)
    if raw != _encode({
        "schema": "lure-pilot-attempt-v1", "plan_sha256": inputs[-1], "slot": slot,
        "outcome": outcome, "elapsed_seconds": seconds,
        "manifest_sha256": pilot.manifest_pin if pilot else None,
    }):
        raise ValueError("unexpected attempt evidence")
    pin = _digest(raw)
    if result != _encode({"attempt_sha256": pin, "outcome": outcome}):
        raise ValueError("unexpected attempt")
    return [flag, str(path), pin]


def _evidence_pin(attempts):
    evidence = "".join(f"{slot}:{pin}\n" for slot, (_, _, pin) in sorted(attempts.items()))
    return _digest(evidence.encode("ascii"))


def _arguments(groups):
    return [arg for group in groups for arg in group]


def _run(root: Path, *, addendum=False) -> dict:
    from lurebench.cli import main as aggregate

    plan = root / "plan.json"
    raw = _encode({"schema": "lure-pilot-replication-plan-v1", "study_id": "a" * 32,
                   "slots": 5, "target_seconds": 120})
    _publish(plan, raw)
    inputs = [str(plan), "--expected-sha256", _digest(raw)]
    attempts, pilots = {}, {}
    for slot, outcome in enumerate(("verified", "verified", "setup_failed", "stopped"), 1):
        if outcome == "verified":
            pilots[slot] = _pilot(root / f"pilot-{slot}")
        attempts[slot] = _attempt(root / f"attempt-{slot}.json", inputs, slot, outcome,
                                  pilot=pilots.get(slot), seconds=120 if slot == 1 else None)

    # Bind both artifacts to the exact returns in numeric slot order.
    bench = ["pilot-replication", *inputs]
    arguments = _arguments(attempts.values())
    followup = root / "followup.json"
    summary = _call(aggregate, [*bench, *arguments, "--followup-out", str(followup)])
    pins = {"plan_sha256": _digest(raw), "evidence_sha256": _evidence_pin(attempts)}
    expected = {
        "slots": 5, "target_seconds": 120, "reported": 4, "missing": 1,
        "outcomes": {"verified": 2, "setup_failed": 1, "run_failed": 0,
                     "verification_failed": 0, "stopped": 1},
        "verified_timing": {"within_target": 1, "over_target": 0, "unknown": 1},
        "possible_verified": {"low": 2, "high": 3},
        "possible_within_target": {"low": 1, "high": 3},
    }
    cutoff = {"schema": "lure-pilot-replication-v1", **pins, **expected}
    if summary != _encode(cutoff):
        raise ValueError("unexpected replication counts")
    private = read_regular_file(followup, maximum=4096, private=True)
    if private != _encode({
        "schema": "lure-pilot-followup-v1", **pins,
        "missing_slots": [5], "untimed_verified_slots": [2],
    }):
        raise ValueError("unexpected coordinator follow-up")

    saved = root / "summary.json"
    _publish(saved, summary)
    verify = ["--verify", str(saved)]
    verify_private = ["--verify-followup", str(followup)]
    replay = _arguments(reversed(attempts.values()))
    if _call(aggregate, [*bench, *replay, *verify, *verify_private]) != summary:
        raise ValueError("replay mismatch")
    _call(aggregate, [*bench, *arguments, *attempts[1]], reject=True)

    # Losing the setup failure must invalidate each artifact on its own.
    omitted = [arg for slot, group in attempts.items() if slot != 3 for arg in group]
    for check in (verify, verify_private):
        _call(aggregate, [*bench, *omitted, *check], reject=True)
    if addendum:
        return _addendum(saved, inputs, attempts, pilots, cutoff, expected)
    return {"synthetic": True, **expected, "replay": "matched", "duplicate": "rejected"}


def _addendum(saved, inputs, attempts, pilots, cutoff, before):
    from lurebench.cli import main as aggregate

    root = saved.parent
    # Reverify the original bundle against its retained receipt, not a retry.
    timed = _attempt(root / "timed.json", inputs, 2, "verified", pilot=pilots[2],
                     seconds=121, flag="--supplement")
    late = _attempt(root / "late.json", inputs, 5, "run_failed", flag="--supplement")
    after = {
        **before, "reported": 5, "missing": 0,
        "outcomes": {**before["outcomes"], "run_failed": 1},
        "verified_timing": {"within_target": 1, "over_target": 1, "unknown": 0},
        "possible_verified": {"low": 2, "high": 2},
        "possible_within_target": {"low": 1, "high": 1},
    }
    cutoff_pin = _digest(_encode(cutoff))
    bench = ["pilot-replication", *inputs, "--cutoff", str(saved), cutoff_pin]
    originals = _arguments(attempts.values())
    report = _call(aggregate, [*bench, *originals, *timed, *late])
    if report != _encode({
        "schema": "lure-pilot-addendum-v1", "cutoff_sha256": cutoff_pin, "cutoff": cutoff,
        "supplemented": {**cutoff, **after,
                         "evidence_sha256": _evidence_pin({**attempts, 2: timed, 5: late})},
        "late_returns": 1, "times_supplied": 1,
    }):
        raise ValueError("unexpected addendum")

    retained = root / "addendum.json"
    _publish(retained, report)
    replay = _arguments(reversed(attempts.values()))
    args = [*bench, *replay, *late, *timed, "--verify", str(retained)]
    if _call(aggregate, args) != report:
        raise ValueError("addendum replay mismatch")
    # The time alone is admissible, but cannot replay the two-supplement report.
    _call(aggregate, [*bench, *originals, *timed, "--verify", str(retained)], reject=True)

    # A fresh, distinct manifest isolates substitution from reuse, duplicate
    # slots and stale --verify bytes. Only the original manifest is admissible.
    other = _pilot(root / "different-pilot")
    if any(other.manifest_pin == pilot.manifest_pin for pilot in pilots.values()):
        raise ValueError("expected a distinct pilot")
    substitute = _attempt(root / "substitute.json", inputs, 2, "verified", pilot=other,
                          seconds=121, flag="--supplement")
    _call(aggregate, [*bench, *originals, *substitute, *late], reject=True)
    return {
        "synthetic": True, "cutoff": before, "supplemented": after,
        "late_returns": 1, "times_supplied": 1,
        "replay": "matched", "substitution": "rejected",
    }


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args in (["-h"], ["--help"]):
        return _write_demo_output(f"{__doc__}\n".encode("utf-8"))
    addendum = args == ["--addendum"]
    if args and not addendum:
        print("This synthetic rehearsal takes no inputs.", file=sys.stderr)
        return 2
    try:
        if addendum and not _supports_addendum():
            print("A reviewed LureBench with pilot-replication addendum support is required.",
                  file=sys.stderr)
            return 2
        if not _supports_followup():
            print("A reviewed LureBench with pilot-replication follow-up is required. "
                  "See docs/OPERATIONAL_PILOT.md.", file=sys.stderr)
            return 2
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            result = _run(root, addendum=True) if addendum else _run(root)
    except (Exception, KeyboardInterrupt):
        print("Synthetic pilot rehearsal failed. Check both source versions and "
              "private temporary storage.", file=sys.stderr)
        return 2
    return _write_demo_output(_encode(result))


if __name__ == "__main__":
    raise SystemExit(main())
