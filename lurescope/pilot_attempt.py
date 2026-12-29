"""Author one minimal, plan-bound report for the offline synthetic pilot."""

import re
from pathlib import Path

from .audit_io import _digest, _encode, _pin
from .json_limits import strict_json_loads
from .local_io import artifact_path, read_regular_file
from .payment_io import check_private_file

_REPORTED_OUTCOMES = {"setup_failed", "run_failed", "verification_failed", "stopped"}


def _check_slot(raw: bytes, pin: str, slot: int) -> None:
    _pin(pin)
    if type(raw) is not bytes or len(raw) > 4096 or _digest(raw) != pin:
        raise ValueError("invalid replication plan bytes")
    plan = strict_json_loads(raw)
    if (
        type(plan) is not dict
        or plan.keys() != {"schema", "study_id", "slots", "target_seconds"}
        or plan["schema"] != "lure-pilot-replication-plan-v1"
        or type(plan["study_id"]) is not str
        or not re.fullmatch(r"[0-9a-f]{32}", plan["study_id"])
        or type(plan["slots"]) is not int
        or not 1 <= plan["slots"] <= 200
        or type(plan["target_seconds"]) is not int
        or not 1 <= plan["target_seconds"] <= 86_400
    ):
        raise ValueError("invalid replication plan")
    if type(slot) is not int or not 1 <= slot <= plan["slots"]:
        raise ValueError("invalid replication slot")


def _private_bytes(path: Path) -> bytes:
    from .operational_pilot import MAX_ARTIFACT_BYTES

    check_private_file(path)
    return read_regular_file(path, maximum=MAX_ARTIFACT_BYTES, private=True)


def _verified_manifest(bundle: Path, pin: str) -> str:
    # Reporting a setup failure must not require loading the pilot runtime.
    from . import operational_pilot

    _pin(pin)
    path = artifact_path(str(bundle / "operational-pilot-receipt.json"), ".json")
    raw = _private_bytes(path)
    if _digest(raw) != pin:
        raise ValueError("unapproved pilot receipt")
    approved = operational_pilot._validate_receipt(strict_json_loads(raw))
    detector_pin = approved["workflow"]["detector_artifact_sha256"]
    if detector_pin != operational_pilot.EXPECTED_DETECTOR_SHA256:
        raise ValueError("expected the current reviewed detector")

    verified = operational_pilot.verify_operational_pilot(bundle)
    # Python object equality alone would conflate true, 1 and 1.0.
    if _encode(verified) != _encode(approved):
        raise ValueError("verified receipt differs from approved receipt")
    manifest = next(item for item in verified["artifacts"] if item["file"] == "manifest.jsonl")
    payload = _private_bytes(bundle / "manifest.jsonl")
    if len(payload) != manifest["bytes"] or _digest(payload) != manifest["sha256"]:
        raise ValueError("pilot manifest changed")
    if _private_bytes(path) != raw:
        raise ValueError("pilot receipt changed")
    return manifest["sha256"]


def make_attempt(
    plan_raw: bytes,
    expected_sha256: str,
    slot: int,
    *,
    elapsed_seconds: int | None = None,
    bundle: Path | None = None,
    receipt_sha256: str | None = None,
    outcome: str | None = None,
) -> dict:
    """Return an unpublished attempt, deriving verified status only from local evidence."""
    _check_slot(plan_raw, expected_sha256, slot)
    if elapsed_seconds is not None and (
        type(elapsed_seconds) is not int or not 1 <= elapsed_seconds <= 604_800
    ):
        raise ValueError("invalid elapsed seconds")

    manifest_sha256 = None
    if outcome is None:
        if not isinstance(bundle, Path) or receipt_sha256 is None:
            raise ValueError("expected a pinned pilot bundle")
        try:
            manifest_sha256 = _verified_manifest(bundle, receipt_sha256)
        except (OSError, ValueError):
            raise ValueError("pilot bundle verification failed") from None
        outcome = "verified"
    elif (
        type(outcome) is not str
        or outcome not in _REPORTED_OUTCOMES
        or bundle is not None
        or receipt_sha256 is not None
    ):
        raise ValueError("invalid reported outcome")

    return {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": expected_sha256,
        "slot": slot,
        "outcome": outcome,
        "elapsed_seconds": elapsed_seconds,
        "manifest_sha256": manifest_sha256,
    }
