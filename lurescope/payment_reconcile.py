"""Join a pinned private payment delivery and report coverage without payment IDs."""

from .audit_io import _digest, _encode, _pin
from .json_limits import strict_json_loads
from .payment_exposure import _add_amount, _amount, _check_fields, _validate


def _load(raw: bytes, pin: str, maximum: int = 2 * 1024 * 1024) -> dict:
    _pin(pin)
    if type(raw) is not bytes or len(raw) > maximum or _digest(raw) != pin:
        raise ValueError("invalid payment delivery bytes")
    return strict_json_loads(raw)


def _frame(data: dict) -> dict[str, dict]:
    _check_fields(data, {"schema", "payments"})
    rows = data["payments"]
    if (data["schema"] != "lurescope-payment-frame-v1"
            or type(rows) is not list or not 1 <= len(rows) <= 10_000):
        raise ValueError("invalid payment frame")

    # Check the join keys before indexing. The register validator checks
    # their format, face values and all supplied decisions and labels together.
    payments = {}
    for row in rows:
        _check_fields(row, {"id", "usd_cents"})
        token = row["id"]
        if type(token) is not str or token in payments:
            raise ValueError("invalid or repeated frame ID")
        payments[token] = row
    return payments


def _side(data: dict, role: str, frame_sha256: str, payments: dict[str, dict]) -> dict:
    if role == "labels":
        _check_fields(data, {"schema", "frame_sha256", "labels"})
        if data["schema"] != "lurescope-payment-labels-v1":
            raise ValueError("invalid payment labels")
        rows, field = data["labels"], "label"
    else:
        _check_fields(data, {"schema", "frame_sha256", "policy", "decisions"})
        if data["schema"] != "lurescope-payment-decisions-v1" or data["policy"] != role:
            raise ValueError("invalid payment policy")
        rows, field = data["decisions"], "decision"
    if (data["frame_sha256"] != frame_sha256
            or type(rows) is not list or len(rows) > len(payments)):
        raise ValueError("invalid payment side for frame")

    values = {}
    for row in rows:
        _check_fields(row, {"id", field})
        token = row["id"]
        if type(token) is not str or token not in payments or token in values:
            raise ValueError("invalid or repeated payment side ID")
        values[token] = row[field]
    return values


def reconcile_payments(files: dict[str, bytes], expected_sha256: str) -> tuple[dict, dict]:
    """Return the complete, ID-sorted private register and its aggregate receipt."""
    _check_fields(files, {
        "manifest.json", "frame.json", "baseline.json", "candidate.json", "labels.json",
    })
    manifest = _load(files["manifest.json"], expected_sha256, 16 * 1024)
    _check_fields(manifest, {
        "schema", "payments", "usd_cents", "frame_sha256", "baseline_sha256",
        "candidate_sha256", "labels_sha256",
    })
    if (manifest["schema"] != "lurescope-payment-delivery-v1"
            or type(manifest["payments"]) is not int or type(manifest["usd_cents"]) is not int):
        raise ValueError("invalid payment manifest")

    frame_sha256 = manifest["frame_sha256"]
    payments = _frame(_load(files["frame.json"], frame_sha256))
    sides = {}
    for role in ("baseline", "candidate", "labels"):
        data = _load(files[f"{role}.json"], manifest[f"{role}_sha256"])
        sides[role] = _side(data, role, frame_sha256, payments)

    rows = [
        {
            **payments[token],
            "baseline": sides["baseline"].get(token, "unknown"),
            "candidate": sides["candidate"].get(token, "unknown"),
            "label": sides["labels"].get(token, "unresolved"),
        }
        for token in sorted(payments)
    ]
    register = {"schema": "lurescope-payment-register-v1", "payments": rows}
    _validate(register)
    total = {"payments": len(rows), "usd_cents": sum(row["usd_cents"] for row in rows)}
    if total["payments"] != manifest["payments"] or total["usd_cents"] != manifest["usd_cents"]:
        raise ValueError("payment frame does not match control totals")

    receipt = {
        "schema": "lurescope-payment-reconciliation-v1",
        "register_sha256": _digest(_encode(register)),
        "total": total,
        "incomplete": _amount(),
        "baseline": {"missing": _amount(), "explicit_unknown": _amount()},
        "candidate": {"missing": _amount(), "explicit_unknown": _amount()},
        "labels": {"missing": _amount(), "explicit_unresolved": _amount()},
    }
    for row in rows:
        token, cents = row["id"], row["usd_cents"]
        incomplete = False
        for policy in ("baseline", "candidate"):
            if row[policy] == "unknown":
                reason = "explicit_unknown" if token in sides[policy] else "missing"
                _add_amount(receipt[policy][reason], cents)
                incomplete = True
        if row["label"] == "unresolved":
            reason = "explicit_unresolved" if token in sides["labels"] else "missing"
            _add_amount(receipt["labels"][reason], cents)
            incomplete = True
        if incomplete:
            _add_amount(receipt["incomplete"], cents)
    return register, receipt
