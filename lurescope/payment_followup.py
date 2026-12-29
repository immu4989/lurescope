"""Reconcile a private cents-first review list with a second payment register."""

from collections import defaultdict

from .audit_io import _digest, _encode
from .payment_exposure import _add_amount, _amount, _check_fields, _miss_interval, payment_exposure
from .payment_review import review_list

_FIELDS = ("baseline", "candidate", "label")
_OPEN = ("unknown", "unknown", "unresolved")


def _selection(before: dict, worklist: dict, pin: str) -> set[str]:
    _check_fields(worklist, {"schema", "register_sha256", "budget", "ids"})
    ids = worklist["ids"]
    if (type(worklist["schema"]) is not str or type(worklist["register_sha256"]) is not str
            or type(ids) is not list or len(ids) > 10_000
            or any(type(token) is not str for token in ids)
            or worklist != review_list(before, worklist["budget"], pin)):
        raise ValueError("review list does not match the register and budget")
    return set(ids)


def _state(row: dict) -> tuple[str, ...]:
    return tuple(row[key] for key in _FIELDS)


def _change(key: tuple, amount: dict) -> dict:
    old, new, selected = key
    return {
        "before": dict(zip(_FIELDS, old, strict=True)),
        "after": dict(zip(_FIELDS, new, strict=True)),
        "selected": selected,
        **amount,
    }


def payment_followup(
    before: dict, worklist: dict, after: dict, before_sha256: str,
) -> tuple[dict, dict]:
    """Return ID-free transitions and observed versus planned width reductions.

    The caller checks all three raw-file pins before parsing. List order and
    membership must reproduce exactly. Register row order is immaterial.
    """
    selected = _selection(before, worklist, before_sha256)
    old_cells, old_report = payment_exposure(before)
    new_cells, new_report = payment_exposure(after)
    updates = {row["id"]: row for row in after["payments"]}
    if len(updates) != len(before["payments"]):
        raise ValueError("changed payment set")
    groups = defaultdict(_amount)
    completed = partial = unchanged = 0
    planned = _amount()
    observed = _amount()
    for row in before["payments"]:
        token = row["id"]
        updated = updates.get(token)
        cents = row["usd_cents"]
        if updated is None or updated["usd_cents"] != cents:
            raise ValueError("changed payment identity or amount")
        old, new = _state(row), _state(updated)
        chosen = token in selected
        if not chosen and old != new:
            raise ValueError("change outside review list")
        if chosen:
            if any(a != b and a != missing for a, b, missing in zip(old, new, _OPEN, strict=True)):
                raise ValueError("changed a known observation")
            if old == new:
                unchanged += 1
            elif any(v == gap for v, gap in zip(new, _OPEN, strict=True)):
                partial += 1
            else:
                completed += 1
            low, high = _miss_interval(row)
            left, right = _miss_interval(updated)
            width = high - low
            removed = width - (right - left)
            planned["payments"] += width
            planned["usd_cents"] += width * cents
            observed["payments"] += removed
            observed["usd_cents"] += removed * cents
        _add_amount(groups[old, new, chosen], cents)

    budget = worklist["budget"]
    changes = {
        "schema": "lure-payment-changes-v1",
        "budget": budget,
        "changes": [_change(key, amount) for key, amount in sorted(groups.items())],
    }
    report = {
        "schema": "lure-payment-followup-v1",
        "budget": budget,
        "total": len(updates),
        "selected": len(selected),
        "completed": completed,
        "partial": partial,
        "unchanged": unchanged,
        "before_cells_sha256": _digest(_encode(old_cells)),
        "after_cells_sha256": _digest(_encode(new_cells)),
        "before": old_report["change"]["missed_fraud"],
        "after": new_report["change"]["missed_fraud"],
        "planned_reduction": planned,
        "observed_reduction": observed,
    }
    return changes, report
