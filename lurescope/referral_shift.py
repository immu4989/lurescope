"""Mixed-direction, blinded-by-design referral change samples from a private roster.

Case tokens must be independently randomized and opaque. The operator must
establish the paired cohort and protect it from reviewers. A witnessed draw
and independent pins are required; membership checks cannot prove randomness.
"""

from __future__ import annotations

import re
import secrets
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .audit_io import _MAX_ARTIFACT, _digest, _encode, _pin, _publish
from .json_limits import strict_json_loads
from .local_io import read_regular_file
from .shift_bounds import referral_shift

_MAX_FRAME = 2 * 1024 * 1024
_GROUPS = ("added", "removed")


def _object(value, fields):
    if type(value) is not dict or value.keys() != fields:
        raise ValueError("unexpected fields in referral audit")


def _private(path, expected, maximum):
    _pin(expected)
    raw = read_regular_file(path, maximum=maximum, private=True)
    if _digest(raw) != expected:
        raise ValueError("referral audit input differs from its pin")
    return raw


@dataclass(frozen=True)
class _Frame:
    members: dict[str, list[str]]
    quota: dict[str, int]
    both: int
    neither: int
    confidence: int


def _frame(raw: bytes) -> _Frame:
    doc = strict_json_loads(raw)
    _object(doc, {"schema", "protocol_sha256", "confidence_bps",
                  "sample_added", "sample_removed", "cases"})
    if doc["schema"] != "lurescope-referral-frame-v1":
        raise ValueError("unsupported referral frame")
    _pin(doc["protocol_sha256"])
    confidence = doc["confidence_bps"]
    if type(confidence) is not int or not 1 <= confidence <= 9996:
        raise ValueError("invalid confidence for a four-tail comparison")
    cases = doc["cases"]
    if type(cases) is not list or not 1 <= len(cases) <= 10_000:
        raise ValueError("invalid referral cohort size")

    seen = set()
    members: dict[str, list[str]] = {name: [] for name in _GROUPS}
    both = neither = 0
    for row in cases:
        _object(row, {"id", "baseline", "candidate"})
        token, old, new = row["id"], row["baseline"], row["candidate"]
        if type(token) is not str or not re.fullmatch("[0-9a-f]{32}", token) or token in seen:
            raise ValueError("invalid or repeated case token")
        seen.add(token)
        if type(old) is not bool or type(new) is not bool:
            raise ValueError("each case needs both referral decisions")
        if old != new:
            members["added" if new else "removed"].append(token)
        elif old:
            both += 1
        else:
            neither += 1

    quota = {name: doc["sample_" + name] for name in _GROUPS}
    for name, size in quota.items():
        if type(size) is not int or not 0 <= size <= len(members[name]) <= 1000:
            raise ValueError("invalid direction size or sample quota")
        members[name].sort()
    return _Frame(members, quota, both, neither, confidence)


def _selection(frame_pin, ids):
    return _encode({"schema": "lurescope-referral-draw-v1", "frame_sha256": frame_pin, "ids": ids})


def draw(frame: Path, output: Path, *, expected_frame_sha256: str) -> dict:
    """Create one private mixed worklist, never including the policy directions."""
    data = _frame(_private(frame, expected_frame_sha256, _MAX_FRAME))
    rng = secrets.SystemRandom()
    ids = []
    for name in _GROUPS:
        ids.extend(rng.sample(data.members[name], data.quota[name]))
    rng.shuffle(ids)
    raw = _selection(expected_frame_sha256, ids)
    _private(frame, expected_frame_sha256, _MAX_FRAME)
    _publish(Path(output), raw)
    return {"schema": "lurescope-referral-draw-receipt-v1",
            "draw_sha256": _digest(raw), "selected": len(ids)}


def _replay(data, raw, frame_pin):
    selection = strict_json_loads(raw)
    _object(selection, {"schema", "frame_sha256", "ids"})
    ids = selection["ids"]
    if (type(ids) is not list or len(ids) != sum(data.quota.values())
            or not all(type(token) is str for token in ids)
            or len(set(ids)) != len(ids) or raw != _selection(frame_pin, ids)):
        raise ValueError("invalid referral draw or frame binding")
    selected = set(ids)
    groups = {name: selected.intersection(data.members[name]) for name in _GROUPS}
    # Disjoint membership and the exact combined length rule out outside cases.
    if any(len(groups[name]) != data.quota[name] for name in _GROUPS):
        raise ValueError("draw does not reproduce the group quotas")
    return groups


def _reviews(raw, groups):
    doc = strict_json_loads(raw)
    _object(doc, {"schema", "labels"})
    labels = doc["labels"]
    if (doc["schema"] != "lurescope-referral-labels-v1" or type(labels) is not dict
            or not labels.keys() <= groups["added"] | groups["removed"]
            or any(label not in ("fraud", "benign", "uncertain") for label in labels.values())):
        raise ValueError("invalid labels for this draw")
    return labels


def report(frame: Path, selection: Path, labels: Path, *, expected_frame_sha256: str,
           expected_draw_sha256: str, expected_labels_sha256: str) -> dict:
    """Recheck the witnessed draw and include every pending review in the bounds."""
    sources = [(frame, expected_frame_sha256, _MAX_FRAME),
               (selection, expected_draw_sha256, _MAX_ARTIFACT),
               (labels, expected_labels_sha256, _MAX_ARTIFACT)]
    roster, chosen, decisions = (_private(*source) for source in sources)
    data = _frame(roster)
    groups = _replay(data, chosen, expected_frame_sha256)
    reviewed = _reviews(decisions, groups)
    counts = {}
    for name, ids in groups.items():
        totals = Counter(reviewed.get(token, "uncertain") for token in ids)
        counts[name] = {"population": len(data.members[name]), "sample": len(ids),
                        "confirmed": totals["fraud"], "unresolved": totals["uncertain"]}
    result = referral_shift(**counts, both=data.both, neither=data.neither,
                            confidence_bps=data.confidence)
    for source in sources:
        _private(*source)
    return result
