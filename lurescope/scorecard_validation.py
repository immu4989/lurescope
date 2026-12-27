"""Validate v2 scorecard aggregates without evaluating detectors or trusting metadata."""

from .scorecard_metrics import MEASUREMENT_VERSION

_REQUIRED = {"measurement_version", "threshold", "n_fraud", "detectors"}
_OPTIONAL = {"attacks", "corpus", "experiment", "replay_only"}
_ROW = {
    "n_caught", "clean_abstain", "clean_scored", "clean_coverage", "clean_recall",
    "clean_recall_upper", "attacks",
}
_PAIRED = {"raw", "normalized", "evasion_raw", "evasion_normalized"}
_OUTCOMES = {
    "status", "n_eligible", "n_scored", "n_abstained", "n_evaded", "coverage",
    "evasion", "evasion_observed", "evasion_lower", "evasion_upper",
}


def _fields(obj, required, label, optional=frozenset()):
    if (type(obj) is not dict or len(obj) > len(required) + len(optional)
            or any(type(key) is not str for key in obj)
            or not required <= obj.keys() <= required | optional):
        raise ValueError(f"invalid {label} fields")


def _panel(values, label, kind=dict):
    if type(values) is not kind or not 1 <= len(values) <= 64:
        raise ValueError(f"expected 1 to 64 {label}")
    for name in values:
        if (type(name) is not str or not 1 <= len(name) <= 128
                or not name.isprintable() or name != name.strip()):
            raise ValueError(f"invalid name in {label}")
    names = set(values)
    if len(names) != len(values):
        raise ValueError(f"duplicate name in {label}")
    return names


def _count(obj, key, maximum, minimum=0):
    value = obj[key]
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"invalid {key} count")
    return value


def _probability(value):
    # Restrict to JSON numbers before comparison; never coerce bool or huge integers.
    return (type(value) is int or type(value) is float) and 0 <= value <= 1


def _rate(obj, key, expected):
    value = obj[key]
    if expected is None:
        if value is not None:
            raise ValueError(f"{key} must be null")
    elif not _probability(value) or value != expected:
        raise ValueError(f"{key} does not match counts")


def _clean(row, total):
    _fields(row, _ROW, "detector")
    scored = _count(row, "clean_scored", total)
    abstained = _count(row, "clean_abstain", total)
    caught = _count(row, "n_caught", scored)
    if scored + abstained != total:
        raise ValueError("clean counts do not sum to n_fraud")
    _rate(row, "clean_coverage", scored / total)
    _rate(row, "clean_recall", caught / total)
    _rate(row, "clean_recall_upper", (caught + abstained) / total)
    return caught


def _outcomes(metrics, caught, threshold):
    _fields(metrics, _OUTCOMES, "attacked outcome")
    eligible = _count(metrics, "n_eligible", caught)
    scored = _count(metrics, "n_scored", caught)
    abstained = _count(metrics, "n_abstained", caught)
    evaded = _count(metrics, "n_evaded", scored)
    if threshold == 0 and evaded:
        raise ValueError("no probability can fall below a zero threshold")
    if eligible != caught or scored + abstained != caught:
        raise ValueError("attacked counts do not match n_caught")

    status = "no_eligible" if not caught else "inconclusive" if abstained else "complete"
    if type(metrics["status"]) is not str or metrics["status"] != status:
        raise ValueError("status does not match attacked counts")
    lower = evaded / caught if caught else None
    point = None if abstained else lower
    _rate(metrics, "coverage", scored / caught if caught else None)
    _rate(metrics, "evasion", point)
    _rate(metrics, "evasion_observed", evaded / scored if scored else None)
    _rate(metrics, "evasion_lower", lower)
    _rate(metrics, "evasion_upper", (evaded + abstained) / caught if caught else None)
    return point


def validate_card(card) -> None:
    """Raise ValueError for invalid v2 measurements. Metadata contents remain untrusted."""
    _fields(card, _REQUIRED, "scorecard", _OPTIONAL)
    version = card["measurement_version"]
    if type(version) is not str or version != MEASUREMENT_VERSION:
        raise ValueError("unsupported scorecard measurement version")
    threshold = card["threshold"]
    if not _probability(threshold):
        raise ValueError("threshold must be a finite probability")
    total = _count(card, "n_fraud", 1_000_000_000, minimum=1)
    for key, kind in (("corpus", dict), ("experiment", dict), ("replay_only", bool)):
        if key in card and type(card[key]) is not kind:
            raise ValueError(f"invalid {key} type")

    detectors = card["detectors"]
    _panel(detectors, "detectors")
    flat = "attacks" in card
    panel = _panel(card["attacks"], "attacks", list) if flat else None
    for row in detectors.values():
        caught = _clean(row, total)
        if threshold == 0 and caught != row["clean_scored"]:
            raise ValueError("every scored probability must meet a zero threshold")
        attacks = _panel(row["attacks"], "attacks")
        if panel is None:
            panel = attacks
        if attacks != panel:
            raise ValueError("detectors must share the same attack panel")
        if len(detectors) * len(panel) > 512:
            raise ValueError("scorecard exceeds 512 detector/attack pairs")
        for cell in row["attacks"].values():
            if flat:
                _outcomes(cell, caught, threshold)
            else:
                _fields(cell, _PAIRED, "paired attack")
                for side in ("raw", "normalized"):
                    point = _outcomes(cell[side], caught, threshold)
                    _rate(cell, f"evasion_{side}", point)
