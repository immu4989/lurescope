"""Minimum risk implied by a stored email assessment's own claims.

This checks consistency, not the truth of the claims or actual detector execution.
Higher routing tiers remain permitted; no artifact is rewritten or re-scored.
"""

from __future__ import annotations

import math

_RANK = {"low": 0, "review": 1, "high": 2}


def minimum_email_risk(probability, threshold, evidence_codes):
    """Mirror the existing triage lower bounds, including equality boundaries."""
    for value in (probability, threshold):
        if (type(value) not in (int, float) or not 0 <= value <= 1
                or not math.isfinite(value)):
            raise ValueError("email risk requires finite probabilities")
    if (not isinstance(evidence_codes, (list, tuple)) or len(evidence_codes) > 32
            or any(not isinstance(code, str) or not 1 <= len(code) <= 100
                   for code in evidence_codes)
            or len(set(evidence_codes)) != len(evidence_codes)):
        raise ValueError("email risk requires bounded distinct evidence codes")
    if probability >= threshold or "executable_attachment" in evidence_codes:
        return "high"
    if evidence_codes or probability >= threshold * .6:
        return "review"
    return "low"


def validate_email_risk_claim(risk_tier, probability, threshold, evidence_codes):
    minimum = minimum_email_risk(probability, threshold, evidence_codes)
    if (not isinstance(risk_tier, str) or risk_tier not in _RANK
            or _RANK[risk_tier] < _RANK[minimum]):
        raise ValueError("email risk_tier is inconsistent with score or context evidence")
