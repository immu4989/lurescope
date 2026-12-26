"""Cross-check saved Shadow Inbox metadata without loading detectors or proofs."""

INPUT_FORMATS = ("auto", "eml", "maildir", "mbox")


def validate_sources(run: dict) -> None:
    """Check per-source bounds after both count maps have passed total validation."""
    raw = run["source_type_counts"]
    for source, unique in run["unique_source_type_counts"].items():
        if unique > raw.get(source, 0):
            raise ValueError("Shadow Inbox unique source count exceeds its candidate count")


def _matches_threshold(assessment: dict, requested: float | None) -> bool:
    """Mirror score resolution without consulting the current deployment policy."""
    source = assessment["threshold_source"]
    threshold = assessment["threshold"]
    policy_id = assessment["policy_id"]
    if requested is not None:
        return source == "request" and threshold == requested and policy_id is None
    if source == "default":
        return threshold == 0.5 and policy_id is None
    return (
        source == "validated_policy"
        and bool(policy_id)
        and len(policy_id) <= 256
        and not any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in policy_id)
    )


def validate_summary(entries: list, summary: dict) -> None:
    """Bind a v1 summary's settings and tier counts to validated manifest events."""
    if summary["privacy_profile"] not in ("salted-commitment", "correlatable"):
        raise ValueError("Invalid Shadow Inbox privacy profile")
    # A saved detector ID is evidence, not a request to load a current detector.
    detector = summary["detector"]
    if (
        not isinstance(detector, str)
        or len(detector) > 100
        or not detector.strip()
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 or 0xD800 <= ord(c) <= 0xDFFF for c in detector)
    ):
        raise ValueError("Invalid Shadow Inbox detector")
    requested = summary["requested_threshold"]
    if requested is not None and (type(requested) not in (int, float) or not 0 <= requested <= 1):
        raise ValueError("Invalid Shadow Inbox requested threshold")
    signed = summary["proofs_signed"]
    if type(signed) is not bool:
        raise ValueError("Shadow Inbox proofs_signed must be boolean")

    if {entry["input_index"] for entry in entries} != set(range(1, len(entries) + 1)):
        raise ValueError("Incomplete Shadow Inbox input indices")
    expected = {"high": 0, "review": 0, "low": 0}
    artifact_type = "dsse" if signed else "statement"
    for entry in entries:
        if entry["status"] == "error":
            continue
        expected[entry["risk_tier"]] += 1
        assessment = entry["assessment"]
        if assessment["detector"] != detector:
            raise ValueError("Inconsistent Shadow Inbox detector")
        if not _matches_threshold(assessment, requested):
            raise ValueError("Inconsistent Shadow Inbox threshold")
        # Manifest parsing already binds the artifact type to its filename and signatures.
        if entry["proof"]["artifact_type"] != artifact_type:
            raise ValueError("Inconsistent Shadow Inbox proof signing metadata")

    counts = summary["risk_counts"]
    if counts != expected or any(type(count) is not int for count in counts.values()):
        raise ValueError("Inconsistent Shadow Inbox risk counts")
