"""Pre-draw projections from private synthetic plans, without draws or reports."""

import hashlib
import json
import os

import pytest

from lurescope import audit_family


def _encode(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _save(path, raw):
    path.touch(mode=0o600)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _register(root, sites=((20, 12), (6, 3)), confidence=9000):
    plans = []
    for i, (population, sample) in enumerate(sites):
        plan = {
            "schema": "lurescope-unrouted-plan-v1",
            "method": "fixed-srswor-sorted-case-id-forward-swaps-v1",
            "population": population, "sample": sample,
            "confidence_bps": 10_000 - (10_000 - confidence) // len(sites),
            "frame": {
                "candidates": population, "duplicates": 0, "failed": 0,
                "routed": 0, "unrouted": population,
            },
            "protocol_sha256": "a" * 64,
            "source_sha256": {
                key: hashlib.sha256(f"{i}-{key}".encode()).hexdigest()
                for key in ("run", "summary", "manifest")
            },
        }
        path = root / f"plan-{i}.json"
        plans.append((path, _save(path, _encode(plan))))
    family = root / "family.json"
    receipt = audit_family.register(plans, family, confidence_bps=confidence)
    return family, receipt["family_sha256"]


@pytest.fixture
def registered(tmp_path):
    return _register(tmp_path)


def _limits(capacity=12):
    return [{"capacity": capacity, "reserve": 2}, {"capacity": 6, "reserve": 0}]


def _snapshot(root):
    return {p: (p.stat().st_mtime_ns, p.stat().st_ino, p.read_bytes()) for p in root.iterdir()}


@pytest.mark.parametrize("capacity,target,within_capacity,within_target", [
    (12, 9, True, True),
    (12, 8, True, False),
    (11, 9, False, True),  # Spare capacity at the second site cannot offset the first.
    (11, 0, False, False),
])
def test_exact_read_only_projection(registered, capacity, target, within_capacity, within_target):
    family, pin = registered
    before = _snapshot(family.parent)
    limits = _limits(capacity)
    result = audit_family.assess(family, limits, expected_family_sha256=pin, max_total=target)
    # At site confidence 9500, K=3 at site two has tail 1/C(6,3) = alpha, excluded.
    expected = {
        "schema": "lurescope-unrouted-assessment-v1",
        "family_sha256": pin,
        "budget": {
            "sites": 2, "confidence_bps": 9000, "site_confidence_bps": 9500,
            "coverage_floor_bps": 9000, "unused_alpha_bps": 0,
        },
        "max_total": target,
        "within_capacity": within_capacity, "within_target": within_target,
        "ready": within_capacity and within_target,
        "reviews": 15, "projected_upper_total": 9,
        "sites": [
            {"population": 20, "capacity": capacity, "reserve": 2, "sample": 12, "upper_total": 7},
            {"population": 6, "capacity": 6, "reserve": 0, "sample": 3, "upper_total": 2},
        ],
        "optimality_verified": False, "sources_verified": False,
    }
    assert type(result) is dict and type(result["sites"]) is list
    assert _encode(result) == _encode(expected)  # Distinguish booleans from counts.
    assert limits == _limits(capacity)
    assert _snapshot(family.parent) == before


def test_one_basis_point_changes_endpoint_at_registered_site_level(tmp_path):
    family, pin = _register(tmp_path, confidence=9001)
    result = audit_family.assess(family, _limits(), expected_family_sha256=pin, max_total=9)
    assert result["budget"] == {
        "sites": 2, "confidence_bps": 9001, "site_confidence_bps": 9501,
        "coverage_floor_bps": 9002, "unused_alpha_bps": 1,
    }
    assert [row["upper_total"] for row in result["sites"]] == [7, 3]
    assert result["projected_upper_total"] == 10
    assert result["within_target"] is result["ready"] is False


def test_reserve_can_reach_ten_or_the_entire_sample(registered):
    family, pin = registered
    limits = [{"capacity": 12, "reserve": 10}, {"capacity": 3, "reserve": 3}]
    result = audit_family.assess(family, limits, expected_family_sha256=pin, max_total=26)
    assert [row["upper_total"] for row in result["sites"]] == [18, 6]
    assert result["projected_upper_total"] == 24
    assert result["ready"] is True


def test_target_limit_is_512_even_for_larger_families(tmp_path):
    family, pin = _register(tmp_path, sites=((1000, 1000), (1, 1)), confidence=9998)
    limits = [{"capacity": 1000, "reserve": 0}, {"capacity": 1, "reserve": 0}]
    for target in (0, 512):
        result = audit_family.assess(family, limits, expected_family_sha256=pin, max_total=target)
        assert result["projected_upper_total"] == 0
        assert result["ready"] is True
    with pytest.raises(ValueError):
        audit_family.assess(family, limits, expected_family_sha256=pin, max_total=513)


class Limits(list):
    pass


class Limit(dict):
    pass


class Count(int):
    pass


@pytest.mark.parametrize("limits", [
    None, tuple(_limits()), Limits(_limits()), [], _limits()[:1], _limits() * 2,
    [_limits()[0], None], [_limits()[0], Limit(_limits()[1])],
    [_limits()[0], {"capacity": 6}], [_limits()[0], {"reserve": 0}],
    [_limits()[0], {"capacity": 6, "reserve": 0, "sample": 3}],
])
def test_requires_one_plain_limit_per_registered_site(registered, limits):
    family, pin = registered
    with pytest.raises(ValueError):
        audit_family.assess(family, limits, expected_family_sha256=pin, max_total=9)


@pytest.mark.parametrize("site,capacity,reserve", [
    (1, 0, 0), (1, 7, 0), (1, True, 0), (1, 6.0, 0), (1, Count(6), 0),
    (1, 6, -1), (1, 6, False), (1, 6, 1.0), (1, 6, Count(1)),
    (1, 2, 3),  # Fits sample but exceeds capacity.
    (1, 6, 4),  # Fits capacity but exceeds registered sample.
    (0, 12, 11),  # Fits both but exceeds the reserve ceiling.
])
def test_rejects_invalid_site_limits(registered, site, capacity, reserve):
    family, pin = registered
    limits = _limits()
    limits[site] = {"capacity": capacity, "reserve": reserve}
    with pytest.raises(ValueError):
        audit_family.assess(family, limits, expected_family_sha256=pin, max_total=9)


@pytest.mark.parametrize("target", [-1, 27, True, 9.0, "9", Count(9), None])
def test_rejects_invalid_target(registered, target):
    family, pin = registered
    with pytest.raises(ValueError):
        audit_family.assess(family, _limits(), expected_family_sha256=pin, max_total=target)


@pytest.mark.parametrize("pin", ["0" * 64, "A" * 64, "bad", None])
def test_requires_correct_family_pin(registered, pin):
    family, _ = registered
    with pytest.raises(ValueError):
        audit_family.assess(family, _limits(), expected_family_sha256=pin, max_total=9)


@pytest.mark.parametrize("change", ["budget", "plan", "schema", "noncanonical"])
def test_repinning_cannot_excuse_an_invalid_registration(registered, change):
    family, _ = registered
    document = json.loads(family.read_bytes())
    if change == "budget":
        document["budget"]["coverage_floor_bps"] += 1
    elif change == "plan":
        document["plans"][1]["confidence_bps"] += 1
    elif change == "schema":
        document["schema"] = "lurescope-unrouted-family-v1"
    raw = _encode(document) + (b" " if change == "noncanonical" else b"")
    pin = _save(family, raw)
    with pytest.raises(ValueError):
        audit_family.assess(family, _limits(), expected_family_sha256=pin, max_total=9)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes and symlinks")
@pytest.mark.parametrize("unsafe", ["readable", "symlink"])
def test_rejects_unsafe_registration_even_with_correct_pin(registered, unsafe):
    family, pin = registered
    if unsafe == "readable":
        family.chmod(0o644)
    else:
        link = family.with_name("alias.json")
        link.symlink_to(family)
        family = link
    with pytest.raises(ValueError):
        audit_family.assess(family, _limits(), expected_family_sha256=pin, max_total=9)
