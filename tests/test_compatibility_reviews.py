"""Exercise private review probes against independently altered public behaviors."""

import hashlib
import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import compatibility
from lurescope import compatibility_reviews as probes

CASES = (
    ("label", probes.private_label_review),
    ("trial", probes.private_trial_review),
)


def producer(family):
    # Released producers need not implement the paired-source profile. Only real
    # producer tests may skip; the compatibility gate must still report missing.
    name = f"{family}_review"
    try:
        module = importlib.import_module("lurebench." + name)
    except ImportError:
        pytest.skip("needs matching private review producer")
    api = {action + "_" + name: getattr(module, action + "_" + name, None)
           for action in ("export", "verify")}
    if not all(callable(method) for method in api.values()):
        pytest.skip("needs matching private review API")
    # Wrap only the consumer-facing calls, not a producer's internal self-check.
    return SimpleNamespace(**api)


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("action", ["export", "verify"])
def test_missing_public_api_stops_before_creating_files(family, probe, action, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("missing API used evidence")

    monkeypatch.setattr(probes.tempfile, "TemporaryDirectory", forbidden)
    other = "export" if action == "verify" else "verify"
    api = SimpleNamespace(**{f"{other}_{family}_review": forbidden})
    with pytest.raises(compatibility._MissingCapability):
        probe(api)
    setattr(api, f"{action}_{family}_review", 1)
    with pytest.raises(compatibility._MissingCapability):
        probe(api)


def test_missing_review_capabilities_do_not_pass_the_gate(monkeypatch):
    monkeypatch.setattr(compatibility, "_PROBES", tuple(
        (family, "math", probe) for family, probe in CASES
    ))
    report = compatibility.check_compatibility()
    assert report["compatible"] is False
    assert [row["status"] for row in report["checks"]] == ["missing", "missing"]


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("fail", [False, True])
def test_replay_is_relocated_after_originals_disappear_and_cleaned(family, probe, fail):
    api = producer(family)
    export = getattr(api, f"export_{family}_review")
    verify = getattr(api, f"verify_{family}_review")
    originals = {}
    relocated = {}

    def publish(*args, **kwargs):
        result = export(*args, **kwargs)
        originals[kwargs.get("kind")] = tuple(map(Path, args))
        return result

    def replay(path, **kwargs):
        kind = kwargs.get("kind")
        assert all(not p.exists() for p in originals[kind])
        assert path.parent != originals[kind][-1].parent
        assert len(list(path.iterdir())) == (8 if family == "label" else 9)
        relocated[kind] = path
        if fail:
            raise ValueError("synthetic replay failure")
        return verify(path, **kwargs)

    setattr(api, f"export_{family}_review", publish)
    setattr(api, f"verify_{family}_review", replay)
    if fail:
        with pytest.raises(ValueError, match="synthetic replay failure"):
            probe(api)
    else:
        probe(api)
        assert set(relocated) == ({"sensitivity", "rates"} if family == "label" else {None})
    assert relocated and all(not path.parent.exists() for path in relocated.values())


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("mutation", ["omitted", "truthy", "partial", "bad_report"])
def test_refusals_require_consent_and_exact_report_without_publication(family, probe, mutation):
    api = producer(family)
    name = f"export_{family}_review"
    export = getattr(api, name)

    def permissive(*args, **kwargs):
        consent = kwargs.get("include_private_source")
        if ((mutation == "omitted" and "include_private_source" not in kwargs)
                or (mutation == "truthy" and type(consent) is int)
                or (mutation == "bad_report" and consent is True
                    and args[-2].read_bytes().endswith(b" "))):
            return {}
        if mutation == "partial" and consent is None:
            args[-1].mkdir()
        return export(*args, **kwargs)

    setattr(api, name, permissive)
    with pytest.raises(ValueError, match="accepted|refused review"):
        probe(api)


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("action,field", [
    ("export", "files"), ("export", "bytes"), ("export", "manifest_sha256"),
    ("export", "summary"), ("verify", "matches_replay"), ("verify", "report_sha256"),
    ("verify", "manifest_sha256"), ("verify", "summary"), ("verify", "limitations"),
    ("verify", "extra"),
])
def test_exact_receipt_types_digests_and_fields(family, probe, action, field):
    api = producer(family)
    name = f"{action}_{family}_review"
    original = getattr(api, name)

    def altered(*args, **kwargs):
        result = original(*args, **kwargs)
        if field in ("files", "bytes"):
            result[field] = float(result[field])
        elif field == "matches_replay":
            result[field] = int(result[field])
        elif field.endswith("_sha256"):
            result[field] = "0" * 64
        elif field == "limitations":
            result[field] = tuple(result[field])
        elif field == "extra":
            result["dataset"] = "private-case-0"
        elif family == "trial":
            result["coverage"]["declared"] = True
        elif action == "export":
            result["records"] = 2.0
        else:
            result["trials_per_record"] = result["records"]
        return result

    setattr(api, name, altered)
    with pytest.raises(ValueError, match="finite reference|receipt type"):
        probe(api)


@pytest.mark.parametrize("family,probe", CASES)
def test_consistently_changed_producer_limitations_are_not_trusted(family, probe, monkeypatch):
    api = producer(family)
    module = importlib.import_module(f"lurebench.{family}_review")
    monkeypatch.setattr(module, "LIMITATIONS", ("synthetic replacement",))
    with pytest.raises(ValueError, match="finite reference"):
        probe(api)


def _touch(path):
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("mutation", ["source", "normalize", "manifest", "extra", "mode"])
def test_export_must_be_exact_private_and_leave_originals_alone(family, probe, mutation):
    if mutation == "mode" and os.name != "posix":
        pytest.skip("POSIX permissions")
    api = producer(family)
    name = f"export_{family}_review"
    export = getattr(api, name)

    def altered(*args, **kwargs):
        result = export(*args, **kwargs)
        root = args[-1]
        if mutation == "source":
            _touch(args[0])
        elif mutation == "normalize":
            plan = root / "candidate-plan.json"
            plan.write_bytes(plan.read_bytes().rstrip() + b"\n")
        elif mutation == "manifest":
            path = root / "manifest.json"
            path.write_bytes(path.read_bytes() + b" ")
        elif mutation == "extra":
            (root / "extra").touch(mode=0o600)
        else:
            (root / "report.json").chmod(0o644)
        return result

    setattr(api, name, altered)
    with pytest.raises(ValueError, match="original evidence|expected file bytes|nonprivate"):
        probe(api)


@pytest.mark.parametrize("family,probe", CASES)
@pytest.mark.parametrize("when", ["valid", "mismatch", "invalid"])
def test_verification_is_read_only_even_on_rejection(family, probe, when):
    api = producer(family)
    name = f"verify_{family}_review"
    verify = getattr(api, name)

    def altered(root, **kwargs):
        try:
            result = verify(root, **kwargs)
        except ValueError:
            if when == "invalid":
                _touch(root / "dataset.jsonl")
            raise
        if (when == "valid" and result["matches_replay"]
                or when == "mismatch" and not result["matches_replay"]):
            _touch(root / "manifest.json")
        return result

    setattr(api, name, altered)
    with pytest.raises(ValueError, match="modified retained evidence"):
        probe(api)


@pytest.mark.parametrize("kind", ["sensitivity", "rates", "groups"])
@pytest.mark.parametrize("changed,rehashed", [
    ("manifest.json", False), ("report.json", False), ("report.json", True),
    ("candidate-outcomes.json", False), ("candidate-outcomes.json", True),
    ("specific_source", True),
])
def test_verifier_cannot_ignore_one_changed_file_even_after_rehashing(kind, changed, rehashed):
    family, probe = CASES[1] if kind == "groups" else CASES[0]
    if changed == "specific_source":
        changed = "baseline-slices.json" if kind == "groups" else "evidence.json"
    api = producer(family)
    export = getattr(api, f"export_{family}_review")
    verify = getattr(api, f"verify_{family}_review")
    pristine = {}

    def publish(*args, **kwargs):
        result = export(*args, **kwargs)
        if kwargs.get("kind", "groups") == kind:
            pristine.update({path.name: path.read_bytes() for path in args[-1].iterdir()})
        return result

    def blind_spot(root, **kwargs):
        result = verify(root, **kwargs)
        if kwargs.get("kind", "groups") != kind:
            return result
        # Identify this mutation from the files, not from the producer's flags or
        # the probe's private manifest builder. Leave every other result intact.
        current = {path.name: path.read_bytes() for path in root.iterdir()}
        differences = {name for name in current if current[name] != pristine[name]}
        if differences == ({changed, "manifest.json"} if rehashed else {changed}):
            if rehashed:
                entry = json.loads(current["manifest.json"])["files"][changed]
                assert entry == {"bytes": len(current[changed]),
                                 "sha256": hashlib.sha256(current[changed]).hexdigest()}
            result.update(matches_replay=True, manifest_matches=True, report_matches=True)
        return result

    setattr(api, f"export_{family}_review", publish)
    setattr(api, f"verify_{family}_review", blind_spot)
    with pytest.raises(ValueError, match="finite reference"):
        probe(api)
