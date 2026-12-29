"""Offline authoring of minimal attempts for a preassigned synthetic pilot."""

import hashlib
import json
import shutil
import socket

import pytest

from lurescope import operational_pilot
from lurescope.pilot_attempt import make_attempt

PLAN = {
    "schema": "lure-pilot-replication-plan-v1",
    "study_id": "0123456789abcdef" * 2,
    "slots": 3,
    "target_seconds": 60,
}
RAW = json.dumps(PLAN, indent=2).encode() + b"\n"
RECEIPT = "operational-pilot-receipt.json"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


PIN = _sha(RAW)


class Integer(int):
    pass


class Text(str):
    pass


@pytest.fixture(scope="module", autouse=True)
def offline():
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected network access")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(socket.socket, "connect", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        yield


@pytest.fixture(autouse=True)
def silent_api(capsys):
    yield
    assert capsys.readouterr() == ("", "")


@pytest.fixture(scope="module")
def synthetic_pilot(tmp_path_factory):
    path = tmp_path_factory.mktemp("synthetic").resolve() / "pilot"
    operational_pilot.run_operational_pilot(path)
    return path


@pytest.fixture
def bundle(tmp_path, synthetic_pilot):
    return shutil.copytree(synthetic_pilot, tmp_path.resolve() / "private-pilot")


@pytest.fixture
def no_verification(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("unexpected bundle verification")

    monkeypatch.setattr(operational_pilot, "verify_operational_pilot", forbidden)


def _snapshot(bundle):
    return {
        path.name: (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
        for path in bundle.iterdir()
    }


@pytest.mark.parametrize("elapsed", [None, 1, 604800])
def test_verified_is_read_only_and_releases_only_the_manifest_binding(bundle, elapsed):
    before = _snapshot(bundle)
    receipt = json.loads(before[RECEIPT][0])
    (manifest,) = [row for row in receipt["artifacts"] if row["file"] == "manifest.jsonl"]
    assert manifest["sha256"] == _sha(before["manifest.jsonl"][0])
    attempt = make_attempt(
        RAW, PIN, 3, elapsed_seconds=elapsed,
        bundle=bundle, receipt_sha256=_sha(before[RECEIPT][0]),
    )
    assert _snapshot(bundle) == before
    assert type(attempt) is dict
    assert attempt == {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PIN,
        "slot": 3,
        "outcome": "verified",
        "elapsed_seconds": elapsed,
        "manifest_sha256": manifest["sha256"],
    }
    assert type(attempt["slot"]) is int
    assert type(attempt["elapsed_seconds"]) is type(elapsed)


@pytest.mark.parametrize("outcome", [
    "setup_failed", "run_failed", "verification_failed", "stopped",
])
@pytest.mark.parametrize("elapsed", [None, 1, 604800])
def test_unsuccessful_attempt_needs_no_evidence(no_verification, outcome, elapsed):
    attempt = make_attempt(RAW, PIN, 1, outcome=outcome, elapsed_seconds=elapsed)
    assert attempt == {
        "schema": "lure-pilot-attempt-v1",
        "plan_sha256": PIN,
        "slot": 1,
        "outcome": outcome,
        "elapsed_seconds": elapsed,
        "manifest_sha256": None,
    }
    assert type(attempt["slot"]) is int
    assert type(attempt["elapsed_seconds"]) is type(elapsed)


@pytest.mark.parametrize("slots,target", [(1, 1), (200, 86400)])
def test_plan_limits_bind_exact_bytes_including_whitespace(slots, target):
    raw = json.dumps(dict(PLAN, slots=slots, target_seconds=target)).encode().ljust(4096)
    result = make_attempt(raw, _sha(raw), slots, outcome="stopped")
    assert result["plan_sha256"] == _sha(raw)
    assert result["slot"] == slots
    assert result["elapsed_seconds"] is None
    with pytest.raises(ValueError):
        make_attempt(raw, _sha(raw.rstrip()), slots, outcome="stopped")
    with pytest.raises(ValueError):
        make_attempt(raw + b" ", _sha(raw + b" "), slots, outcome="stopped")


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"null", b"\xff" + RAW, b"\xef\xbb\xbf" + RAW, RAW.decode().encode("utf-16"),
    RAW + b"{}", b'{"slots":3,' + RAW[1:], b'{"sl\\u006fts":3,' + RAW[1:],
    RAW.replace(b'"slots": 3', b'"slots": NaN'),
    RAW.replace(b'"slots": 3', b'"slots": 3e0'),
    RAW.replace(b'"slots": 3', b'"slots": 1e999'),
])
def test_plan_requires_one_strict_utf8_json_object(raw):
    with pytest.raises(ValueError):
        make_attempt(raw, _sha(raw), 1, outcome="stopped")


@pytest.mark.parametrize("key", PLAN)
def test_no_plan_field_is_optional(key):
    raw = json.dumps({k: v for k, v in PLAN.items() if k != key}).encode()
    with pytest.raises(ValueError):
        make_attempt(raw, _sha(raw), 1, outcome="stopped")


@pytest.mark.parametrize("key,values", [
    ("schema", [None, "lure-pilot-replication-plan-v2"]),
    ("study_id", [None, 1, "A" * 32, "g" * 32, "０" * 32, "a" * 31, "a" * 33, "a" * 32 + "\n"]),
    ("slots", [None, True, 1.0, "1", 0, -1, 201]),
    ("target_seconds", [None, True, 1.0, "1", 0, -1, 86401]),
    ("participant", ["private-name"]),
])
def test_plan_allowlist_and_scalar_contract(key, values):
    for value in values:
        raw = json.dumps({**PLAN, key: value}).encode()
        with pytest.raises(ValueError):
            make_attempt(raw, _sha(raw), 1, outcome="stopped")


@pytest.mark.parametrize("raw", [None, RAW.decode(), bytearray(RAW), memoryview(RAW), PLAN])
def test_plan_must_be_bytes(raw):
    with pytest.raises(ValueError):
        make_attempt(raw, PIN, 1, outcome="stopped")


@pytest.mark.parametrize("slot", [None, True, 1.0, Integer(1), "1", [], 0, -1, 4])
def test_slot_is_a_preassigned_plain_integer(slot):
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, slot, outcome="stopped")


@pytest.mark.parametrize("elapsed", [True, False, 1.0, Integer(1), "1", [], 0, -1, 604801])
def test_elapsed_is_null_or_a_bounded_plain_integer(elapsed):
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, 1, outcome="run_failed", elapsed_seconds=elapsed)


@pytest.mark.parametrize("outcome", [
    None, "", "missing", "verified", "failed", "STOPPED", "stopped\n", Text("stopped"), False, [],
])
def test_no_self_attested_success_missing_or_free_text(outcome):
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, 1, outcome=outcome)


def _bad_pins(pin):
    return (
        None, "", True, pin.encode(), Text(pin), pin.upper(), pin + "\n", pin[:-1],
        "0" * 64, "g" * 64, "０" * 64,
    )


def test_both_pins_are_required_before_verification(bundle, no_verification):
    raw = (bundle / RECEIPT).read_bytes()
    receipt_pin = _sha(raw)
    for bad in _bad_pins(PIN):
        with pytest.raises(ValueError):
            make_attempt(RAW, bad, 1, bundle=bundle, receipt_sha256=receipt_pin)
        with pytest.raises(ValueError):
            make_attempt(RAW, bad, 1, outcome="stopped")
    for bad in (*_bad_pins(receipt_pin), _sha(raw + b"\n")):
        with pytest.raises(ValueError):
            make_attempt(RAW, PIN, 1, bundle=bundle, receipt_sha256=bad)


def test_verification_and_declared_outcomes_are_exclusive(bundle, no_verification):
    pin = _sha((bundle / RECEIPT).read_bytes())
    for options in (
        {"receipt_sha256": pin},
        {"bundle": str(bundle), "receipt_sha256": pin},
        {"bundle": bundle, "outcome": "stopped"},
        {"receipt_sha256": pin, "outcome": "run_failed"},
        {"bundle": bundle, "receipt_sha256": pin, "outcome": "verification_failed"},
        {"bundle": bundle, "receipt_sha256": pin, "outcome": "verified"},
        {"bundle": bundle, "receipt_sha256": pin, "outcome": ""},
    ):
        with pytest.raises(ValueError):
            make_attempt(RAW, PIN, 1, **options)


@pytest.mark.parametrize("unsafe", [
    "public_directory", "public_receipt", "readonly_receipt", "hardlink", "symlink",
    "bundle_link", "ancestor_link",
])
def test_api_enforces_private_receipt_path_before_verification(bundle, unsafe, no_verification):
    path = bundle / RECEIPT
    pin = _sha(path.read_bytes())
    alias = bundle.parent / "alias"
    if unsafe == "public_directory":
        bundle.chmod(0o755)
    elif unsafe == "public_receipt":
        path.chmod(0o644)
    elif unsafe == "readonly_receipt":
        path.chmod(0o400)
    elif unsafe == "hardlink":
        alias.hardlink_to(path)
    elif unsafe == "symlink":
        path.rename(alias)
        path.symlink_to(alias)
    elif unsafe == "bundle_link":
        alias.symlink_to(bundle, target_is_directory=True)
        bundle = alias
    else:
        alias.symlink_to(bundle.parent, target_is_directory=True)
        bundle = alias / bundle.name
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, 1, bundle=bundle, receipt_sha256=pin)


@pytest.mark.parametrize("damage", ["missing", "extra", "manifest", "rebound_export"])
def test_pinned_receipt_alone_cannot_earn_verified_or_trigger_repairs(bundle, damage):
    path = bundle / RECEIPT
    if damage == "missing":
        (bundle / "lureeval-public.pem").rename(bundle.parent / "saved.pem")
    elif damage == "extra":
        (bundle / "private-note").touch(mode=0o600)
    elif damage == "manifest":
        manifest = bundle / "manifest.jsonl"
        manifest.write_bytes(manifest.read_bytes() + b"\n")
    else:
        # Even a consistent unsigned index must pass the real verifier's replay.
        export = bundle / "siem-sentinel.json"
        payload = b"{}\n"
        export.write_bytes(payload)
        receipt = json.loads(path.read_bytes())
        item = next(row for row in receipt["artifacts"] if row["file"] == export.name)
        item.update(sha256=_sha(payload), bytes=len(payload))
        path.write_bytes(json.dumps(receipt).encode())
    before = _snapshot(bundle)
    pin = _sha(path.read_bytes())
    with pytest.raises(ValueError) as error:
        make_attempt(RAW, PIN, 2, bundle=bundle, receipt_sha256=pin)
    assert _snapshot(bundle) == before
    for secret in (bundle.name, str(bundle), PIN, pin, PLAN["study_id"], "private-note"):
        assert secret not in str(error.value)


@pytest.mark.parametrize("change", ["duplicate", "extra", "coerced", "legacy"])
def test_pinned_receipt_must_be_strict_and_current_even_if_verifier_accepts(
    bundle, change, monkeypatch,
):
    path = bundle / RECEIPT
    raw = path.read_bytes()
    receipt = json.loads(raw)
    if change == "duplicate":
        raw = b'{"status":"verified",' + raw[1:]
    else:
        if change == "extra":
            receipt["operator"] = "private-name"
        elif change == "coerced":
            receipt["schema_version"] = True
        else:
            receipt["workflow"]["detector_artifact_sha256"] = (
                operational_pilot.LEGACY_DETECTOR_SHA256
            )
        raw = json.dumps(receipt).encode()
    path.write_bytes(raw)
    # A general verifier can accept historical evidence. A new attempt cannot.
    monkeypatch.setattr(operational_pilot, "verify_operational_pilot", lambda bundle: receipt)
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, 1, bundle=bundle, receipt_sha256=_sha(raw))


@pytest.mark.parametrize("change", [
    "receipt_bytes", "receipt_permissions", "manifest_bytes", "verifier_result", "verifier_type",
])
def test_api_rechecks_exact_receipt_and_manifest_after_verification(bundle, monkeypatch, change):
    path = bundle / RECEIPT
    raw = path.read_bytes()
    verify = operational_pilot.verify_operational_pilot

    def changed_after_verification(bundle):
        result = verify(bundle)
        if change == "receipt_bytes":
            path.write_bytes(raw + b"\n")  # Same JSON value, different approved bytes.
        elif change == "receipt_permissions":
            path.chmod(0o644)
        elif change == "manifest_bytes":
            manifest = bundle / "manifest.jsonl"
            original = manifest.read_bytes()
            manifest.write_bytes(original[:-1] + b" ")  # Same byte count.
        elif change == "verifier_result":
            result["generated_at"] = "2000-01-01T00:00:00Z"
        else:
            result["privacy"]["synthetic_only"] = 1  # Equal to True in Python, not in JSON.
        return result

    monkeypatch.setattr(operational_pilot, "verify_operational_pilot", changed_after_verification)
    with pytest.raises(ValueError):
        make_attempt(RAW, PIN, 1, bundle=bundle, receipt_sha256=_sha(raw))
