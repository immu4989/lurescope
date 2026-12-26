"""Private family I/O using only synthetic, pinned unrouted documents."""

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from lurescope import audit_family
from lurescope.unrouted_inspection import REPORT_FIELDS

WRITERS = [("register", "family"), ("report", "summary")]
PINNED = [
    ("register", "plan2"),
    ("report", "family"),
    ("report", "report2"),
    ("verify", "family"),
    ("verify", "report2"),
]
READERS = [*PINNED, ("verify", "summary")]
LIMIT = 128 * 1024


def _encode(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _site(sample):
    # With one unsampled case, P(all cleared | K=1) = 1 / population > 0.025.
    # K=2 cannot yield this sample, so the exact upper total is one.
    population = sample + 1
    frame = {
        "candidates": population, "duplicates": 0, "failed": 0, "routed": 0,
        "unrouted": population,
    }
    plan = {
        "schema": "lurescope-unrouted-plan-v1",
        "method": "fixed-srswor-sorted-case-id-forward-swaps-v1",
        "population": population, "frame": frame, "sample": sample,
        "confidence_bps": 9750, "protocol_sha256": "a" * 64,
        "source_sha256": {
            key: _digest(f"{key}-{sample}".encode()) for key in ("run", "summary", "manifest")
        },
    }
    report = {
        **REPORT_FIELDS,
        "plan_sha256": _digest(_encode(plan)),
        "protocol_sha256": plan["protocol_sha256"],
        "draw_sha256": _digest(f"draw-{sample}".encode()),
        "labels_sha256": _digest(f"labels-{sample}".encode()),
        "frame": frame,
        "reviews": {
            "benign": sample, "fraud": 0, "uncertain": 0, "missing": 0,
            "events": sample, "revisions": 0,
        },
        "bound": {
            "schema": "lurebench-finite-audit-v1", "population": population, "sample": sample,
            "confirmed": 0, "unresolved": 0, "cleared": sample, "possible": 0,
            "confidence_bps": 9750, "upper_total": 1,
            "upper_fraction": {"numerator": 1, "denominator": population},
        },
    }
    return plan, report


@pytest.fixture
def audit(tmp_path, step):
    """Run earlier stages before injecting a fault, keeping pins independent of paths."""
    names = ("plan1", "plan2", "family", "report1", "report2", "summary")
    paths = {name: tmp_path / f"{name}.json" for name in names}
    pins = {}

    def save(name, document):
        raw = _encode(document)
        paths[name].write_bytes(raw)
        paths[name].chmod(0o600)
        pins[name] = _digest(raw)

    def run(action=step):
        if action == "register":
            plans = [(paths[key], pins[key]) for key in ("plan1", "plan2")]
            return audit_family.register(plans, paths["family"])
        reports = [(paths[key], pins[key]) for key in ("report1", "report2")]
        return getattr(audit_family, action)(
            paths["family"], reports, paths["summary"], expected_family_sha256=pins["family"]
        )

    sites = [_site(1), _site(2)]
    for i, (plan, _) in enumerate(sites, 1):
        save(f"plan{i}", plan)
    if step != "register":
        pins["family"] = run("register")["family_sha256"]
        for i, (_, report) in enumerate(sites, 1):
            save(f"report{i}", report)
    if step == "verify":
        run("report")
    return paths, pins, run


def _snapshot(root):
    """Catch replacement, chmod and same-byte rewrites without following links."""
    result = {}
    for path in root.iterdir():
        info = path.lstat()
        data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        result[path] = (info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, data)
    return result


def _reject(root, run):
    before = _snapshot(root)
    with pytest.raises((ValueError, OSError)):
        run()
    assert _snapshot(root) == before


@pytest.mark.parametrize("step,role", WRITERS)
def test_only_new_file_is_private_canonical_and_pinned(tmp_path, audit, role):
    paths, _, run = audit
    before = _snapshot(tmp_path)
    receipt = run()
    after = _snapshot(tmp_path)
    output = paths[role]
    assert set(after) - set(before) == {output}
    after.pop(output)
    assert after == before
    mode = output.lstat().st_mode
    assert stat.S_ISREG(mode)
    if os.name == "posix":
        assert stat.S_IMODE(mode) == 0o600
    raw = output.read_bytes()
    assert len(raw) <= LIMIT
    assert raw == _encode(json.loads(raw))
    assert receipt[f"{role}_sha256"] == _digest(raw)


@pytest.mark.parametrize("step", ["report"])
def test_replay_is_read_only_even_on_success(tmp_path, audit):
    _, _, run = audit
    receipt = run()
    before = _snapshot(tmp_path)
    assert run("verify") == receipt
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("step,role", READERS)
@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o400, 0o700, 0o640, 0o604], ids=oct)
def test_requires_exactly_0600(tmp_path, audit, role, mode):
    paths, _, run = audit
    paths[role].chmod(mode)
    _reject(tmp_path, run)


@pytest.mark.parametrize("step,role", READERS)
@pytest.mark.parametrize("fault", ["missing", "directory", "symlink", "linked-parent"])
def test_rejects_unsafe_inputs(tmp_path, audit, role, fault):
    paths, _, run = audit
    path = paths[role]
    if fault == "linked-parent":
        alias = tmp_path / "alias"
        alias.symlink_to(path.parent, target_is_directory=True)
        paths[role] = alias / path.name
    else:
        original = path.rename(tmp_path / "retained")
        if fault == "symlink":
            path.symlink_to(original)
        elif fault == "directory":
            path.mkdir()
    _reject(tmp_path, run)


@pytest.mark.parametrize("step,role", WRITERS)
@pytest.mark.parametrize("fault", ["existing", "directory", "symlink", "dangling", "linked-parent"])
def test_writers_never_replace_or_follow_destinations(tmp_path, audit, role, fault):
    paths, _, run = audit
    output = paths[role]
    if fault == "existing":
        output.write_bytes(b"prior evidence")
        output.chmod(0o600)
    elif fault == "directory":
        output.mkdir()
    elif fault == "symlink":
        output.symlink_to(paths["plan1"])
    elif fault == "dangling":
        output.symlink_to(tmp_path / "absent")
    else:
        alias = tmp_path / "alias"
        alias.symlink_to(output.parent, target_is_directory=True)
        paths[role] = alias / output.name
    _reject(tmp_path, run)


@pytest.mark.parametrize("step,role", WRITERS)
def test_concurrent_writer_keeps_its_file_and_no_staging_file_remains(
    tmp_path, audit, role, monkeypatch
):
    paths, _, run = audit
    output = paths[role]
    before = _snapshot(tmp_path)
    link = os.link

    def claim_first(*args, **kwargs):
        # Simulate a competing writer after any initial existence checks.
        with output.open("xb") as stream:
            stream.write(b"other writer")
        return link(*args, **kwargs)

    monkeypatch.setattr(os, "link", claim_first)
    with pytest.raises((ValueError, OSError)):
        run()
    assert output.read_bytes() == b"other writer"
    after = _snapshot(tmp_path)
    after.pop(output)
    assert after == before


@pytest.mark.parametrize("step,role", READERS)
def test_oversize_rejected_before_read(tmp_path, audit, role, monkeypatch):
    paths, pins, run = audit
    path = paths[role]
    raw = path.read_bytes().ljust(LIMIT + 1, b" ")
    path.write_bytes(raw)
    if role != "summary":
        pins[role] = _digest(raw)
    oversized = path.stat()
    fdopen, path_open = os.fdopen, Path.open

    # A parse, canonicalization or replay error after a full read is too late.
    def guard_fd(fd, *args, **kwargs):
        if os.path.samestat(os.fstat(fd), oversized):
            pytest.fail("oversized audit file reached the stream reader")
        return fdopen(fd, *args, **kwargs)

    def guard_path(source, *args, **kwargs):
        if source == path:
            pytest.fail("oversized audit file reached Path.open")
        return path_open(source, *args, **kwargs)

    before = _snapshot(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", guard_fd)
        patch.setattr(Path, "open", guard_path)
        with pytest.raises((ValueError, OSError)):
            run()
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("step,role", PINNED)
@pytest.mark.parametrize("fault", ["wrong", "uppercase", "newline", "missing"])
def test_each_pin_is_checked_as_supplied(tmp_path, audit, role, fault):
    paths, pins, run = audit
    pin = pins[role]
    assert pin == _digest(paths[role].read_bytes())
    pins[role] = {
        "wrong": "0" * 64, "uppercase": pin.upper(), "newline": pin + "\n", "missing": None,
    }[fault]
    _reject(tmp_path, run)


@pytest.mark.parametrize("step,role", PINNED)
@pytest.mark.parametrize("fault", ["utf8", "truncated", "non-object", "duplicate", "extra"])
def test_valid_pin_does_not_excuse_malformed_evidence(tmp_path, audit, role, fault):
    paths, pins, run = audit
    path = paths[role]
    raw = path.read_bytes()
    if fault == "utf8":
        raw = b"\xff" + raw
    elif fault == "truncated":
        raw = raw[:-2]
    elif fault == "non-object":
        raw = _encode([json.loads(raw)])
    elif fault == "duplicate":
        # A last-key-wins decoder would see exactly the original document.
        raw = b'{"schema":null,' + raw[1:]
    else:
        raw = _encode({**json.loads(raw), "case_id": "must-not-pass-through"})
    path.write_bytes(raw)
    pins[role] = _digest(raw)
    _reject(tmp_path, run)


@pytest.mark.parametrize("step,role", [("register", "plan2"), ("report", "family")])
def test_repinned_design_must_still_use_original_canonical_bytes(tmp_path, audit, role):
    paths, pins, run = audit
    raw = paths[role].read_bytes() + b"\n"
    paths[role].write_bytes(raw)
    pins[role] = _digest(raw)
    _reject(tmp_path, run)


@pytest.mark.parametrize("step", ["verify"])
@pytest.mark.parametrize("fault", ["whitespace", "changed-total", "changed-type", "new-report"])
def test_verify_rejects_tampering_without_repair(tmp_path, audit, fault):
    paths, pins, run = audit
    summary = paths["summary"]
    raw = summary.read_bytes()
    if fault == "whitespace":
        summary.write_bytes(raw + b" ")
    elif fault == "new-report":
        # Still a valid report with identical counts, but not the one summarized.
        report = paths["report2"]
        changed = _encode({**json.loads(report.read_bytes()), "labels_sha256": "e" * 64})
        report.write_bytes(changed)
        pins["report2"] = _digest(changed)
    else:
        document = json.loads(raw)
        if fault == "changed-total":
            document["totals"]["upper_total"] += 1
        else:
            document["sources_verified"] = 0  # Compares equal to False in Python.
        summary.write_bytes(_encode(document))
    _reject(tmp_path, run)
