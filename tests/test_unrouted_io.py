"""Filesystem boundaries for an offline audit of synthetic Shadow evidence."""

import hashlib
import os
import secrets
import stat
from pathlib import Path

import pytest
from test_label_review import cohort

from lurescope import unrouted
from lurescope.integrations import MAX_MANIFEST_BYTES
from lurescope.shadow import MAX_LABEL_BYTES

WRITERS = ("plan", "draw", "report")
REPLAYS = ("verify_draw", "verify")
SOURCES = ("shadow-run.json", "summary.json", "manifest.jsonl")
PRIVATE_INPUTS = [
    ("draw", "plan"),
    ("verify_draw", "plan"),
    ("verify_draw", "draw"),
    ("report", "plan"),
    ("report", "draw"),
    ("report", "labels"),
    ("verify", "plan"),
    ("verify", "draw"),
    ("verify", "labels"),
    ("verify", "report"),
]
REJECTED = (ValueError, OSError)


@pytest.fixture
def audit(tmp_path, step):
    """Prepare only the prerequisites, retaining their original pins across I/O faults."""
    if step in ("report", "verify"):
        pytest.importorskip("lurebench.finite_audit")
    bundle, labels, _, _ = cohort(tmp_path, count=3)
    # A dedicated empty log is valid. Reading the pilot log instead must not work.
    (bundle / "analyst-labels.jsonl").write_bytes(b"not an audit log\n")
    labels.chmod(0o600)
    paths = {
        "bundle": bundle,
        "plan": tmp_path / "plan.json",
        "draw": tmp_path / "draw.json",
        "labels": labels,
        "report": tmp_path / "report.json",
    }
    pins = {}

    def run(action):
        root, plan, draw = paths["bundle"], paths["plan"], paths["draw"]
        if action == "plan":
            return unrouted.plan(root, plan, sample=2, protocol_sha256="a" * 64)
        if action == "draw":
            return unrouted.draw(root, plan, draw, **pins)
        if action == "verify_draw":
            return unrouted.verify_draw(root, plan, draw, **pins)
        return getattr(unrouted, action)(root, plan, draw, paths["labels"], paths["report"], **pins)

    if step != "plan":
        pins["expected_plan_sha256"] = run("plan")["plan_sha256"]
    if step not in ("plan", "draw"):
        pins["expected_draw_sha256"] = run("draw")["draw_sha256"]
    if step in ("report", "verify"):
        pins["expected_labels_sha256"] = hashlib.sha256(labels.read_bytes()).hexdigest()
    if step == "verify":
        run("report")
    return paths, lambda: run(step)


def _snapshot(root):
    """Include identity and timestamps to catch same-byte rewrites and stray outputs."""
    snapshot = {}
    for path in root.rglob("*"):
        info = path.lstat()
        data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
        snapshot[path] = (info.st_ino, info.st_mode, info.st_mtime_ns, data)
    return snapshot


@pytest.mark.parametrize("step", WRITERS)
def test_only_one_new_private_file_and_no_pilot_changes(audit, step, tmp_path):
    paths, run = audit
    before = _snapshot(tmp_path)
    run()
    after = _snapshot(tmp_path)
    output = paths[step]
    assert set(after) - set(before) == {output}
    after.pop(output)
    assert after == before
    mode = output.lstat().st_mode
    assert stat.S_ISREG(mode)
    if os.name == "posix":
        assert stat.S_IMODE(mode) == 0o600


@pytest.mark.parametrize("step", REPLAYS)
def test_replay_never_rewrites_or_repairs_retained_bytes(audit, step, tmp_path):
    paths, run = audit
    before = _snapshot(tmp_path)
    run()
    assert _snapshot(tmp_path) == before
    retained = paths["draw" if step == "verify_draw" else "report"]
    with retained.open("ab") as stream:
        stream.write(b" ")
    changed = _snapshot(tmp_path)
    with pytest.raises(REJECTED):
        run()
    assert _snapshot(tmp_path) == changed


@pytest.mark.parametrize("step,role", PRIVATE_INPUTS)
@pytest.mark.parametrize(
    "fault", ["world", "group", "symlink", "parent-link", "missing", "directory"]
)
def test_rejects_unsafe_or_missing_audit_inputs(audit, role, fault, tmp_path):
    paths, run = audit
    path = paths[role]
    if fault in ("world", "group"):
        if os.name != "posix":
            pytest.skip("POSIX permissions")
        path.chmod(0o604 if fault == "world" else 0o640)
    elif fault == "parent-link":
        alias = tmp_path / "alias"
        alias.symlink_to(path.parent, target_is_directory=True)
        paths[role] = alias / path.name
    else:
        original = path.rename(tmp_path / "original")
        if fault == "symlink":
            path.symlink_to(original)
        elif fault == "directory":
            path.mkdir()
    before = _snapshot(tmp_path)
    with pytest.raises(REJECTED):
        run()
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("step", ["plan"])
@pytest.mark.parametrize("role", [*SOURCES, "bundle"])
def test_rejects_linked_shadow_files_or_bundle(audit, role, tmp_path):
    paths, run = audit
    bundle = paths["bundle"]
    source = bundle if role == "bundle" else bundle / role
    original = source.rename(tmp_path / "original")
    source.symlink_to(original, target_is_directory=role == "bundle")
    before = _snapshot(tmp_path)
    with pytest.raises(REJECTED):
        run()
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize(
    "step,role,limit",
    [
        ("plan", "shadow-run.json", 2 * 1024 * 1024),
        ("plan", "summary.json", 2 * 1024 * 1024),
        ("plan", "manifest.jsonl", MAX_MANIFEST_BYTES),
        ("draw", "plan", 128 * 1024),
        ("verify_draw", "draw", 128 * 1024),
        ("report", "labels", MAX_LABEL_BYTES),
        ("verify", "report", 128 * 1024),
    ],
)
def test_oversized_input_rejected_before_read(audit, role, limit, monkeypatch, tmp_path):
    paths, run = audit
    source = paths["bundle"] / role if role in SOURCES else paths[role]
    with source.open("r+b") as stream:
        stream.truncate(limit + 1)
    oversized = source.stat()
    fdopen = os.fdopen
    path_open = Path.open

    # A later JSON or pin failure would also raise ValueError, but too late.
    def guard_fd(fd, *args, **kwargs):
        if os.path.samestat(os.fstat(fd), oversized):
            pytest.fail("oversized input reached the stream reader")
        return fdopen(fd, *args, **kwargs)

    def guard_path(path, *args, **kwargs):
        if path == source:
            pytest.fail("oversized input reached Path.open")
        return path_open(path, *args, **kwargs)

    before = set(tmp_path.iterdir())
    monkeypatch.setattr(os, "fdopen", guard_fd)
    monkeypatch.setattr(Path, "open", guard_path)
    with pytest.raises(REJECTED):
        run()
    assert set(tmp_path.iterdir()) == before
    assert source.stat().st_size == limit + 1


@pytest.mark.parametrize("step", ["draw"])
def test_draw_rejects_same_byte_manifest_replacement_during_read(audit, monkeypatch, tmp_path):
    paths, run = audit
    manifest = paths["bundle"] / "manifest.jsonl"
    original = manifest.stat()
    replacement = tmp_path / "replacement"
    replacement.write_bytes(manifest.read_bytes())
    replacement.chmod(stat.S_IMODE(original.st_mode))
    fdopen = os.fdopen

    def swap_after_open(fd, *args, **kwargs):
        if os.path.samestat(os.fstat(fd), original):
            # The original descriptor and the new path both give valid, pinned bytes.
            replacement.replace(manifest)
        return fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", swap_after_open)
    with pytest.raises(REJECTED):
        run()
    assert not os.path.samestat(manifest.stat(), original)
    assert not os.path.lexists(paths["draw"])


@pytest.mark.parametrize("step", ["draw"])
@pytest.mark.parametrize("role", [*SOURCES, "plan"])
def test_change_during_sampling_prevents_draw_publication(audit, role, monkeypatch, tmp_path):
    paths, run = audit
    source = paths["plan"] if role == "plan" else paths["bundle"] / role
    original = source.read_bytes()

    def change_input(_remaining):
        if source.read_bytes() == original:
            source.write_bytes(original + b"\n")
        return 0

    monkeypatch.setattr(secrets, "randbelow", change_input)
    before = _snapshot(tmp_path)
    with pytest.raises(REJECTED):
        run()
    assert source.read_bytes() == original + b"\n"
    after = _snapshot(tmp_path)
    after.pop(source)
    before.pop(source)
    assert after == before


@pytest.mark.parametrize("step", WRITERS)
@pytest.mark.parametrize(
    "kind", ["existing", "directory", "symlink", "dangling", "parent-link", "inside-bundle"]
)
def test_writers_preserve_occupied_paths_and_reject_unsafe_destinations(
    audit, step, kind, tmp_path
):
    paths, run = audit
    output = paths[step]
    if kind == "existing":
        output.write_bytes(b"retained evidence")
    elif kind == "directory":
        output.mkdir()
    elif kind == "symlink":
        output.symlink_to(paths["labels"])
    elif kind == "dangling":
        output.symlink_to(tmp_path / "absent")
    elif kind == "parent-link":
        alias = tmp_path / "alias"
        alias.symlink_to(output.parent, target_is_directory=True)
        paths[step] = alias / output.name
    else:
        paths[step] = paths["bundle"] / output.name
    before = _snapshot(tmp_path)
    with pytest.raises(REJECTED):
        run()
    assert _snapshot(tmp_path) == before


@pytest.mark.parametrize("step", WRITERS)
@pytest.mark.parametrize("failure", ["fsync", "link", "race"])
def test_publication_failure_leaves_no_partial_output_or_staging_file(
    audit, step, failure, tmp_path, monkeypatch
):
    paths, run = audit
    output = paths[step]
    before = _snapshot(tmp_path)
    link = os.link
    attempted = []

    def fail(*args, **kwargs):
        attempted.append(failure)
        if failure == "race":
            # A new owner claims the name between preflight and publication.
            with output.open("xb") as stream:
                stream.write(b"concurrent evidence")
            return link(*args, **kwargs)
        raise OSError("synthetic publication failure")

    monkeypatch.setattr(os, "fsync" if failure == "fsync" else "link", fail)
    with pytest.raises(REJECTED):
        run()
    assert attempted == [failure]
    after = _snapshot(tmp_path)
    if failure == "race":
        assert output.read_bytes() == b"concurrent evidence"
        after.pop(output)
    assert after == before
