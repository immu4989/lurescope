"""Finite, offline probes of private review export and relocated source replay."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import stat
import tempfile
from functools import partial
from pathlib import Path

from .compatibility_evaluation import (
    _dataset,
    _equal,
    _fill,
    _need,
    _raw,
    _rejects,
    _study,
    _trials,
)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _studies(root, trials, slices=None):
    dataset = _dataset(root)
    paths = {"dataset.jsonl": dataset}
    patterns = {
        "baseline": (0.1, 0.1, "error", 0.9, "abstained", 0.1),
        "candidate": (0.9, 0.1, "pending", 0.9, 0.9, 0.9),
    }
    for side, pattern in patterns.items():
        plan, outcomes = _study(trials, dataset, root / side, 3)
        if side == "candidate":
            # Distinguish both plans and exercise exact, noncanonical source bytes.
            plan.write_bytes(plan.read_bytes() + b" ")
            grid = json.loads(outcomes.read_bytes())
            grid["plan_sha256"] = _sha(plan.read_bytes())
            outcomes.write_bytes(_raw(grid))
        paths[side + "-plan.json"] = plan
        paths[side + "-outcomes.json"] = outcomes
        if slices is not None:
            declaration = root / (side + "-slices.json")
            slices.prepare_trial_slices(dataset, plan, declaration, field="source",
                                        values=["human", "empty"])
            paths[declaration.name] = declaration
        _fill(outcomes, pattern)
    return paths


def _report(paths, writer, target, schema):
    result = writer(*paths.values(), target)
    _equal(result["schema"], schema)
    if target.read_bytes() != _raw(result):
        raise ValueError("noncanonical private review report")
    return {**paths, "report.json": target}


def _snapshot(paths, *, private=False):
    contents, metadata = {}, {}
    for path in paths:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("expected regular review evidence")
        if private and os.name == "posix" and info.st_mode & 0o777 != 0o600:
            raise ValueError("nonprivate review evidence")
        contents[path] = path.read_bytes()
        metadata[path] = (info.st_mtime_ns, info.st_mode, info.st_ino)
    return contents, metadata


def _bundle(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("expected a private review directory")
    if os.name == "posix" and info.st_mode & 0o777 != 0o700:
        raise ValueError("nonprivate review directory")
    contents, metadata = _snapshot(root.iterdir(), private=True)
    metadata[root] = (info.st_mtime_ns, info.st_mode, info.st_ino)
    return {path.name: raw for path, raw in contents.items()}, metadata


def _manifest(fields, files):
    return _raw({
        **fields, "contains_private_source": True,
        "files": {name: {"bytes": len(raw), "sha256": _sha(raw)}
                  for name, raw in files.items()},
    })


def _receipt(actual, expected):
    # JSON equality alone would accept the producer's tuple in place of an array.
    if type(actual) is not dict or type(actual.get("limitations")) is not list:
        raise ValueError("unexpected review receipt type")
    _equal(actual, expected)


def _publish(export, paths, output):
    def refuse(**kwargs):
        before = _snapshot(paths.values())
        _rejects(partial(export, **kwargs), *paths.values(), output)
        if os.path.lexists(output) or before != _snapshot(paths.values()):
            raise ValueError("refused review export wrote evidence")

    refuse()
    refuse(include_private_source=False)
    refuse(include_private_source=1)
    report = paths["report.json"]
    original = report.read_bytes()
    report.write_bytes(original + b" ")
    refuse(include_private_source=True)
    report.write_bytes(original)
    before = _snapshot(paths.values())
    result = export(*paths.values(), output, include_private_source=True)
    if before != _snapshot(paths.values()):
        raise ValueError("review export modified original evidence")
    return result


def _replay(verify, root, files, fields, expected):
    manifest = root / "manifest.json"
    original = _manifest(fields, files)

    def check(*, manifest_matches, report_matches):
        supplied, metadata = _bundle(root)
        result = verify(root)
        if _bundle(root) != (supplied, metadata):
            raise ValueError("review replay modified retained evidence")
        _receipt(result, {
            **expected, "matches_replay": manifest_matches and report_matches,
            "manifest_matches": manifest_matches, "report_matches": report_matches,
            "manifest_sha256": _sha(supplied["manifest.json"]),
            "report_sha256": _sha(supplied["report.json"]),
        })

    check(manifest_matches=True, report_matches=True)
    manifest.write_bytes(original + b" ")
    check(manifest_matches=False, report_matches=True)
    manifest.write_bytes(original)
    for name, raw in files.items():
        target = root / name
        changed = raw + b" "
        target.write_bytes(changed)
        if name in ("dataset.jsonl", "baseline-plan.json", "candidate-plan.json"):
            # The other inputs still bind the exact original dataset and plans.
            before = _bundle(root)
            _rejects(verify, root)
            if _bundle(root) != before:
                raise ValueError("rejected replay modified retained evidence")
        else:
            check(manifest_matches=False, report_matches=False)
            # A valid manifest alone must not excuse a stale or altered report.
            manifest.write_bytes(_manifest(fields, {**files, name: changed}))
            check(manifest_matches=True, report_matches=False)
            manifest.write_bytes(original)
        target.write_bytes(raw)


def _exercise(export, verify, prepare, limitations, *, kind=None):
    from .review_transfer import check_review_transfer

    if kind is None:
        schema = "lurebench-trial-review"
        selector = {"profile": "operational-group-comparison-v1"}
        summary = {
            "replayed_state": "incomplete",
            "coverage": {"declared": 1, "missing": 0, "invalid": 0, "unlisted": 1,
                         "all_records_in_declared_values": False, "empty_declared_values": 1},
        }
    else:
        schema = "lurebench-label-review"
        selector = {"kind": kind}
        summary = {"kind": kind, "records": 2, "trials_per_record": 3}
        export = partial(export, kind=kind)
        verify = partial(verify, kind=kind)
    fields = {"schema": schema + "-bundle-v1", **selector, "limitations": list(limitations)}
    common = {**summary, "limitations": list(limitations)}
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-review-") as temporary:
        relocated = Path(temporary) / "relocated"
        with tempfile.TemporaryDirectory(dir=temporary) as originals:
            paths = prepare(Path(originals))
            files = {name: path.read_bytes() for name, path in paths.items()}
            manifest = _manifest(fields, files)
            output = Path(originals) / "bundle"
            result = _publish(export, paths, output)
            _receipt(result, {
                **common, "schema": schema + "-export-v1", "matches_replay": True,
                "files": len(files) + 1, "bytes": sum(map(len, files.values())) + len(manifest),
                "manifest_sha256": _sha(manifest),
            })
            supplied, _ = _bundle(output)
            if supplied != {**files, "manifest.json": manifest}:
                raise ValueError("review bundle differs from expected file bytes")
            output.rename(relocated)
        # Exit the inner context before replay: no original inputs or export path remain.
        transfer = check_review_transfer(
            relocated, kind=kind or "groups", expected_manifest_sha256=result["manifest_sha256"],
        )
        _equal(transfer["status"], "bytes_match")
        _equal(transfer["matches_transfer"], True)
        _equal(transfer["source_replayed"], False)
        _equal(transfer["origin_authenticated"], False)
        _replay(verify, relocated, files, fields, {**common, "schema": schema + "-verification-v1"})


def private_label_review(module):
    _need(module, "export_label_review", "verify_label_review")
    trials = _trials()
    evidence = importlib.import_module("lurebench.label_evidence")
    sensitivity = importlib.import_module("lurebench.label_sensitivity")
    rates = importlib.import_module("lurebench.label_rates")
    _need(evidence, "prepare_label_evidence")
    _need(sensitivity, "write_label_sensitivity")
    _need(rates, "write_label_rates")
    from .review_transfer import LABEL_LIMITATIONS

    def prepare(root, kind, writer):
        paths = _studies(root, trials)
        target = root / "evidence.json"
        document = evidence.prepare_label_evidence(
            paths["dataset.jsonl"], target, reviewers=["synthetic-a", "synthetic-b"],
            rubric="synthetic-only",
        )
        document["records"][0]["judgments"] = ["benign", "fraud"]
        document["records"][1]["judgments"] = ["fraud", "fraud"]
        target.write_bytes(_raw(document))
        paths[target.name] = target
        return _report(paths, writer, root / "report.json", f"lurebench-label-{kind}-v1")

    for kind, writer in (("sensitivity", sensitivity.write_label_sensitivity),
                         ("rates", rates.write_label_rates)):
        _exercise(module.export_label_review, module.verify_label_review,
                  partial(prepare, kind=kind, writer=writer), LABEL_LIMITATIONS, kind=kind)


def private_trial_review(module):
    _need(module, "export_trial_review", "verify_trial_review")
    trials = _trials()
    slices = importlib.import_module("lurebench.trial_slices")
    comparison = importlib.import_module("lurebench.trial_slice_comparison")
    _need(slices, "prepare_trial_slices")
    _need(comparison, "write_trial_slice_comparison")
    from .review_transfer import TRIAL_LIMITATIONS

    def prepare(root):
        paths = _studies(root, trials, slices)
        return _report(paths, comparison.write_trial_slice_comparison, root / "report.json",
                       "lurebench-trial-slice-comparison-v1")

    _exercise(module.export_trial_review, module.verify_trial_review, prepare, TRIAL_LIMITATIONS)
