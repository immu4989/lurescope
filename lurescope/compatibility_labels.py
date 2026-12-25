"""Finite reference-label probes using private, synthetic trials and judgments.

The fixed counts and unreduced fractions below are hand-derived. No detector,
review service, producer math helper or retained user evidence is needed.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .compatibility_evaluation import _equal, _fill, _need, _raw, _rejects, _write
from .compatibility_groups import _bindings

_SOURCES = (
    "dataset", "baseline_plan", "baseline_outcomes", "candidate_plan", "candidate_outcomes",
    "evidence",
)
# Stored label, judgments, allowed references. Both agreements overturn the
# stored label; an unreviewed judgment takes precedence over uncertainty.
_CASES = (
    (1, ("benign", "benign"), [0]),
    (0, ("fraud", "fraud"), [1]),
    (0, ("benign", "fraud"), [0, 1]),
    (0, ("uncertain", "fraud"), [0, 1]),
    (1, ("unreviewed", "uncertain"), [0, 1]),
)


def _sources(root, trials, evidence):
    dataset = root / "dataset.jsonl"
    records = [
        {
            "id": f"private-{index}",
            "text": f"Synthetic fixture {max(1, index)}",  # First two share text, not IDs.
            "label": label,
            "source": "ai" if label else "human",
            "typology": "phishing" if label else "benign",
        }
        for index, (label, _, _) in enumerate(_CASES)
    ]
    _write(dataset, b"".join(_raw(row) for row in records))
    paths = [dataset]
    patterns = {
        "baseline": (
            0.7, 0.6, "pending",
            0.1, 0.1, "error",
            0.1, 0.1, 0.1,
            0.9, "abstained", "error",
            0.9, "pending", "pending",
        ),
        "candidate": (
            0.6, 0.6, "error",
            0.7, 0.7, "pending",
            0.9, 0.9, 0.9,
            0.9, 0.1, "pending",
            "error", "abstained", "abstained",
        ),
    }
    for name, pattern in patterns.items():
        # Distinct plan bytes make swapped bindings visible. Exercise the
        # declared threshold, including equality, rather than a default 0.5.
        study = root / name
        trials.prepare_trials(dataset, study, task="fraud", name=name, context="synthetic",
                              trials=3, threshold=0.7)
        _fill(study / "outcomes.json", pattern)
        paths.extend((study / "plan.json", study / "outcomes.json"))

    path = root / "evidence.json"
    document = evidence.prepare_label_evidence(
        dataset, path, reviewers=["synthetic-a", "synthetic-b"], rubric="synthetic-v1",
    )
    _equal(document, json.loads(path.read_bytes()))
    for row, (_, pair, _) in zip(document["records"], _CASES, strict=True):
        _equal(row["judgments"], ["unreviewed", "unreviewed"])
        row["judgments"] = list(pair)
    document["records"].reverse()  # Bind by ID, not position.
    path.write_bytes(_raw(document))
    with _read_only(*paths, path):
        admitted = evidence.load_label_evidence(dataset, path)
    _equal(admitted["allowed_labels"], {
        f"private-{i}": allowed for i, (_, _, allowed) in enumerate(_CASES)
    })
    return (*paths, path)


def _bound(lower, upper, direction="unresolved"):
    return {"lower": lower, "upper": upper, "direction": direction}


def _counts(report):
    states = ("benign", "fraud", "uncertain", "unreviewed")
    pairs = {f"{a}/{b}": 0 for a in states for b in states}
    for _, pair, _ in _CASES:
        pairs["/".join(pair)] = 1
    _equal(report["review_coverage"], {
        "records": 5, "agreed_benign": 1, "agreed_fraud": 1, "disagreed": 1,
        "uncertain": 1, "unreviewed": 1, "pairs": pairs,
    })
    analysis = report["analysis"]
    _equal([analysis["records"], analysis["trials_per_record"],
            analysis["total_observations_per_system"]], [5, 3, 15])
    cases = analysis["cases"]
    _equal([[c["id"], c["original_label"], c["allowed_labels"]] for c in cases],
           [[f"private-{i}", label, allowed] for i, (label, _, allowed) in enumerate(_CASES)])
    # Distinguish errors from abstentions even if totals and all deltas agree.
    fields = ("positive", "negative", "abstained", "error", "pending")
    for side, expected in (
        ("baseline", [(1, 1, 0, 0, 1), (0, 2, 0, 1, 0), (0, 3, 0, 0, 0),
                      (1, 0, 1, 1, 0), (1, 0, 0, 0, 2)]),
        ("candidate", [(0, 2, 0, 1, 0), (2, 0, 0, 0, 1), (3, 0, 0, 0, 0),
                       (1, 1, 0, 0, 1), (0, 0, 2, 1, 0)]),
    ):
        _equal([[case[side][key] for key in fields] for case in cases], expected)
    _equal(analysis["outcomes"], {
        "baseline": {"positive": 3, "negative": 6, "abstained": 1, "error": 2, "pending": 3},
        "candidate": {"positive": 6, "negative": 3, "abstained": 2, "error": 2, "pending": 2},
    })
    # Candidate minus baseline (positive, negative) by case:
    # (-1,+1), (+2,-2), (+3,-3), (0,+1), (-1,0). One label per case.
    _equal(analysis["original"], {"correct": -6, "wrong": 6})
    _equal(analysis["observed"], {"correct": _bound(-1, 7), "wrong": _bound(-7, 1)})
    _equal(analysis["completion"], {"correct": _bound(-4, 9), "wrong": _bound(-10, 3)})
    _equal(cases[0]["observed"]["wrong"], _bound(-1, -1, "decreased"))
    _equal(cases[4]["completion"]["correct"], _bound(-3, 0))


def _fraction(numerator, denominator):
    return {"numerator": numerator, "denominator": denominator}


def _rates(analysis):
    # Each included record adds three scheduled slots. For false positives
    # the required -1 ties -2/6 at -1/3; adding the disputed +3 gives +2/6.
    # Optional no-decision deltas are 0, -1, +1. Pending already counts there.
    expected = {
        "false_positive_response": (
            _fraction(5, 9), _bound(_fraction(-1, 3), _fraction(2, 6)),
            _bound(_fraction(-5, 6), _fraction(2, 6)),
        ),
        "false_negative_response": (
            _fraction(1, 6), _bound(_fraction(-5, 6), _fraction(-1, 9), "decreased"),
            _bound(_fraction(-5, 6), _fraction(1, 6)),
        ),
        "benign_no_decision": (
            _fraction(-1, 9), _bound(_fraction(-1, 6), _fraction(1, 6)),
            _bound(_fraction(-2, 6), _fraction(4, 6)),
        ),
        "fraud_no_decision": (
            _fraction(1, 6), _bound(_fraction(-1, 6), _fraction(1, 6)),
            _bound(_fraction(-3, 6), _fraction(3, 6)),
        ),
    }
    for name, values in expected.items():
        metric = analysis["metrics"][name]
        _equal(metric["class_presence"], "always_present")
        _equal(metric["class_records"], {"required": 1, "optional": 3, "excluded": 1})
        _equal((metric["original"], metric["observed"], metric["completion"]), values)


@contextmanager
def _read_only(*paths):
    def snapshot():
        return [(p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_mode) for p in paths]

    before = snapshot()
    yield
    if snapshot() != before:
        raise ValueError("label operation modified retained evidence")


def _verify(verify, sources, target, report, matches):
    with _read_only(*sources, target):
        result = verify(*sources, target)
        _equal(sorted(result), ["limitations", "matches_replay", "schema", "sources",
                                "supplied_report_sha256"])
        _bindings(result, _SOURCES, sources)
        _equal(result["matches_replay"], matches)
        _equal(result["supplied_report_sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
        _equal(result["schema"], report["schema"].removesuffix("-v1") + "-verification-v1")
        _equal(result["limitations"], report["limitations"])


def _replay(verify, sources, target, report):
    _verify(verify, sources, target, report, True)
    # Whitespace changes the bytes but not the decoded report or source.
    for path in (target, *sources):
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        try:
            if path in (sources[0], sources[1], sources[3]):
                # A changed dataset or plan breaks a downstream binding.
                with _read_only(*sources, target):
                    _rejects(verify, *sources, target)
            else:
                _verify(verify, sources, target, report, False)
        finally:
            path.write_bytes(original)


def _refusals(evidence, compare, write, verify, sources, target):
    dataset, _, _, _, outcomes, reviews = sources
    refused = target.with_name("refused.json")
    for path, key in ((reviews, "records"), (outcomes, "outcomes")):
        original = path.read_bytes()
        document = json.loads(original)
        document[key][0]["text_sha256"] = "0" * 64
        path.write_bytes(_raw(document))
        try:
            with _read_only(*sources, target):
                if path == reviews:
                    _rejects(evidence.load_label_evidence, dataset, reviews)
                _rejects(compare, *sources)
                _rejects(verify, *sources, target)
                _rejects(write, *sources, refused)
                if refused.exists() or refused.is_symlink():
                    raise ValueError("invalid label sources produced output")
        finally:
            path.write_bytes(original)


def _publish(compare, write, validate, sources, target):
    with _read_only(*sources):
        report = write(*sources, target)
        raw = target.read_bytes()
        inspection = validate(raw)
        _equal(inspection["status"], "reported_unverified")
        _equal(inspection["source_verified"], False)
        if raw != _raw(report):
            raise ValueError("published label report differs from the returned evidence")
        _equal(compare(*sources), report)
    return report


def _absent_class(compare, write, validate, sources, root):
    # The original fraud class still exists. In the allowed references only
    # the last case can be fraud, then none can. Zero is not undefined.
    document = json.loads(sources[-1].read_bytes())
    for presence in ("sometimes_absent", "always_absent"):
        for row in document["records"]:
            if presence == "always_absent" or row["id"] != "private-4":
                row["judgments"] = ["benign", "benign"]
        reviews = root / f"{presence}-evidence.json"
        _write(reviews, _raw(document))
        changed = (*sources[:-1], reviews)
        report = _publish(compare, write, validate, changed, root / f"{presence}.json")
        _bindings(report["reference_report"], _SOURCES, changed)
        metrics = report["analysis"]["metrics"]
        for name in ("false_negative_response", "fraud_no_decision"):
            metric = metrics[name]
            _equal(metric["class_presence"], presence)
            _equal(metric["original"], _fraction(1, 6))
            if presence == "always_absent":
                for mode in ("observed", "completion"):
                    _equal(metric[mode], _bound(None, None, "undefined"))
        if presence == "sometimes_absent":
            _equal(metrics["false_negative_response"]["observed"],
                   _bound(_fraction(0, 3), _fraction(0, 3), "unchanged"))


def _probe(compare, write, verify, validate, *, rates):
    evidence = importlib.import_module("lurebench.label_evidence")
    _need(evidence, "prepare_label_evidence", "load_label_evidence")
    trials = importlib.import_module("lurebench.trials")
    _need(trials, "prepare_trials")
    with tempfile.TemporaryDirectory(prefix="lurescope-capability-labels-") as temporary:
        root = Path(temporary)
        sources = _sources(root, trials, evidence)
        target = root / "report.json"
        report = _publish(compare, write, validate, sources, target)
        reference = report["reference_report"] if rates else report
        _bindings(reference, _SOURCES, sources)
        _counts(reference)
        if rates:
            _rates(report["analysis"])
            _absent_class(compare, write, validate, sources, root)
        _replay(verify, sources, target, report)
        _refusals(evidence, compare, write, verify, sources, target)


def reference_label_sensitivity(module):
    from .label_sensitivity import validate_label_sensitivity_report

    _need(module, "compare_label_sensitivity", "write_label_sensitivity",
          "verify_label_sensitivity")
    _probe(module.compare_label_sensitivity, module.write_label_sensitivity,
           module.verify_label_sensitivity, validate_label_sensitivity_report, rates=False)


def conditional_reference_rates(module):
    from .label_rates import validate_label_rates_report

    _need(module, "compare_label_rates", "write_label_rates", "verify_label_rates")
    _probe(module.compare_label_rates, module.write_label_rates,
           module.verify_label_rates, validate_label_rates_report, rates=True)
