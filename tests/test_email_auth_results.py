"""Header assertions are not authenticated results; quoted data is not syntax."""

import json
import random
import shutil
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from lurescope import email_auth, triage
from lurescope.triage import _context_evidence, parse_email


def evidence(value):
    raw = ("Subject: Synthetic notes\nAuthentication-Results: " + value
           + "\n\nRoutine appointment notes.\n").encode()
    return _context_evidence(parse_email(raw))


@pytest.mark.parametrize("value", [
    "mx.example; spf=pass (previous spf=fail)",
    'mx.example; spf=pass reason="example spf=fail"',
    'mx.example; spf=pass reason="; dkim=fail"',
])
def test_comment_or_quoted_property_cannot_invent_failure(value):
    assert "email_authentication_failed" not in {item.code for item in evidence(value)}


@pytest.mark.parametrize("value", [
    "mx.example; spf = fail", "mx.example; SPF\t=\tFAIL",
    "mx.example; dkim/1=fail", "mx.example; dmarc (check) = (result) fail",
])
def test_valid_result_spacing_comments_and_method_version(value):
    assert "email_authentication_failed" in {item.code for item in evidence(value)}


@pytest.mark.parametrize("value,expected", [
    ("mx.example; none", []), ("mx.example; NoNe", []),
    ("mx.example 1; spf=fail", ["spf"]),
    ("mx.example; dkim / 1 = fail", ["dkim"]),
    ("mx.example; dmarc=fail header.from=example.test", ["dmarc"]),
    ("mx.example; spf=fail smtp.mailfrom=user@example.test", ["spf"]),
    ('"mx; spf=fail"; dkim=pass', []),
    ('mx.example; dkim=pass reason=";spf=fail" header.d=example.test', []),
    ('mx.example; spf=fail reason="unknown" smtp . mailfrom = user@example.test', ["spf"]),
    ('mx.example; spf=fail smtp.mailfrom="quoted user"@example.test', ["spf"]),
    ('mx.example; spf=fail reason="escaped \\"; dkim=pass"', ["spf"]),
    ("mx.example; spf=pass (outer (dkim=fail) nested)", []),
    (r"mx.example; spf=pass (escaped \) spf=fail)", []),
    ("mx.example; spf=pass\r\n\t; dmarc = fail", ["dmarc"]),
    ("mx.example; arc=fail; iprev=fail; spf=neutral", []),
    ("mx.example; spf=softfail; dkim=temperror; dmarc=permerror", []),
    ("mx.example; spf=fail; dkim=fail; spf=fail; dmarc=fail", ["dkim", "dmarc", "spf"]),
])
def test_supported_assertions_are_not_substring_searches(value, expected):
    assert email_auth.reported_failures([value]) == (expected, False)


@pytest.mark.parametrize("value", [
    "", "mx.example", "; spf=fail", "mx.example;", "mx.example; none; spf=fail",
    "mx.example 2; spf=fail", "mx.example; spf/2=fail", "mx.example; spf=fail;",
    "mx.example; spf=fail (unclosed", 'mx.example; spf=fail reason="unclosed',
    "mx.example; spf=fail )", "mx.example; spf=fail junk",
    "mx.example; spf=fail spf=pass", "mx.example; spf=fail reason=x reason=y",
    "mx.example; spf=fail smtp.mailfrom=x reason=y", "mx.example; spf=failx.foo",
    'mx.example; spf="fail"', "mx.example; sp(comment)f=fail", "mx.example; spf=fa(x)il",
    "mx.example; spf=fail\nheader: forged", "mx.example; spf=fail\r", "mx.example; spf=fail\x00",
    "mx.example; spf=fail\x7f", "mx.example; spf=fail\x85", "mx.example; spf=fail\ud800",
    "mx.example; spf=fail \\", "mx.example; spf=fail; dkim pass",
])
def test_unsupported_header_is_explicit_gap_not_partial_failure(value):
    assert email_auth.reported_failures([value]) == ([], True)


def test_headers_are_separate_and_pass_never_erases_failure():
    assert email_auth.reported_failures([
        "mx.example; spf=fail", "mx.example; spf=pass",
    ]) == (["spf"], False)
    assert email_auth.reported_failures(["mx.example; spf=fail", "bad"]) == (["spf"], True)
    assert email_auth.reported_failures(["mx.example; spf=", "fail"]) == ([], True)
    assert email_auth.reported_failures([]) == ([], False)


@pytest.mark.parametrize("values", [None, "mx.example; spf=fail", [None], [False], [1], [{}]])
def test_wrong_types_do_not_crash_or_imply_authentication(values):
    assert email_auth.reported_failures(values) == ([], True)


def test_resource_budgets_before_parsing(monkeypatch):
    monkeypatch.setattr(email_auth, "_header_failures",
                        lambda *a: pytest.fail("parsed oversized input"))
    assert email_auth.reported_failures(["x" * (email_auth.MAX_HEADER_CHARS + 1)]) == ([], True)
    assert email_auth.reported_failures(["x"] * (email_auth.MAX_HEADERS + 1)) == ([], True)
    assert email_auth.reported_failures(["x" * email_auth.MAX_HEADER_CHARS] * 17) == ([], True)


def test_comment_depth_budget_and_escaped_delimiters():
    assert email_auth.reported_failures([
        "mx.example; spf=pass " + "(" * 32 + "spf=fail" + ")" * 32,
    ]) == ([], False)
    assert email_auth.reported_failures([
        "mx.example; spf=pass " + "(" * 33 + "spf=fail" + ")" * 33,
    ]) == ([], True)


def test_bounded_malformed_string_grid_does_not_crash():
    rng = random.Random(4989)
    alphabet = 'spfdkim=;()"\\/ .-0123\t\n\r' + "é☃\x00"
    for _ in range(2000):
        value = "".join(rng.choices(alphabet, k=rng.randrange(128)))
        failed, incomplete = email_auth.reported_failures([value])
        assert failed == sorted(set(failed)) and set(failed) <= {"spf", "dkim", "dmarc"}
        assert type(incomplete) is bool


@pytest.mark.parametrize("header,code,risk", [
    ("mx.example; spf=pass (previous spf=fail)", None, "low"),
    ("mx.example; spf = fail", "email_authentication_failed", "review"),
    ("mx.example; spf/2=fail", "authentication_results_uninterpreted", "review"),
    ("mx.example; spf=pass; dkim=pass; dmarc=pass", None, "low"),
])
def test_triage_keeps_score_separate_and_does_not_authenticate(monkeypatch, header, code, risk):
    calls = []
    def score(text, **kwargs):
        calls.append(text)
        return SimpleNamespace(detector="synthetic", fraud_probability=.1, label="benign",
                               threshold=.5, threshold_source="default", policy_id=None, signals=[])
    def forbidden(*args, **kwargs):
        pytest.fail("network accessed")
    monkeypatch.setattr(triage.service, "score", score)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    raw = f"Subject: Synthetic notes\nAuthentication-Results: {header}\n\nRoutine notes.".encode()
    result = triage.triage_email(raw)
    assert result.risk_tier == risk and result.content_probability == .1
    assert calls == ["Synthetic notes\n\nRoutine notes."]
    assert [item.code for item in result.evidence] == ([] if code is None else [code])
    assert all(item.severity == "medium" for item in result.evidence)


def test_nested_attached_authentication_header_is_not_outer_evidence():
    raw = (b"Subject: Outer\nContent-Type: multipart/mixed; boundary=X\n\n"
           b"--X\nContent-Type: text/plain\n\nRoutine notes.\n"
           b"--X\nContent-Type: message/rfc822\nContent-Disposition: attachment\n\n"
           b"Authentication-Results: mx.example; spf=fail\nSubject: Inner\n\nAttached.\n--X--\n")
    assert "email_authentication_failed" not in {
        item.code for item in _context_evidence(parse_email(raw))
    }


def test_shared_browser_python_authentication_vectors():
    path = Path(__file__).parent / "fixtures/authentication-results.json"
    vectors = json.loads(path.read_text())
    assert vectors["profile"] == "asserted-authentication-results-subset-v1"
    assert len(vectors["cases"]) == 43
    for case in vectors["cases"]:
        assert email_auth.reported_failures(case["headers"]) == (
            case["failed"], case["incomplete"],
        ), case["name"]


def test_new_proof_retains_uninterpreted_header_cue_without_header_contents():
    from lurescope.proof import create_email_proof, verify_proof
    raw = (b"Subject: Notes\nAuthentication-Results: private-gateway.example; spf/2=fail"
           b"\n\nRoutine notes.")
    statement = create_email_proof(raw, created_at="2026-11-30T00:00:00Z",
                                   subject_salt=bytes(range(32)))
    assert verify_proof(statement)["valid"]
    codes = statement["predicate"]["assessment"]["evidence_codes"]
    assert "authentication_results_uninterpreted" in codes
    assert "private-gateway.example" not in json.dumps(statement)


def test_ascii_property_keywords_do_not_accept_unicode_case_lookalikes():
    for name in ("reaſon", "ſmtp.mailfrom", "header.Key"):
        assert email_auth.reported_failures([f"mx.example; spf=fail {name}=x"]) == ([], True)


def test_finite_browser_python_differential_grid():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for cross-runtime parser comparison")
    rng = random.Random(8601)
    alphabet = 'spfdkim=;()"\\/ .-0123\t\n\r' + "é☃\x00\u00a0\ufeffſK"
    headers = [f"mx.example; spf=fail {name}=x" for name in (
        "reaſon", "ſmtp.mailfrom", "header.Key",
    )]
    for _ in range(1000):
        fragment = "".join(rng.choices(alphabet, k=rng.randrange(128)))
        headers.extend([fragment, "mx.example; spf=fail " + fragment,
                        'mx.example; spf=pass reason="' + fragment + '"'])
    script = """
const fs = require('node:fs');
const engine = require(process.argv[1]);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const results = cases.map(value => engine.reportedAuthenticationFailures([value]));
process.stdout.write(JSON.stringify(results));
"""
    result = subprocess.run(
        [node, "-e", script, str(Path(__file__).parents[1] / "lurescope/static/browser-engine.js")],
        input=json.dumps(headers), capture_output=True, text=True, check=True, timeout=15,
    )
    observed = json.loads(result.stdout)
    assert len(observed) == len(headers) == 3003
    for header, expected in zip(headers, observed, strict=True):
        failed, incomplete = email_auth.reported_failures([header])
        assert expected == {"failed": failed, "incomplete": incomplete}, repr(header)
