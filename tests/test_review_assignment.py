"""Offline CLI contract for a single reviewer's synthetic, private assignment."""

import hashlib
import io
import json
import logging
import os
import re
import socket
import stat
import sys

import pytest

from lurescope.cli import main

RUBRIC = "garden-guide-v1"
MESSAGES = ("Mint seedlings", "Blue pots", "Tulip bulbs", "Green watering can")
TOKENS = ("c1" * 16, "ab" * 16, "02" * 16, "de" * 16)
LIMIT = 16 * 1024 * 1024


def _canonical(doc):
    return (json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _write(path, doc):
    raw = doc if isinstance(doc, bytes) else _canonical(doc)
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()


def _assignment(*messages):
    return {
        "schema": "lurebench-label-assignment-v1",
        "task": "fraud",
        "rubric": RUBRIC,
        "records": [{"token": TOKENS[i], "text": text}
                    for i, text in enumerate(messages or MESSAGES)],
    }


def _response(pin, *judgments):
    return {
        "schema": "lurebench-label-response-v1",
        "assignment_sha256": pin,
        "records": [{"token": TOKENS[i], "judgment": value}
                    for i, value in enumerate(judgments)],
    }


def _check_response(path, expected):
    assert stat.S_ISREG(path.lstat().st_mode)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_bytes()
    actual = json.loads(raw)
    assert raw == _canonical(actual)
    # Response order is free; compare full rows, not a map that could hide duplicates.
    for doc in (actual, expected):
        doc["records"].sort(key=lambda row: row["token"])
    assert actual == expected


class _TTY(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def review(tmp_path, monkeypatch, caplog):
    """Capture the terminal at each read, including prompts before an interrupted save."""
    def offline(*args, **kwargs):
        pytest.fail("review must not use a network or provider")

    for name in ("socket", "create_connection", "getaddrinfo"):
        monkeypatch.setattr(socket, name, offline)
    for name in ("lurebench", "lurescope.service", "openai", "anthropic", "transformers"):
        monkeypatch.setitem(sys.modules, name, None)
    caplog.set_level(logging.DEBUG)
    tmp_path.chmod(0o700)
    source = tmp_path / "private-mint.json"
    prior = tmp_path / "private-pots.json"
    out = tmp_path / "private-tulips.json"
    pin = _write(source, _assignment())

    def run(answers="", *, expected=0, digest=pin, resume=False, consent=True,
            tty_in=True, tty_err=True, interrupt=False, extra=(), target=out):
        args = ["review-assignment", "--assignment", str(source),
                "--expected-sha256", digest, "--out", str(target)]
        if consent:
            args.append("--show-private-text")
        if resume:
            args.extend(["--resume", str(prior)])
        stdout = io.StringIO()
        stderr = _TTY() if tty_err else io.StringIO()
        prompts = []

        class Input(_TTY):
            def isatty(self):
                return tty_in

            def readline(self, *args, **kwargs):
                prompts.append(stderr.getvalue())
                if len(prompts) > answers.count("\n") + 1:
                    pytest.fail("repeated read after EOF")
                line = super().readline(*args, **kwargs)
                if not line and interrupt:
                    raise KeyboardInterrupt
                return line

        with monkeypatch.context() as streams:
            streams.setattr(sys, "stdin", Input(answers))
            streams.setattr(sys, "stdout", stdout)
            streams.setattr(sys, "stderr", stderr)
            try:
                code = main([*args, *extra])
            except SystemExit as exc:  # argparse errors
                code = exc.code
        assert code == expected
        assert not caplog.records
        public, terminal = stdout.getvalue(), stderr.getvalue()
        assert len(public.encode()) <= 4096
        for secret in (str(tmp_path), source.name, prior.name, out.name, digest, pin,
                       "orchid-canary", *TOKENS):
            assert secret not in public + terminal
        for value in (RUBRIC, *MESSAGES):
            assert value not in public
        if expected == 0:
            summary = json.loads(public)
            assert isinstance(summary["status"], str) and summary["status"]
            assert stat.S_ISREG(target.lstat().st_mode)
            rows = json.loads(target.read_bytes())["records"]
            pending = sum(row["judgment"] == "unreviewed" for row in rows)
            counts = summary.get("counts", summary)
            assert any(type(n) is int and 0 <= n <= len(rows) for n in counts.values())
            for key, n in (("records", len(rows)), ("total", len(rows)),
                           ("reviewed", len(rows) - pending), ("unreviewed", pending)):
                if key in counts:
                    assert type(counts[key]) is int and counts[key] == n
        else:
            assert not public or json.loads(public)["status"]
            if not interrupt and not answers:
                assert not prompts
                assert all(text not in terminal for text in MESSAGES)
            if target == out and not out.is_symlink():
                assert not out.exists()
        return prompts, terminal

    return run, source, prior, out, pin


def test_one_case_at_a_time_exact_private_response(review):
    run, source, _, out, pin = review
    before = source.read_bytes(), source.stat().st_mtime_ns
    prompts, _ = run("b\nf\nu\ns\n")
    assert len(prompts) == 4
    for i, prompt in enumerate(prompts):
        assert MESSAGES[i] in prompt
        assert all(later not in prompt for later in MESSAGES[i + 1:])
        assert prompt.split(MESSAGES[i])[-1].strip()
    _check_response(out, _response(pin, "benign", "fraud", "uncertain", "unreviewed"))
    assert (source.read_bytes(), source.stat().st_mtime_ns) == before
    assert set(out.parent.iterdir()) == {source, out}


def test_quit_saves_all_tokens_without_showing_later_cases(review):
    run, _, _, out, pin = review
    prompts, terminal = run("f\nq\n")
    assert len(prompts) == 2
    assert MESSAGES[1] in terminal and all(text not in terminal for text in MESSAGES[2:])
    _check_response(out, _response(pin, "fraud", "unreviewed", "unreviewed", "unreviewed"))


def test_blank_template_and_identical_text_keep_distinct_tokens(review):
    run, source, prior, out, _ = review
    digest = _write(source, _assignment(MESSAGES[0], MESSAGES[0]))
    template = _response(digest, "unreviewed", "unreviewed")
    _write(prior, template)
    run("s\nb\n", digest=digest, resume=True)
    _check_response(out, _response(digest, "unreviewed", "benign"))
    assert prior.read_bytes() == _canonical(template)


def test_resume_by_token_only_visits_unreviewed_and_keeps_originals(review):
    run, source, prior, out, pin = review
    doc = _response(pin, "uncertain", "unreviewed", "fraud", "benign")
    doc["records"].reverse()
    _write(prior, doc)
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (source, prior)}
    prompts, terminal = run("b\n", resume=True)
    assert len(prompts) == 1 and MESSAGES[1] in prompts[0]
    assert all(MESSAGES[i] not in terminal for i in (0, 2, 3))
    _check_response(out, _response(pin, "uncertain", "benign", "fraud", "benign"))
    assert {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before} == before


@pytest.mark.parametrize("interrupt", [False, True], ids=["eof", "interrupt"])
def test_aborted_review_never_publishes_partial_work(review, interrupt):
    run, _, _, _, _ = review
    prompts, _ = run("b\n", expected=2, interrupt=interrupt)
    assert len(prompts) == 2 and MESSAGES[1] in prompts[-1]


@pytest.mark.parametrize("option", ["consent", "tty_in", "tty_err"])
def test_requires_explicit_consent_and_both_ttys_before_display(review, option):
    run, *_ = review
    run(expected=2, **{option: False})


@pytest.mark.parametrize("extra", [
    ["orchid-canary"], ["--orchid-canary"], ["--out", "orchid-canary"],
    ["--expected-sha256", "0" * 64],
])
def test_argument_errors_do_not_echo_values(review, extra):
    run, *_ = review
    run(expected=2, extra=extra)


@pytest.mark.parametrize("digest", ["A" * 64, "0" * 63, "z" * 64, "0" * 64, "orchid-canary"])
def test_pin_checked_before_display(review, digest):
    run, *_ = review
    run(expected=2, digest=digest)


def test_resume_must_bind_exact_file_not_equivalent_json(review):
    run, source, prior, _, pin = review
    _write(prior, _response(pin, *["unreviewed"] * 4))
    new_pin = _write(source, source.read_bytes() + b"\n")
    run(expected=2, resume=True, digest=new_pin)


def test_pin_and_response_cover_exact_utf8_bytes(review):
    run, source, _, out, _ = review
    raw = json.dumps(_assignment("  Café garden  "), ensure_ascii=False, indent=2).encode()
    digest = _write(source, raw)
    run("b\n", digest=digest)
    _check_response(out, _response(digest, "benign"))
    assert source.read_bytes() == raw


def test_text_is_escaped_on_one_line_and_separate_from_prompt(review):
    run, source, _, out, _ = review
    text = "Mint seedlings\r\nBlue pots\t\x00\x1b\x7f\x85\u202e\u2066\u2069\u2028Tulip bulbs"
    digest = _write(source, _assignment(text))
    prompts, terminal = run("u\n", digest=digest)
    assert all(char == "\n" or char.isprintable() for char in terminal)
    assert "://" not in terminal
    assert len(prompts) == 1
    lines = prompts[0].splitlines()
    message = next(line for line in lines if "Mint seedlings" in line)
    assert "Blue pots" in message and "Tulip bulbs" in message
    assert lines.index(message) < len(lines) - 1
    # Require visible escapes, not deletion or a second prompt line.
    for pattern in (r"\\(?:r|x0d|u000d)", r"\\(?:n|x0a|u000a)", r"\\(?:x1b|u001b)", r"\\u202e"):
        assert re.search(pattern, message, re.IGNORECASE)
    _check_response(out, _response(digest, "uncertain"))


@pytest.mark.parametrize("field,value", [
    ("schema", "other"), ("task", "other"), ("reviewer", "orchid-canary"),
    ("rubric", ""), ("rubric", " \t"), ("rubric", "a" * 257), ("rubric", True),
    ("rubric", "a\x00"), ("rubric", "a\x7f"), ("rubric", "a\x85"),
    ("records", []), ("records", {}), ("records", [None]),
])
def test_rejects_invalid_assignment_before_display(review, field, value):
    run, source, *_ = review
    doc = _assignment()
    doc[field] = value
    run(expected=2, digest=_write(source, doc))


@pytest.mark.parametrize("field,value", [
    ("text", ""), ("text", " \n"), ("text", None), ("text", True),
    ("token", TOKENS[0]), ("token", "F" * 32), ("token", "a" * 31),
    ("token", "a" * 33), ("token", "g" * 32), ("token", None),
    ("id", "orchid-canary"), ("label", "benign"), ("score", 0.5),
    ("metadata", {}), ("judgment", "uncertain"),
])
def test_invalid_last_record_prevents_even_first_prompt(review, field, value):
    run, source, *_ = review
    doc = _assignment()
    doc["records"][-1][field] = value
    run(expected=2, digest=_write(source, doc))


@pytest.mark.parametrize("change", [
    "schema", "digest", "extra", "missing", "duplicate", "foreign", "missing-key",
    "extra-key", "wrong-case", "unknown", "null", "empty",
])
def test_resume_requires_complete_exact_response_before_display(review, change):
    run, _, prior, _, pin = review
    doc = _response(pin, *["unreviewed"] * 4)
    rows = doc["records"]
    if change == "schema":
        doc["schema"] = "other"
    elif change == "digest":
        doc["assignment_sha256"] = pin.upper()
    elif change == "extra":
        doc["reviewer"] = "orchid-canary"
    elif change == "missing":
        rows.pop()
    elif change == "duplicate":
        rows.append(rows[0])
    elif change == "foreign":
        rows[-1]["token"] = "1" * 32
    elif change == "missing-key":
        del rows[-1]["judgment"]
    elif change == "extra-key":
        rows[-1]["text"] = "orchid-canary"
    elif change == "empty":
        rows.clear()
    else:
        rows[-1]["judgment"] = {"wrong-case": "Benign", "unknown": "orchid-canary",
                                "null": None}[change]
    _write(prior, doc)
    run(expected=2, resume=True)


@pytest.mark.parametrize("resume", [False, True], ids=["assignment", "response"])
@pytest.mark.parametrize("bad", [
    b'"orchid-canary\xff"', b'"\\ud800"', b"NaN", b"Infinity", b"-Infinity", b"1e999",
    b"duplicate-key", b"duplicate-record-key", b"trailing", b"oversize",
])
def test_strict_json_even_with_matching_pin(review, resume, bad):
    run, source, prior, _, pin = review
    doc = _response(pin, *["unreviewed"] * 4) if resume else _assignment()
    raw = _canonical(doc)
    if bad == b"duplicate-key":
        raw = b'{"schema":"' + doc["schema"].encode() + b'",' + raw[1:]
    elif bad == b"duplicate-record-key":
        key = b'"token":"' + TOKENS[0].encode() + b'"'
        raw = raw.replace(key, key + b"," + key, 1)
    elif bad == b"trailing":
        raw += b"{}"
    elif bad == b"oversize":
        raw = raw.ljust(LIMIT + 1, b" ")
    else:
        raw = raw.replace(b'"unreviewed"' if resume else b'"Mint seedlings"', bad, 1)
    digest = _write(prior if resume else source, raw)
    run(expected=2, resume=resume, digest=pin if resume else digest)


@pytest.mark.parametrize("over", [False, True])
def test_text_limit_counts_utf8_bytes_rubric_counts_characters(review, over):
    run, source, _, out, _ = review
    doc = _assignment("é" * 32768 + ("a" if over else ""))
    doc["rubric"] = "é" * 256
    digest = _write(source, doc)
    if over:
        run(expected=2, digest=digest)
    else:
        run("b\n", digest=digest)
        _check_response(out, _response(digest, "benign"))


@pytest.mark.parametrize("size", [10_000, 10_001])
def test_record_limit_and_immediate_quit(review, size):
    run, source, _, out, _ = review
    doc = _assignment()
    doc["records"] = [{"token": f"{i:032x}", "text": MESSAGES[0]} for i in range(size)]
    digest = _write(source, doc)
    if size > 10_000:
        run(expected=2, digest=digest)
    else:
        run("q\n", digest=digest)
        expected = _response(digest)
        expected["records"] = [{"token": row["token"], "judgment": "unreviewed"}
                               for row in doc["records"]]
        _check_response(out, expected)


@pytest.mark.parametrize("resume", [False, True])
@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "shared"])
def test_input_must_be_a_private_regular_file(review, resume, kind):
    run, source, prior, _, pin = review
    _write(prior, _response(pin, *["unreviewed"] * 4))
    path = prior if resume else source
    if kind == "shared":
        if os.name != "posix":
            pytest.skip("POSIX permissions")
        path.chmod(0o640)
    else:
        original = path.rename(path.with_suffix(".original"))
        if kind == "directory":
            path.mkdir()
        elif kind == "symlink":
            path.symlink_to(original)
    run(expected=2, resume=resume)


@pytest.mark.parametrize("kind", ["assignment", "response", "existing", "symlink"])
def test_save_requires_new_path_even_on_resume(review, kind):
    run, source, prior, out, pin = review
    _write(prior, _response(pin, *["unreviewed"] * 4))
    other = out.with_suffix(".original")
    _write(other, b"orchid-canary")
    if kind == "symlink":
        out.symlink_to(other)
    target = {"assignment": source, "response": prior, "existing": other, "symlink": out}[kind]
    before = {p: p.read_bytes() for p in (source, prior, other)}
    run("q\n", expected=2, resume=True, target=target)
    assert {p: p.read_bytes() for p in before} == before
    assert out.is_symlink() == (kind == "symlink")
