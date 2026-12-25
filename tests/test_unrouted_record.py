"""Offline terminal contract for recording a fixed synthetic Shadow draw."""

import hashlib
import io
import json
import os
import re
import secrets
import stat
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from test_label_review import cohort, event

from lurescope import shadow, unrouted

REJECTED = (ValueError, OSError)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def previous_log(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return {"previous": path, "expected_previous_sha256": digest(raw)}


class _TTY(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def review(tmp_path, monkeypatch):
    bundle, previous, _, cases = cohort(tmp_path, count=5)
    pilot = bundle / "analyst-labels.jsonl"
    pilot.write_bytes(b"private-canary: not an audit log\n")
    plan, draw = tmp_path / "private-design", tmp_path / "private-selection"
    output = tmp_path / "private-reviews.jsonl"
    unrouted.plan(bundle, plan, sample=4, protocol_sha256="a" * 64)
    pins = {"expected_plan_sha256": digest(plan.read_bytes())}
    with monkeypatch.context() as patch:
        patch.setattr(secrets, "randbelow", lambda remaining: remaining - 1)
        unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = digest(draw.read_bytes())
    ids = json.loads(draw.read_bytes())["case_ids"]
    (outsider,) = set(cases[:5]) - set(ids)

    def run(answers="", prompts=(), *, error=None, tty_in=True, tty_err=True,
            read_error=None, **options):
        stdout = io.StringIO()
        stderr = _TTY() if tty_err else io.StringIO()
        reads = []

        class Input(_TTY):
            def isatty(self):
                return tty_in

            def readline(self, *args, **kwargs):
                reads.append(stderr.getvalue())
                if len(reads) > len(prompts):
                    pytest.fail("unexpected terminal read")
                line = super().readline(*args, **kwargs)
                if not line and read_error:
                    raise read_error
                return line

        before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        with monkeypatch.context() as streams:
            streams.setattr(sys, "stdin", Input(answers))
            streams.setattr(sys, "stdout", stdout)
            streams.setattr(sys, "stderr", stderr)
            streams.setitem(sys.modules, "lurebench.finite_audit", None)
            with pytest.raises(error) if error else nullcontext():
                receipt = unrouted.record(bundle, plan, draw, output, **(pins | options))

        assert stdout.getvalue() == ""
        terminal = stderr.getvalue()
        for secret in (str(tmp_path), plan.name, draw.name, previous.name, output.name, pilot.name,
                       "private-canary", "synthetic", "lureproof", "continue_normal_controls",
                       "0.1", "0.5", *pins.values()):
            assert secret not in terminal
        assert not re.search(r"\blow\b", terminal, re.I)
        # Check each read, not just the final transcript: no preview of later cases.
        assert len(reads) == len(prompts)
        for i, text in enumerate(reads):
            shown = re.findall(r"case-[0-9a-f]{16}", text)
            assert shown[-1:] == [prompts[i]]
            assert set(shown) == set(prompts[:i + 1])
            if i:
                assert text != reads[i - 1]
        assert set(re.findall(r"case-[0-9a-f]{16}", terminal)) == set(prompts)

        after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        if error:
            assert after == before
            return
        raw = after.pop(output)
        assert after == before
        mode = output.lstat().st_mode
        assert stat.S_ISREG(mode)
        if os.name == "posix":
            assert stat.S_IMODE(mode) == 0o600
        events, latest = shadow.parse_analyst_labels(raw, allowed_case_ids=set(ids))
        assert receipt == {
            "sample": len(ids), "recorded": len(latest), "missing": len(ids) - len(latest),
            "labels_sha256": digest(raw),
        }
        return [(row["case_id"], row["label"], row["reason_code"]) for row in events]

    return SimpleNamespace(
        run=run, ids=ids, previous=previous, output=output,
        outsider=outsider, draw=draw, pilot=pilot,
    )


def test_one_case_at_a_time_reprompt_and_skip(review):
    ids = review.ids
    rows = review.run("b\nprivate-canary\ns\nf\nu\n", [*ids[:2], *ids[1:]])
    assert rows == [
        (ids[0], "benign", "other"),
        (ids[2], "fraud", "other"),
        (ids[3], "uncertain", "other"),
    ]


def test_quit_saves_only_prior_answers_without_showing_later_cases(review):
    ids = review.ids
    assert review.run("f\nq\nb\n", ids[:2]) == [(ids[0], "fraud", "other")]


@pytest.mark.parametrize("answers", ["q\n", "s\n" * 4])
def test_quit_or_skip_all_publishes_empty_private_file(review, answers):
    assert review.run(answers, review.ids[:answers.count("\n")]) == []
    assert review.output.read_bytes() == b""


@pytest.mark.parametrize("tty", ["tty_in", "tty_err"])
def test_both_ttys_required_before_display(review, tty):
    review.run(error=REJECTED, **{tty: False})


@pytest.mark.parametrize(
    "read_error", [None, KeyboardInterrupt, OSError], ids=["eof", "ctrl-c", "io"],
)
def test_cancel_discards_partial_session(review, read_error):
    review.run("b\n", review.ids[:2], read_error=read_error,
               error=(EOFError, KeyboardInterrupt, *REJECTED))


@pytest.mark.parametrize("ending", [b"", b"\n"])
def test_resume_preserves_exact_revision_prefix_and_visits_only_missing_cases(review, ending):
    ids = review.ids
    history = [
        event(ids[2], "fraud", reason_code="confirmed_external"),
        event(ids[0], "benign"),
        event(ids[2], "uncertain", labeled_at="2025-01-01T00:00:00Z"),
    ]
    raw = b"\r\n".join(json.dumps(row).encode() for row in history) + ending
    rows = review.run("u\nb\n", [ids[1], ids[3]], **previous_log(review.previous, raw))
    assert review.output.read_bytes().startswith(raw)
    assert rows == [
        (ids[2], "fraud", "confirmed_external"),
        (ids[0], "benign", "other"),
        (ids[2], "uncertain", "other"),
        (ids[1], "uncertain", "other"),
        (ids[3], "benign", "other"),
    ]


def test_resume_empty_log(review):
    rows = review.run("b\nq\n", review.ids[:2], **previous_log(review.previous, b""))
    assert rows == [(review.ids[0], "benign", "other")]


def test_completed_log_still_publishes_a_fresh_copy_without_prompting(review):
    raw = b"".join(json.dumps(event(case, "uncertain")).encode() + b"\n" for case in review.ids)
    review.run(**previous_log(review.previous, raw))
    assert review.output.read_bytes() == raw
    assert not review.previous.samefile(review.output)


@pytest.mark.parametrize("pin", ["expected_plan_sha256", "expected_draw_sha256"])
def test_wrong_pin_rejected_before_display(review, pin):
    review.run(error=ValueError, **{pin: "0" * 64})


def test_replay_before_display_even_with_matching_draw_pin(review):
    raw = review.draw.read_bytes().replace(review.ids[0].encode(), review.outsider.encode())
    review.draw.write_bytes(raw)
    review.run(error=ValueError, expected_draw_sha256=digest(raw))


def test_pilot_log_cannot_be_used_as_previous_even_when_valid_and_pinned(review):
    raw = json.dumps(event(review.ids[0], "benign")).encode()
    review.run(error=REJECTED, **previous_log(review.pilot, raw))


@pytest.mark.parametrize("fault", [
    "no-pin", "no-log", "uppercase", "changed-bytes", "unsampled", "extra-field", "symlink",
])
def test_invalid_resume_rejected_before_display(review, fault):
    ids, previous = review.ids, review.previous
    first = event(review.outsider if fault == "unsampled" else ids[0], "benign")
    if fault == "extra-field":
        first["text"] = "private-canary"
    raw = (json.dumps(first) + "\n" + json.dumps(event(ids[0], "fraud"))).encode()
    options = previous_log(previous, raw)
    if fault == "no-pin":
        del options["expected_previous_sha256"]
    elif fault == "no-log":
        del options["previous"]
    elif fault == "uppercase":
        options["expected_previous_sha256"] = digest(raw).upper()
    elif fault == "changed-bytes":
        previous.write_bytes(raw + b"\n")
    elif fault == "symlink":
        alias = previous.with_name("alias")
        alias.symlink_to(previous)
        options["previous"] = alias
    review.run(error=REJECTED, **options)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o644, 0o700], ids=["0644", "0700"])
def test_previous_must_be_mode_0600(review, mode):
    options = previous_log(review.previous, b"")
    review.previous.chmod(mode)
    review.run(error=REJECTED, **options)


def test_never_overwrites_an_existing_log(review):
    review.output.write_bytes(b"retained evidence")
    review.run(error=REJECTED)
