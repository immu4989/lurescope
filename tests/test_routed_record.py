"""Terminal API for the complete referral queue of a frozen Shadow run."""

import inspect
import io
import json
import os
import re
import stat
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from test_label_review import cohort, event
from test_unrouted_record import _TTY, digest, previous_log

from lurescope import inbox, shadow, unrouted

ROUTED = [f"case-{i:016x}" for i in (2, 4, 6, 8)]
REJECTED = (ValueError, OSError)


@pytest.fixture
def mixed(tmp_path, monkeypatch):
    export = tmp_path / "export"
    export.mkdir()
    messages = [
        b"Subject: Invoice A\n\nFor discussion.",
        b"Subject: Calendar A\n\nPRIVATE-AGENDA",
        b"Subject: Urgent invoice A\n\nPlease verify your account.",
        b"From: nobody@example.invalid\n\n",
        b"Subject: Urgent invoice B\n\nPlease verify your account.",
        b"Subject: Calendar B\n\nPRIVATE-AGENDA",
        b"Subject: Invoice B\n\nFor discussion.",
    ]
    for i, raw in enumerate([*messages, messages[0]]):
        (export / f"{i}.eml").write_bytes(raw)

    # Neither manifest order nor grouping by tier gives sorted referral IDs.
    ids = iter(f"case-{i:016x}" for i in (8, 1, 2, 3, 6, 5, 4))
    bundle = tmp_path / "bundle"
    with monkeypatch.context() as patch:
        for name in ("ENFORCEMENT", "PATH", "SHA256"):
            patch.delenv(f"LURESCOPE_POLICY_{name}", raising=False)
        patch.setattr(inbox, "_new_case_id", lambda known: next(ids))
        run = shadow.run_shadow_inbox([export], bundle, detector_name="heuristic-v0", threshold=0.5)
    assert run.discovery.duplicate_count == run.failed_count == 1
    assert run.inbox.summary["risk_counts"] == {"low": 2, "review": 2, "high": 2}
    return _prepare(bundle, tmp_path, monkeypatch, ROUTED)


def _prepare(bundle, tmp_path, monkeypatch, referrals):
    plan, draw = tmp_path / "plan", tmp_path / "draw"
    output = tmp_path / "routed.jsonl"
    unrouted.plan(bundle, plan, sample=1, protocol_sha256="a" * 64)
    pins = {"expected_plan_sha256": digest(plan.read_bytes())}
    unrouted.draw(bundle, plan, draw, **pins)
    pins["expected_draw_sha256"] = digest(draw.read_bytes())
    sample = json.loads(draw.read_bytes())["case_ids"]

    def record(answers="", prompts=(), *, destination=output, routed=True, interrupt=False,
               error=None, **options):
        stdout, stderr = io.StringIO(), _TTY()
        reads = []

        class Input(_TTY):
            def readline(self, *args, **kwargs):
                reads.append(re.findall(r"case-[0-9a-f]{16}", stderr.getvalue()))
                if len(reads) > len(prompts):
                    pytest.fail("unexpected terminal read")
                line = super().readline(*args, **kwargs)
                if interrupt and not line:
                    raise KeyboardInterrupt
                return line

        before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        with monkeypatch.context() as streams:
            streams.setattr(sys, "stdin", Input(answers))
            streams.setattr(sys, "stdout", stdout)
            streams.setattr(sys, "stderr", stderr)
            with pytest.raises(error) if error else nullcontext():
                receipt = unrouted.record(bundle, plan, draw, destination, routed=routed,
                                          **(pins | options))
        assert stdout.getvalue() == ""
        assert reads == [list(prompts[:i + 1]) for i in range(len(prompts))]
        assert re.findall(r"case-[0-9a-f]{16}", stderr.getvalue()) == list(prompts)
        for secret in (str(tmp_path), "PRIVATE-AGENDA", "invoice", "lureproof", *pins.values()):
            assert secret.lower() not in stderr.getvalue().lower()

        after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        if error:
            assert after == before
            return
        raw = after.pop(destination)
        assert after == before
        if os.name == "posix":
            assert stat.S_IMODE(destination.lstat().st_mode) == 0o600
        ids = referrals if routed else sample
        events, latest = shadow.parse_analyst_labels(raw, allowed_case_ids=set(ids))
        assert receipt == {
            "sample": len(ids), "recorded": len(latest), "missing": len(ids) - len(latest),
            "labels_sha256": digest(raw),
        }
        return [(row["case_id"], row["label"]) for row in events]

    return SimpleNamespace(record=record, output=output, draw=draw, sample=sample,
                           pilot=bundle / "analyst-labels.jsonl", previous=tmp_path / "previous")


def test_all_and_only_processed_referrals_in_case_order(mixed):
    assert mixed.record("b\nf\nu\nb\n", ROUTED) == [
        (ROUTED[0], "benign"), (ROUTED[1], "fraud"),
        (ROUTED[2], "uncertain"), (ROUTED[3], "benign"),
    ]


def test_quit_then_resume_only_missing_in_order(mixed):
    assert mixed.record("s\nu\nq\nf\n", ROUTED[:3], destination=mixed.previous) == [
        (ROUTED[1], "uncertain"),
    ]
    raw = mixed.previous.read_bytes()
    rows = mixed.record("f\nb\nf\n", [ROUTED[0], *ROUTED[2:]], previous=mixed.previous,
                        expected_previous_sha256=digest(raw))
    assert mixed.output.read_bytes().startswith(raw)
    assert rows == [(ROUTED[1], "uncertain"), (ROUTED[0], "fraud"),
                    (ROUTED[2], "benign"), (ROUTED[3], "fraud")]


def test_interrupt_discards_partial_session(mixed):
    mixed.record("b\n", ROUTED[:2], interrupt=True, error=KeyboardInterrupt)


def test_immediate_quit_publishes_empty_log_with_all_missing(mixed):
    assert mixed.record("q\n", ROUTED[:1]) == []
    assert mixed.output.read_bytes() == b""


def test_empty_referral_queue_publishes_empty_private_log(tmp_path, monkeypatch):
    bundle, *_ = cohort(tmp_path)
    empty = _prepare(bundle, tmp_path, monkeypatch, [])
    assert empty.record() == []
    assert empty.output.read_bytes() == b""


@pytest.mark.parametrize("first_routed", [False, True])
def test_cannot_resume_other_queues_pinned_log(mixed, first_routed):
    ids = ROUTED if first_routed else mixed.sample
    mixed.record("b\n" * len(ids), ids, destination=mixed.previous, routed=first_routed)
    mixed.record(routed=not first_routed, previous=mixed.previous, error=REJECTED,
                 expected_previous_sha256=digest(mixed.previous.read_bytes()))


def test_reject_pinned_pilot_even_with_valid_routed_event(mixed):
    options = previous_log(mixed.pilot, json.dumps(event(ROUTED[0], "benign")).encode())
    mixed.record(error=REJECTED, **options)


def test_reject_wrong_previous_pin_before_display(mixed):
    mixed.record("b\nq\n", ROUTED[:2], destination=mixed.previous)
    mixed.record(previous=mixed.previous, expected_previous_sha256="0" * 64, error=ValueError)


def test_reject_new_output_inside_pilot_before_display(mixed):
    mixed.record(destination=mixed.pilot.with_name("routed.jsonl"), error=REJECTED)


@pytest.mark.parametrize("pin", ["expected_plan_sha256", "expected_draw_sha256"])
def test_verify_both_pins_before_display(mixed, pin):
    mixed.record(error=ValueError, **{pin: "0" * 64})


def test_replay_draw_even_though_referrals_are_not_sampled(mixed):
    raw = mixed.draw.read_bytes()
    (sampled,) = mixed.sample
    (other_low,) = {f"case-{i:016x}" for i in (1, 5)} - {sampled}
    forged = raw.replace(sampled.encode(), other_low.encode())
    mixed.draw.write_bytes(forged)
    mixed.record(error=ValueError, expected_draw_sha256=digest(forged))


def test_routed_flag_is_keyword_only_and_opt_in():
    flag = inspect.signature(unrouted.record).parameters["routed"]
    assert flag.kind is inspect.Parameter.KEYWORD_ONLY
    assert flag.default is False


@pytest.mark.parametrize("flag", [0, 1, None, "true"])
def test_routed_flag_requires_a_bool(mixed, flag):
    mixed.record(routed=flag, error=(ValueError, TypeError))
