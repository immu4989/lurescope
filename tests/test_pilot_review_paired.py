"""A second offline reviewer has only the private review and an independent pin."""

import json
import os
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from scripts.run_replication_demo import _call, _run


@pytest.mark.skipif(os.name != "posix", reason="private POSIX file profile")
def test_replay_actual_five_slot_return_after_relocation(tmp_path):
    pytest.importorskip("lurebench.pilot_review")
    from lurebench.cli import main

    recipient = tmp_path.resolve() / "recipient"
    recipient.mkdir(mode=0o700)
    moved = recipient / "renamed.json"
    with TemporaryDirectory(dir=tmp_path.resolve()) as temporary:
        root = Path(temporary)
        _run(root, addendum=True)

        def pin(name):
            return sha256((root / name).read_bytes()).hexdigest()

        export = root / "review.json"
        expected = (root / "addendum.json").read_bytes()
        args = ["pilot-replication", str(root / "plan.json"), "--expected-sha256", pin("plan.json"),
                "--verify", str(root / "addendum.json"), "--review-out", str(export)]
        for slot in (4, 2, 3, 1):
            name = f"attempt-{slot}.json"
            args.extend(["--attempt", str(root / name), pin(name)])
        for flag, name in (("--cutoff", "summary.json"), ("--supplement", "late.json"),
                           ("--supplement", "timed.json")):
            args.extend([flag, str(root / name), pin(name)])
        assert _call(main, args) == expected
        approved = pin("review.json")
        export.rename(moved)

    assert not root.exists() and list(recipient.iterdir()) == [moved]
    before = moved.stat()
    command = ["pilot-review", str(moved), "--expected-sha256"]
    _call(main, [*command, "0" * 64], reject=True)
    replay = _call(main, [*command, approved])
    assert moved.stat().st_mtime_ns == before.st_mtime_ns
    assert replay == expected
    report = json.loads(replay)
    assert report["cutoff"]["possible_within_target"] == {"low": 1, "high": 3}
    assert report["supplemented"]["possible_within_target"] == {"low": 1, "high": 1}
    assert report["supplemented"]["outcomes"]["setup_failed"] == 1
