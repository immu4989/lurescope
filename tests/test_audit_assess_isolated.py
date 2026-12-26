"""Assess a pre-draw registration in a fresh, read-only, stdlib-only process."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from test_audit_family import _plan

from lurescope import audit_family

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = """
import os
import sys

class NoProducer:
    def find_spec(self, fullname, path, target=None):
        if fullname in ("lurebench", "lurescope.shadow"):
            raise SystemExit("unexpected import: " + fullname)

def read_only(event, args):
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        raise SystemExit("unexpected writable open")
    if event in ("os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod"):
        raise SystemExit("unexpected mutation: " + event)

sys.meta_path.insert(0, NoProducer())
sys.addaudithook(read_only)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""


def test_assess_standalone_from_registration_only(tmp_path):
    # Build real plans from synthetic cohorts in the parent. No draws or reports.
    plans = [_plan(tmp_path, 2, 9, 5, 9501), _plan(tmp_path, 1, 8, 4, 9501)]
    cwd = tmp_path / "assessor"
    cwd.mkdir(mode=0o700)
    assert not cwd.resolve().is_relative_to(ROOT)
    family = cwd / "family.json"
    audit_family.register(plans, family, confidence_bps=9001)
    raw = family.read_bytes()
    pin = hashlib.sha256(raw).hexdigest()

    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT, "audit-family", "assess",
         "--family", family.name, "--expected-family-sha256", pin,
         "--site", "7", "1", "--site", "5", "0", "--max-total", "7"],
        cwd=cwd, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert list(cwd.iterdir()) == [family]
    assert family.read_bytes() == raw

    # Site alpha is 499/10000. Count qualifying samples at K = U and U + 1:
    # at most one event in 5 of 9: (1 + 4*5)/126 for K=4, 5/126 for K=5;
    # zero events in 4 of 8: 5/70 for K=3, 1/70 for K=4.
    assert json.loads(result.stdout) == {
        "schema": "lurescope-unrouted-assessment-v1",
        "family_sha256": pin,
        "budget": {
            "sites": 2, "confidence_bps": 9001, "site_confidence_bps": 9501,
            "coverage_floor_bps": 9002, "unused_alpha_bps": 1,
        },
        "max_total": 7,
        "within_capacity": True, "within_target": True, "ready": True,
        "reviews": 9, "projected_upper_total": 7,
        "sites": [
            {"population": 9, "capacity": 7, "reserve": 1, "sample": 5, "upper_total": 4},
            {"population": 8, "capacity": 5, "reserve": 0, "sample": 4, "upper_total": 3},
        ],
        "optimality_verified": False, "sources_verified": False,
    }
