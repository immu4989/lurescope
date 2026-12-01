"""Finite display-admission parity, not a full browser proof verifier."""

import json
import math
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from lurescope.email_risk import validate_email_risk_claim
from lurescope.proof import create_email_proof, verify_proof

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(
    NODE is None, reason="Node required for browser admission comparison",
)


def _browser(statements):
    result = subprocess.run(
        [NODE, "-e", """
const fs = require('node:fs');
const explorer = require(process.argv[1]);
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(input.map(value => {
  try {
    const s = explorer.summarizeArtifact(value);
    return {accepted: true, tone: s.tone, status: s.status,
      authenticated: s.signature.authenticated};
  } catch (error) { return {accepted: false}; }
})));
""", str(ROOT / "lurescope/static/evidence-explorer.js")],
        input=json.dumps(statements), text=True, capture_output=True, check=True, timeout=15,
    )
    return json.loads(result.stdout)


def test_finite_browser_risk_lower_bounds_match_python():
    base = create_email_proof(b"Subject: Notes\n\nRoutine notes.", detector_name="heuristic-v0")
    statements, expected = [], []
    for threshold in (0., math.ulp(0.), .1, .5, 1.):
        for probability in (0., math.ulp(0.), .1, math.nextafter(.3, 0), .3,
                            math.nextafter(.3, 1), .5, .9, 1.):
            for codes in ([], ["future_cue"], ["executable_attachment"], ["😀" * 100]):
                for risk in ("low", "review", "high"):
                    statement = deepcopy(base)
                    flagged = probability >= threshold
                    statement["predicate"]["assessment"].update(
                        fraud_probability=probability, threshold=threshold, risk_tier=risk,
                        label="fraud" if flagged else "benign", evidence_codes=codes,
                    )
                    # Only display claims are varied; per-attack replay is NOT under test.
                    statement["predicate"]["resilience"].update(
                        clean_flagged=flagged, eligible_attack_count=4 if flagged else 0,
                        evasion_count=0, defense_recovery_count=0,
                    )
                    try:
                        validate_email_risk_claim(risk, probability, threshold, codes)
                        expected.append(True)
                    except ValueError:
                        expected.append(False)
                    statements.append(statement)
    observed = _browser(statements)
    assert len(observed) == 540
    assert [item["accepted"] for item in observed] == expected
    for item in observed:
        if item["accepted"]:
            assert item["tone"] == "neutral" and not item["authenticated"]
            assert item["status"].endswith("risk · unverified")


def test_actual_proofs_keep_browser_claims_separate_from_cli_validation():
    statements = [create_email_proof(raw, detector_name="heuristic-v0", threshold=threshold)
                  for raw, threshold in (
                      (b"Subject: Notes\n\nRoutine notes.", .5),
                      (b"Subject: Notes\nAuthentication-Results: mx.example; spf/2=fail\n"
                       b"\nNotes.", .5),
                      (b"Subject: Notes\n\nRoutine notes.", 0.),
                  )]
    assert all(verify_proof(item)["valid"] for item in statements)
    observed = _browser(statements)
    assert all(item["accepted"] and not item["authenticated"] for item in observed)
    statements[1]["predicate"]["assessment"]["risk_tier"] = "low"
    assert not verify_proof(statements[1])["valid"]
    assert _browser([statements[1]]) == [{"accepted": False}]
