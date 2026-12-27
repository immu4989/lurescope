"""Exercise the console entry point with synthetic paired v2 counts and no site packages."""

import hashlib
import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DETECTOR = "private-detector <A>"
ATTACK = "private-test & B"
BOOTSTRAP = """
import sys

allowed = sys.stdlib_module_names | {"lurescope"}

class OfflineOnly:
    def find_spec(self, fullname, path, target=None):
        if fullname in {
            "lurescope.app", "lurescope.models", "lurescope.service", "lurescope.portable_tfidf",
            "socket", "_socket", "urllib.request", "http.client",
        } or fullname.partition(".")[0] not in allowed:
            raise SystemExit("unexpected import: " + fullname)

def offline(event, args):
    if event.startswith("socket.") or event in {"urllib.Request", "subprocess.Popen", "os.system"}:
        raise SystemExit("unexpected external action: " + event)

sys.meta_path.insert(0, OfflineOnly())
sys.addaudithook(offline)
sys.path.append(sys.argv.pop(1))
from lurescope.cli import main
sys.exit(main())
"""


@pytest.fixture
def card():
    # The documented 3/4 clean catches, with one unknown raw outcome and a complete comparison.
    pair = {
        "raw": {
            "status": "inconclusive", "n_eligible": 3, "n_scored": 2, "n_abstained": 1,
            "n_evaded": 1, "coverage": 2 / 3, "evasion": None, "evasion_observed": 0.5,
            "evasion_lower": 1 / 3, "evasion_upper": 2 / 3,
        },
        "evasion_raw": None,
        "evasion_normalized": 0,
        "normalized": {
            "status": "complete", "n_eligible": 3, "n_scored": 3, "n_abstained": 0,
            "n_evaded": 0, "coverage": 1, "evasion": 0, "evasion_observed": 0,
            "evasion_lower": 0, "evasion_upper": 0,
        },
    }
    return {
        "measurement_version": "scorecard-outcomes-v2", "threshold": 0.5, "n_fraud": 4,
        "experiment": {"note": "private-metadata"},
        "detectors": {DETECTOR: {
            "n_caught": 3, "clean_abstain": 0, "clean_scored": 4, "clean_coverage": 1,
            "clean_recall": 0.75, "clean_recall_upper": 0.75, "attacks": {ATTACK: pair},
        }},
    }


def _report(tmp_path, card, *options):
    tmp_path.chmod(0o700)
    source = tmp_path / "private-input.json"
    raw = (json.dumps(card, indent=2) + "\n").encode()
    source.touch(mode=0o600, exist_ok=False)
    source.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", "-c", BOOTSTRAP, ROOT,
         "scorecard-report", source.name, "--out", "private-output.html",
         "--expected-sha256", pin, *options],
        cwd=tmp_path, env={"HOME": str(tmp_path), "TMPDIR": str(tmp_path)},
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10,
    )
    assert source.read_bytes() == raw
    return result, pin


@pytest.mark.parametrize("show_names", [False, True])
def test_paired_report_offline(tmp_path, card, show_names):
    options = ["--show-names"] if show_names else []
    result, pin = _report(tmp_path, card, *options)
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    assert {p.name for p in tmp_path.iterdir()} == {"private-input.json", "private-output.html"}
    report = tmp_path / "private-output.html"
    mode = report.lstat().st_mode
    assert stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o600
    html = report.read_bytes()
    receipt = {
        "schema": "lurescope-scorecard-report-v1",
        "source_sha256": pin,
        "html_sha256": hashlib.sha256(html).hexdigest(),
        "bytes": len(html),
        "show_names": show_names,
    }
    assert result.stdout == (json.dumps(receipt, separators=(",", ":")) + "\n").encode()
    page = html.decode("utf-8")
    assert "Clean recall: 75.0%" in page
    assert "33.3%–66.7%" in page and "Inconclusive" in page
    assert "Normalized" in page and ">0.0%<" in page
    for marker in ("private-metadata", "private-input", "private-output", str(tmp_path), pin):
        assert marker not in page
    if show_names:
        assert "private-detector &lt;A&gt;" in page and "private-test &amp; B" in page
        assert DETECTOR not in page and ATTACK not in page
    else:
        assert "Detector 1" in page and "Test 1" in page
        assert "private-" not in page


@pytest.mark.parametrize("defect", ["last-bound", "legacy"])
def test_invalid_pinned_card_publishes_nothing(tmp_path, card, defect):
    if defect == "last-bound":
        pair = card["detectors"][DETECTOR]["attacks"][ATTACK]
        pair["normalized"]["evasion_upper"] = 1 / 3
    else:
        del card["measurement_version"]
    result, _ = _report(tmp_path, card, "--show-names")
    assert result.returncode == 2, result.stderr
    assert not result.stdout
    assert result.stderr == (
        b"! Cannot create scorecard report. Check input, digest and permissions.\n"
    )
    assert list(tmp_path.iterdir()) == [tmp_path / "private-input.json"]
