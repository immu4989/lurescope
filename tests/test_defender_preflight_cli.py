"""Read-only, stdlib-only Defender preflight on synthetic, untrusted CSV bytes."""

import hashlib
import json
import os
import re
import subprocess
import sys
from codecs import BOM_UTF8
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXPORT = "private-tenant.csv"
BOOTSTRAP = """
import os
import sys

root = sys.argv.pop(1)
source = sys.argv.pop(1)

class OfflineOnly:
    def find_spec(self, fullname, path, target=None):
        if fullname in {
            "lurescope.app", "lurescope.service", "lurescope.shadow", "lurescope.defender",
            "lurescope.models", "lurescope.portable_tfidf", "lurebench", "joblib", "sklearn",
            "numpy", "uvicorn", "fastapi", "pydantic", "cryptography", "requests", "httpx",
            "urllib.request", "http.client", "socket", "_socket",
        }:
            raise SystemExit("unexpected import: " + fullname)

def offline(event, args):
    if event == "open":
        path, _, flags = args
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise SystemExit("unexpected writable open")
        # The bounded reader also wraps its already-open descriptor with os.fdopen.
        if not isinstance(path, int) and not os.fsdecode(path).endswith((".py", ".pyc")):
            if os.path.abspath(path) != source:
                raise SystemExit("unexpected data read")
    if event.startswith("socket.") or event in {
        "urllib.Request", "subprocess.Popen", "os.system", "os.mkdir", "os.rmdir",
        "os.remove", "os.rename", "os.chmod", "os.link", "os.symlink", "os.truncate",
    }:
        raise SystemExit("unexpected action: " + event)

sys.meta_path.insert(0, OfflineOnly())
sys.addaudithook(offline)
sys.path.append(root)
from lurescope.cli import main
sys.exit(main())
"""


def _cli(tmp_path, *args, status=0, command="preflight"):
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    result = subprocess.run(
        [sys.executable, "-B", "-I", "-S", "-c", BOOTSTRAP, ROOT, tmp_path / EXPORT,
         "defender", command, *args],
        cwd=tmp_path, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15,
        env={key: os.environ[key] for key in ("SYSTEMROOT", "WINDIR") if key in os.environ},
    )
    assert result.returncode == status, result.stderr
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before
    for marker in ("private-", "Traceback", str(tmp_path), str(ROOT), "https://", "@"):
        assert marker not in result.stdout + result.stderr
    if status == 2:
        assert not result.stdout and result.stderr.strip()
        assert not re.search(r"[0-9a-fA-F]{32}", result.stderr)
        return result.stderr
    assert not result.stderr
    return result.stdout


def _unique_keys(pairs):
    result = dict(pairs)
    assert len(result) == len(pairs)
    return result


def _check_report(tmp_path, raw, **counts):
    path = tmp_path / EXPORT
    path.write_bytes(raw)
    expected = {
        "schema": "lurescope-defender-preflight-v1",
        "unit": "event_rows_not_messages",
        "source_csv_sha256": hashlib.sha256(raw).hexdigest(),
        **counts,
    }
    report = json.loads(_cli(tmp_path, path), object_pairs_hook=_unique_keys)
    # Unlike dict equality this also distinguishes booleans, integers and floats.
    assert json.dumps(report, sort_keys=True) == json.dumps(expected, sort_keys=True)


def test_preflight_binds_exact_bytes_and_counts_event_rows_not_messages(tmp_path):
    raw = BOM_UTF8 + (
        b"NetworkMessageId,ThreatTypes,OriginalThreatTypes,DeliveryAction,DeliveryLocation,"
        b"LatestDeliveryAction,LatestDeliveryLocation,UserLevelAction,Subject\r\n"
        b'private-id,,None,Delivered,Inbox,Blocked,Quarantine,,"private-subject,\r\n'
        b'https://private-link.invalid/"\r\n'
        b"private-id,,None,Delivered, JuNk ,,,,\r\n"
        b"private-id,,No  Threats Found,Delivered,Inbox/Folder,,Junk,,\r\n"
        b"private-id,,Unknown,Junked,Inbox,,,,\r\n"
        b"private-id,,None,Delivered,Inbox,,Junk Folder,Move to Junk,\r\n"
        b"private-id,,None,Delivered,On-premises/external,,,Deleted,\r\n"
        b"private-id,private-threat,,Delivered,Inbox,Blocked,Junk,,\r\n"
        b"private-id,,private-original,Delivered,Inbox,,,,\r\n"
    )
    _check_report(
        tmp_path, raw, rows=8, attention_v1=5, latest_dependent=1, junk_extra=2,
        original_fields_present=True,
        original_comparison={
            "both": 1, "original_only": 2, "v1_only": 3, "neither": 1, "unknown": 1,
        },
    )


LATEST_ONLY = (
    b"InternetMessageId,ThreatTypes,LatestDeliveryAction,LatestDeliveryLocation\n"
    b"<private-id@example.invalid>,,Blocked,Inbox\n"
    b"<private-id@example.invalid>,,Delivered,Junk Folder\n"
)


def test_preflight_without_original_fields_keeps_all_rows_unknown(tmp_path):
    _check_report(
        tmp_path, LATEST_ONLY, rows=2, attention_v1=2, latest_dependent=2, junk_extra=0,
        original_fields_present=False,
        original_comparison={
            "both": 0, "original_only": 0, "v1_only": 0, "neither": 0, "unknown": 2,
        },
    )


@pytest.mark.parametrize("args", [
    (), ("",), (EXPORT, "private-extra"), (EXPORT, "--private-option"),
    (EXPORT, "--out", "private-output"), (EXPORT, "--expected-csv-sha256", "a" * 64),
    (EXPORT, "--expected-csv-sha256=private-pin"), (EXPORT, "--hel"),
])
def test_preflight_argument_errors_are_private(tmp_path, args):
    (tmp_path / EXPORT).write_bytes(LATEST_ONLY)
    _cli(tmp_path, *args, status=2)


def test_preflight_rejects_missing_linked_and_malformed_sources_privately(tmp_path):
    path = tmp_path / EXPORT
    error = _cli(tmp_path, path, status=2)
    for tail in (b"private-truncated", b'private-id,,,"private-unterminated', b"private-\xff"):
        path.write_bytes(LATEST_ONLY + tail)
        assert _cli(tmp_path, path, status=2) == error
    path.write_bytes(LATEST_ONLY)
    link = tmp_path / "private-link.csv"
    link.symlink_to(path)
    assert _cli(tmp_path, link, status=2) == error


def test_preflight_help_without_input_or_site_packages(tmp_path):
    help_text = " ".join(_cli(tmp_path, "--help").split())
    assert "CSV" in help_text and "JSON" in help_text
    assert "lurescope defender preflight" in help_text
    assert "FILE" in help_text and "event rows" in help_text
    assert "SHA-256" in help_text and "private" in help_text


def test_import_help_explains_the_pin_without_loading_the_detector(tmp_path):
    usage = " ".join(_cli(tmp_path, "--help", command="import").split())
    assert "--expected-csv-sha256" in usage
    assert "64 lowercase hex characters" in usage
