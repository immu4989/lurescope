"""Source-archive browser contract rejects omission, drift and nonregular members."""

import importlib.util
import io
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "browser_sdist", ROOT / "scripts/check_browser_sdist.py"
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


@pytest.mark.parametrize("kind", ["valid", "missing", "stale", "symlink", "duplicate"])
def test_browser_source_archive_contract(tmp_path, monkeypatch, kind):
    monkeypatch.setattr(checker, "REQUIRED", ("asset.js",))
    (tmp_path / "asset.js").write_bytes(b"reviewed")
    archive_path = tmp_path / "source.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        member = tarfile.TarInfo("package/other.js" if kind == "missing" else "package/asset.js")
        payload = b"modified" if kind == "stale" else b"reviewed"
        member.size = len(payload)
        if kind == "symlink":
            member.type, member.linkname, member.size = tarfile.SYMTYPE, "/outside", 0
        archive.addfile(member, io.BytesIO(payload))
        if kind == "duplicate":
            archive.addfile(member, io.BytesIO(payload))
    if kind == "valid":
        checker.verify(archive_path, tmp_path)
    else:
        with pytest.raises((ValueError, KeyError)):
            checker.verify(archive_path, tmp_path)


@pytest.mark.parametrize("browser_input", [
    "lurescope/static/response.html",
    "lurescope/static/referrals.html",
    "tests/referral_core.test.cjs",
    "tests/referral_ui.test.cjs",
    "tests/test_referral_worksheet_parity.py",
    "tests/test_referral_worksheet_privacy.py",
    "lurescope/static/review.html",
    "tests/review_core.test.cjs",
    "tests/review_ui.test.cjs",
    "tests/test_review_worksheet_parity.py",
    "tests/test_review_worksheet_privacy.py",
    "lurescope/static/label-evidence.js",
    "tests/label_evidence.test.cjs",
    "tests/test_browser_label_evidence.py",
    "tests/fixtures/label-sensitivity.json",
    "tests/fixtures/label-rates.json",
    "tests/workbench_fixture.cjs",
    "tests/workbench_messages.test.cjs",
    "tests/workbench_mail.test.cjs",
    "tests/workbench_local.test.cjs",
    "tests/workbench_clear.test.cjs",
])
@pytest.mark.parametrize("kind", ["valid", "missing", "stale"])
def test_browser_source_archive_requires_exact_input(tmp_path, kind, browser_input):
    assert checker.REQUIRED.count(browser_input) == 1
    archive_path = tmp_path / "source.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        for relative in checker.REQUIRED:
            source = tmp_path / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            payload = b"reviewed"
            source.write_bytes(payload)
            if relative == browser_input:
                if kind == "missing":
                    continue
                if kind == "stale":
                    payload = b"modified"
            member = tarfile.TarInfo(f"package/{relative}")
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    if kind == "valid":
        checker.verify(archive_path, tmp_path)
    else:
        with pytest.raises((ValueError, KeyError), match=browser_input):
            checker.verify(archive_path, tmp_path)
