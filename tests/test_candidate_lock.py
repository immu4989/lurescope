"""Offline lock checks; runnable directly with python -B -I -S."""

import os
import runpy
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
locked_producer = runpy.run_path(str(ROOT / "scripts/candidate_lock.py"))["locked_producer"]
SHA256 = "a1" * 32
FILENAME = "lurebench-1.20.3-py3-none-any.whl"
URL = f"https://files.pythonhosted.org/packages/aa/bb/{FILENAME}"
WHEEL = f'{{ url = "{URL}", hash = "sha256:{SHA256}", size = 100 }}'
RECORD = f"""[[package]]
name = "lurebench"
version = "1.20.3"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{WHEEL}]
"""


class CandidateLockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.lock = Path(directory.name) / "uv.lock"

    def reject(self, text):
        self.lock.write_text(text, encoding="utf-8")
        with self.assertRaises(ValueError):
            locked_producer(self.lock)

    def test_project_lock(self):
        path = ROOT / "uv.lock"
        with path.open("rb") as stream:
            packages = tomllib.load(stream)["package"]
        producer, = (p for p in packages if p["name"] == "lurebench")
        wheel, = producer["wheels"]
        self.assertEqual(locked_producer(path), {
            "version": producer["version"],
            "filename": wheel["url"].rsplit("/", 1)[1],
            "sha256": wheel["hash"].split(":")[1],
        })

    def test_byte_limit_is_inclusive_and_unrelated_packages_are_ignored(self):
        text = '[[package]]\nname = "other"\n' + RECORD + "#"
        raw = text.encode().ljust(4 * 1024 * 1024, b"x")
        self.lock.write_bytes(raw)
        self.assertEqual(locked_producer(self.lock), {
            "version": "1.20.3", "filename": FILENAME, "sha256": SHA256,
        })
        self.lock.write_bytes(raw + b"x")
        with self.assertRaises(ValueError):
            locked_producer(self.lock)

    def test_nonregular_or_missing_file(self):
        with self.assertRaises(ValueError):
            locked_producer(self.lock)
        with self.assertRaises(ValueError):
            locked_producer(self.lock.parent)
        self.lock.symlink_to(ROOT / "uv.lock")
        with self.assertRaises(ValueError):
            locked_producer(self.lock)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a FIFO")
    def test_reject_fifo_before_read(self):
        os.mkfifo(self.lock)
        with self.assertRaises(ValueError):
            locked_producer(self.lock)

    def test_malformed_or_ambiguous_lock(self):
        self.lock.write_bytes(RECORD.encode() + b"#\xff")
        with self.assertRaises(ValueError):
            locked_producer(self.lock)
        for text in (
            "", "[[package", "package = {}", "package = [1]", RECORD + 'name = "again"',
            RECORD.replace("lurebench", "other"), RECORD + RECORD,
            RECORD + RECORD.replace("1.20.3", "2.0.0"),
            RECORD + RECORD.replace("lurebench", "LureBench"),
            RECORD + '[[package]]\nname = "lurebench"\nsource = { editable = "." }',
        ):
            with self.subTest(text=text):
                self.reject(text)

    def test_version_and_registry(self):
        for version in ("1", "1.2", "1.02.3", "1.2.3rc1", "1.2.3+local", "١.2.3"):
            with self.subTest(version=version):
                self.reject(RECORD.replace("1.20.3", version))
        for source in ('editable = "."', 'registry = "https://other.invalid/simple"',
                       'registry = "https://pypi.org/simple", path = "."'):
            with self.subTest(source=source):
                self.reject(RECORD.replace('registry = "https://pypi.org/simple"', source))

    def test_only_one_wheel_with_lowercase_sha256(self):
        for wheels in ("[]", WHEEL, "[1]", "[{}]", f"[{WHEEL}, {WHEEL}]"):
            with self.subTest(wheels=wheels):
                self.reject(RECORD.replace(f"[{WHEEL}]", wheels))
        for digest in (SHA256, "md5:" + SHA256, "sha256:" + SHA256.upper(),
                       "sha256:" + "z" * 64, "sha256:" + SHA256[1:], "sha256:" + SHA256 + "0"):
            with self.subTest(digest=digest):
                self.reject(RECORD.replace("sha256:" + SHA256, digest))

    def test_only_canonical_pypi_wheel_url_and_filename(self):
        for url in (
            "file:///packages/" + FILENAME, URL.replace("https:", "http:"),
            URL.replace(".org", ".org.invalid"), URL.replace(".org", ".org@other.invalid"),
            URL.replace("/aa/", "/../"), URL.replace("/aa/", "/%2f/"), URL + "?download",
            URL + "#fragment", URL + "/", URL.replace("lurebench", "lurescope"),
            URL.replace("1.20.3", "1.20.4"), URL.replace("py3", "cp312"),
            URL.replace("any.whl", "any.zip"),
        ):
            with self.subTest(url=url):
                self.reject(RECORD.replace(URL, url))


if __name__ == "__main__":
    unittest.main()
