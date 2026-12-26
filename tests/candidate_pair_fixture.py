"""Synthetic reviewed checkouts, wheels and a shared, unimported target."""

import base64
import hashlib
from zipfile import ZipFile

CAPABILITIES = (
    "exact-binomial-tails", "calibration-preflights", "bound-policy-roundtrip",
    "strict-moderation-results", "repeated-trial-accounting", "repeated-trial-comparison-v2",
    "private-trial-handoff", "operational-trial-groups", "operational-trial-group-comparison",
    "reference-label-sensitivity", "conditional-reference-rates", "private-label-review",
    "private-trial-review", "finite-population-audit",
)


def _compatibility(probe):
    header = b"def check_compatibility():\n    import lurebench\n"
    if probe == "raises":
        return header + b"    raise ValueError('private-probe')\n"
    checks = [{"capability": name, "status": "supported"} for name in CAPABILITIES]
    if probe == "unsupported":
        checks[-1]["status"] = "missing"
    elif probe == "malformed":
        checks.pop()
    elif probe != "supported":
        raise ValueError("unknown probe fixture")
    report = {
        "profile": "lurescope-producer-capabilities-v5",
        "compatible": probe != "unsupported",
        "checks": checks,
    }
    return header + f"    return {report!r}\n".encode()


def _candidate(tmp_path, target, package, probe):
    root = tmp_path / f"private-{package}"
    wheel = tmp_path / f"{package}-1.2.3-py3-none-any.whl"
    info = f"{package}-1.2.3.dist-info"
    marker = tmp_path / f"{package}.executed"
    (root / package).mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{package}"\nversion = "1.2.3"\nrequires-python = ">=3.11"\n'
        f'[project.scripts]\n{package} = "{package}.main:main"\n',
        encoding="utf-8",
    )
    members = {
        f"{package}/__init__.py": (
            f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
        ).encode(),
        f"{package}/main.py": b"def main(): return 0  # private-0\n",
        f"{info}/METADATA": (
            f"Metadata-Version: 2.4\nName: {package}\nVersion: 1.2.3\nRequires-Python: >=3.11\n\n"
        ).encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": (
            f"[console_scripts]\n{package} = {package}.main:main\n"
        ).encode(),
    }
    if package == "lurescope":
        members["lurescope/compatibility.py"] = _compatibility(probe)

    rows = []
    record = f"{info}/RECORD"
    with ZipFile(wheel, "w") as archive:
        for name, raw in members.items():
            if name.endswith(".py"):
                (root / name).write_bytes(raw)
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            (target / name).write_bytes(raw)
            archive.writestr(name, raw)
            digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
            rows.append(f"{name},sha256={digest},{len(raw)}\n")
        archive.writestr(record, "".join(rows) + f"{record},,\n")
    (target / record).write_bytes(b"installer-rewritten\n")
    return root, wheel, hashlib.sha256(wheel.read_bytes()).hexdigest()


def pair(tmp_path, *, lock_matches=True, probe="supported"):
    target = tmp_path / "private-target"
    bench, producer, bench_pin = _candidate(tmp_path, target, "lurebench", probe)
    scope, consumer, scope_pin = _candidate(tmp_path, target, "lurescope", probe)
    locked = bench_pin if lock_matches else "0" * 64
    url = f"https://files.pythonhosted.org/packages/aa/bb/{producer.name}"
    (scope / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "lurebench"\nversion = "1.2.3"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'wheels = [\n    {{ url = "{url}", hash = "sha256:{locked}", '
        f'size = {producer.stat().st_size} }},\n]\n',
        encoding="utf-8",
    )
    return {
        "--bench-root": str(bench),
        "--scope-root": str(scope),
        "--bench-wheel": str(producer),
        "--scope-wheel": str(consumer),
        "--bench-sha256": bench_pin,
        "--scope-sha256": scope_pin,
        "--installed-root": str(target),
    }


def argv(options):
    return [arg for pair in options.items() for arg in pair]
