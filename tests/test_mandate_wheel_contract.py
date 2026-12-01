import importlib.util
from pathlib import Path
from zipfile import ZipFile

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts/check_mandate_wheel.py"
SPEC = importlib.util.spec_from_file_location("mandate_wheel_contract", SCRIPT)
contract = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(contract)


@pytest.fixture(params=["lurebench", "lurescope"])
def source_and_members(tmp_path, request):
    package = request.param
    root = tmp_path / "source"
    source = {
        f"{package}/mandate.py": b"# code\n",
        "spec/luremandate-plan-v1.schema.json": b'{"schema":true}\n',
        "conformance/luremandate-v1/verification.json": b'{"evidence":true}\n',
        "spec/decision-policy-v3.schema.json": b'{"binding":true}\n',
    }
    members = {}
    for relative, payload in source.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        if relative.startswith(package + "/"):
            destination = relative
        elif package == "lurebench":
            destination = (
                f"lurebench/{relative}"
                if relative.startswith("spec/")
                else relative.replace("conformance/", "lurebench/conformance_data/", 1)
            )
        else:
            destination = f"lurescope-0.0.0.data/data/share/lurescope/{relative}"
        members[destination] = payload
    return package, root, members


def wheel_at(path, members):
    with ZipFile(path, "w") as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return path


def test_exact_code_schema_and_corpus_are_required(tmp_path, source_and_members):
    package, root, members = source_and_members
    wheel = wheel_at(tmp_path / "package.whl", members)
    assert contract.verify(wheel, root, package) == 4


@pytest.mark.parametrize("source_and_members", ["lurescope"], indirect=True)
@pytest.mark.parametrize("name", ["label-comparison-v1", "label-review-queue-v1"])
def test_review_schemas_must_ship_exactly(tmp_path, source_and_members, name):
    package, root, members = source_and_members
    source = root / f"spec/{name}.schema.json"
    source.write_bytes(b'{"new":true}')
    member = f"lurescope-0.0.0.data/data/share/lurescope/spec/{name}.schema.json"
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", members), root, package)
    members[member] = b'{}'
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", members), root, package)
    members[member] = source.read_bytes()
    assert contract.verify(wheel_at(tmp_path / "good.whl", members), root, package) == 5


def test_nested_python_modules_must_ship_exactly(tmp_path, source_and_members):
    package, root, members = source_and_members
    relative = f"{package}/detectors/nested.py"
    source = root / relative
    source.parent.mkdir()
    source.write_bytes(b"# nested detector\n")
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", members), root, package)
    members[relative] = b"# old nested detector\n"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", members), root, package)
    members[relative] = source.read_bytes()
    assert contract.verify(wheel_at(tmp_path / "complete.whl", members), root, package) == 5


@pytest.mark.parametrize("kind", ["code", "schema", "corpus", "binding"])
def test_missing_artifact_is_rejected(tmp_path, source_and_members, kind):
    package, root, members = source_and_members
    index = {"code": 0, "schema": 1, "corpus": 2, "binding": 3}[kind]
    del members[list(members)[index]]
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "package.whl", members), root, package)


def test_stale_bytes_are_rejected(tmp_path, source_and_members):
    package, root, members = source_and_members
    members[next(iter(members))] += b"# stale"
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "package.whl", members), root, package)


def test_duplicate_zip_entries_are_rejected(tmp_path, source_and_members):
    package, root, members = source_and_members
    wheel = wheel_at(tmp_path / "package.whl", members)
    name = next(iter(members))
    with ZipFile(wheel, "a") as archive, pytest.warns(UserWarning, match="Duplicate"):
        archive.writestr(name, members[name])
    with pytest.raises(ValueError, match="duplicate"):
        contract.verify(wheel, root, package)


def test_cli_reports_corrupt_archive_without_traceback(tmp_path, capsys):
    wheel = tmp_path / "broken.whl"
    wheel.write_bytes(b"not a zip")
    with pytest.raises(SystemExit) as raised:
        contract.main([str(wheel), "--package", "lurescope"])
    assert raised.value.code == 1
    assert "wheel authority contract failed" in capsys.readouterr().err


def test_browser_asset_bytes_are_checked_when_present_in_source(tmp_path):
    root = tmp_path / "source"
    static = root / "lurescope/static"
    static.mkdir(parents=True)
    (static / "model.json").write_bytes(b'{"synthetic":true}')
    schema = root / "spec/decision-policy-v3.schema.json"
    schema.parent.mkdir()
    schema.write_bytes(b'{"binding":true}')
    base_members = {
        "lurescope-0.0.0.data/data/share/lurescope/spec/decision-policy-v3.schema.json":
            schema.read_bytes(),
    }
    with pytest.raises(ValueError, match="missing"):
        contract.verify(wheel_at(tmp_path / "missing.whl", {}), root, "lurescope")
    with pytest.raises(ValueError, match="stale"):
        contract.verify(wheel_at(tmp_path / "stale.whl", {
            **base_members, "lurescope/static/model.json": b"{}",
        }),
                        root, "lurescope")
    assert contract.verify(wheel_at(tmp_path / "valid.whl", {
        "lurescope/static/model.json": b'{"synthetic":true}',
        **base_members,
    }), root, "lurescope") == 2


@pytest.mark.parametrize('relative', ['data/sample_lures.jsonl', 'data/pilot/sample.eml'])
def test_reproduction_and_pilot_data_must_ship_exactly(tmp_path, relative):
    root = tmp_path / 'source'
    source = root / 'lurescope' / relative
    source.parent.mkdir(parents=True)
    source.write_bytes(b'synthetic public fixture\n')
    schema = root / 'spec/decision-policy-v3.schema.json'
    schema.parent.mkdir()
    schema.write_bytes(b'{}')
    members = {
        'lurescope-0.0.0.data/data/share/lurescope/spec/decision-policy-v3.schema.json': b'{}',
    }
    with pytest.raises(ValueError, match='missing'):
        contract.verify(wheel_at(tmp_path / 'missing.whl', members), root, 'lurescope')
    members['lurescope/' + relative] = b'changed'
    with pytest.raises(ValueError, match='stale'):
        contract.verify(wheel_at(tmp_path / 'stale.whl', members), root, 'lurescope')
    members['lurescope/' + relative] = source.read_bytes()
    assert contract.verify(wheel_at(tmp_path / 'valid.whl', members), root, 'lurescope') == 2
