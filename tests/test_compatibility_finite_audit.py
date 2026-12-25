"""Exercise the report-entry guard with synthetic counts and faulty producers."""

from types import SimpleNamespace

import pytest

from lurescope import compatibility

APIS = ("upper_total", "minimum_clean_sample", "audit_bound")


@pytest.fixture
def producer():
    module = pytest.importorskip("lurebench.finite_audit")
    # Mutate one public surface without also changing the producer's internal calls.
    return SimpleNamespace(**{name: getattr(module, name) for name in APIS})


@pytest.mark.parametrize("missing", APIS)
def test_audit_checks_all_symbols_before_calling_any(missing):
    module = SimpleNamespace(**{name: pytest.fail for name in APIS if name != missing})
    with pytest.raises(compatibility._MissingCapability):
        compatibility.require_finite_audit(module)
    setattr(module, missing, None)
    with pytest.raises(compatibility._MissingCapability):
        compatibility.require_finite_audit(module)


def test_audit_failure_blocks_v4_success_without_disclosing_errors(monkeypatch):
    def broken(*args):
        raise RuntimeError("private producer error")

    name, path, probe = compatibility._PROBES[-1]
    assert (name, path, probe) == (
        "finite-population-audit", "lurebench.finite_audit", compatibility.require_finite_audit,
    )
    module = SimpleNamespace(**dict.fromkeys(APIS, broken))
    monkeypatch.setattr(compatibility.importlib, "import_module", lambda path: module)
    earlier = tuple((n, p, lambda module: None) for n, p, _ in compatibility._PROBES[:-1])
    monkeypatch.setattr(compatibility, "_PROBES", (*earlier, (name, path, probe)))
    report = compatibility.check_compatibility()
    assert not report["compatible"]
    assert report["checks"][-1] == {"capability": name, "status": "failed"}
    assert "private producer error" not in str(report)


def test_paired_audit_passes(producer):
    compatibility.require_finite_audit(producer)


class IntSubclass(int):
    pass


@pytest.mark.parametrize("name", APIS)
@pytest.mark.parametrize("coercion", [bool, float, IntSubclass])
def test_audit_rejects_non_integer_results_even_when_equal(producer, name, coercion):
    original = getattr(producer, name)

    def changed(*args):
        value = original(*args)
        if name == "audit_bound":
            value["confirmed"] = coercion(value["confirmed"])
            return value
        return coercion(value) if value in (0, 1) else value

    setattr(producer, name, changed)
    with pytest.raises(ValueError, match="finite reference"):
        compatibility.require_finite_audit(producer)


@pytest.mark.parametrize("name", APIS)
@pytest.mark.parametrize("accepts", [
    pytest.param(lambda x: type(x) is bool, id="bool"),
    pytest.param(lambda x: type(x) is float, id="float"),
    pytest.param(lambda x: type(x) is str, id="string"),
    pytest.param(lambda x: isinstance(x, int) and type(x) not in (int, bool), id="int-subclass"),
])
def test_audit_rejects_permissive_argument_types(producer, name, accepts):
    original = getattr(producer, name)

    def changed(*args):
        if any(accepts(arg) for arg in args):
            return None
        return original(*args)

    setattr(producer, name, changed)
    with pytest.raises(ValueError, match="accepted"):
        compatibility.require_finite_audit(producer)


@pytest.mark.parametrize("name,args,wrong", [
    ("upper_total", (6, 3, 0), 3),             # retained exact 1/20 tie
    ("upper_total", (6, 3, 0, 9501), 2),       # rounded confidence
    ("upper_total", (6, 3, 1, 8000), 4),       # retained nonzero tie
    ("upper_total", (10, 5, 1), 6),            # with-replacement binomial bound
    ("upper_total", (6, 6, 3), 0),             # remaining rather than total events
    ("minimum_clean_sample", (6, 2), 4),       # sufficient but not minimal
    ("minimum_clean_sample", (6, 2, 9501), 3),  # insufficient at higher confidence
    ("minimum_clean_sample", (6, 0, 1), 0),    # empty sample
])
def test_wrong_integer_bounds_or_plans_fail(producer, name, args, wrong):
    original = getattr(producer, name)
    setattr(producer, name, lambda *values: wrong if values == args else original(*values))
    with pytest.raises(ValueError, match="finite reference"):
        compatibility.require_finite_audit(producer)


@pytest.mark.parametrize("mutation", ["unresolved", "cleared", "fraction", "extra", "schema"])
def test_audit_requires_exact_accounting(producer, mutation):
    original = producer.audit_bound

    def changed(*args):
        result = original(*args)
        if mutation == "unresolved":
            return original(*args[:3], 0, *args[4:])
        if mutation == "cleared":
            result["cleared"] += result["unresolved"]
        if mutation == "fraction":
            result["upper_fraction"]["denominator"] = result["sample"]
        if mutation == "extra":
            result["private"] = True
        if mutation == "schema":
            result.pop("schema")
        return result

    producer.audit_bound = changed
    with pytest.raises(ValueError, match="finite reference"):
        compatibility.require_finite_audit(producer)


def test_individually_valid_counts_cannot_overfill_sample(producer):
    original = producer.audit_bound

    def changed(population, sample, confirmed, unresolved, *confidence):
        args = (population, sample, confirmed, unresolved, *confidence)
        if all(type(arg) is int for arg in args) and max(confirmed, unresolved) <= sample:
            if confirmed + unresolved > sample:
                return {}
        return original(*args)

    producer.audit_bound = changed
    with pytest.raises(ValueError, match="accepted"):
        compatibility.require_finite_audit(producer)
