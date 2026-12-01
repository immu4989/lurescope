"""Representation-level admission is separate from semantic evidence validation."""

import pytest

from lurescope import json_limits


@pytest.mark.parametrize("payload", [
    b'{"secret-key": 1, "secret-key": 2}',
    b'{"outer": {"x": 1, "x": 1}}',
    b'{"a": 1, "\\u0061": 2}',
    b'{"x": NaN}', b'{"x": Infinity}', b'{"x": -Infinity}',
    b'{"x": 1e999}', b'{"x": -1e999}',
    b'{"x": "\\ud800"}', b'{"x": "\\udfff"}', b'{"\\ud800": 1}',
    b'{"x": "\xff"}', b'\xef\xbb\xbf{}', b'{"x": "\x00"}',
    b'{', b'{}{}', b'\v', b'\xc2\xa0',
    b'[' * 129 + b'0' + b']' * 129,
    b'1' * 4097,
])
def test_strict_json_rejects_invalid_representation_without_content(payload):
    with pytest.raises(ValueError) as error:
        json_limits.strict_json_loads(payload)
    assert "secret-key" not in str(error.value)


@pytest.mark.parametrize("payload,expected", [
    (b'{"x": "\\ud83d\\ude00"}', {"x": "😀"}),
    ('{"x": "é\u2028text"}', {"x": "é\u2028text"}),
    (b'{"x": [-0.0, 0, true, null, 1e-300]}', {"x": [-0.0, 0, True, None, 1e-300]}),
    (b' \t\r\n{"x": 1}\n', {"x": 1}),
])
def test_strict_json_preserves_valid_scalars(payload, expected):
    assert json_limits.strict_json_loads(payload) == expected


def test_preflight_happens_before_json_decoder_allocation(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("decoder must not run")

    monkeypatch.setattr(json_limits.json, "loads", forbidden)
    with pytest.raises(ValueError, match="nesting"):
        json_limits.strict_json_loads("[" * 129 + "0" + "]" * 129)
    with pytest.raises(ValueError, match="node count"):
        json_limits.strict_json_loads("[" + "0," * 1_000_000 + "0]")


def test_maximum_depth_is_supported():
    value = json_limits.strict_json_loads("[" * 128 + "0" + "]" * 128)
    for _ in range(128):
        value = value[0]
    assert value == 0
