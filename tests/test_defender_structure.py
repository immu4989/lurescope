"""Offline checks for Defender import timestamps and bound JSONL record boundaries."""

import pytest
from test_defender_strict import _lines, _rebind, _update_import
from test_defender_strict import bundle as bundle
from test_defender_strict import cases as cases
from test_defender_strict import source as source

from lurescope.defender import load_defender_cases, load_defender_import


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-09-05 15:00:00Z",
        "2026-09-05X15:00:00Z",
        "20260905T15:00:00Z",
        "2026-W36-6T15:00:00Z",
        "2026-09-05T150000Z",
        "2026-09-05T15:00Z",
        "2026-09-05T15:00:00,123Z",
        "2026-09-05T15:00:00+0530",
        "2026-09-05T15:00:00+05:30:30",
        "2026-09-05T15:00:00+05:60",
        "2026-09-05T15:00:00-00:60",
        "2026-09-05T15:00:00+24:00",
        "2026-09-05T15:00:00-24:00",
    ],
)
def test_import_rejects_noncanonical_timestamp(bundle, stamp):
    _update_import(bundle, generated_at=stamp)
    with pytest.raises(ValueError, match="timestamp"):
        load_defender_import(bundle)


@pytest.mark.parametrize(
    "stamp",
    ["2026-09-05T15:00:00Z", "2026-09-05T20:30:00+05:30", "2026-09-05T11:00:00.123456-04:00"],
)
def test_import_preserves_valid_timestamp(bundle, stamp):
    _update_import(bundle, generated_at=stamp)
    assert load_defender_import(bundle)["generated_at"] == stamp


@pytest.mark.parametrize("position", ["start", "middle", "end"])
@pytest.mark.parametrize("blank", [b"\n", b" \t\n", b"\r\n", b" \t\r\n"])
def test_cases_reject_blank_record(bundle, cases, position, blank):
    lines = _lines(*cases).splitlines(keepends=True)
    index = {"start": 0, "middle": len(lines) // 2, "end": len(lines)}[position]
    lines.insert(index, blank)
    record = _rebind(bundle, b"".join(lines))
    with pytest.raises(ValueError, match="blank"):
        load_defender_cases(bundle, record)


def test_cases_reject_unterminated_whitespace_record(bundle, cases):
    record = _rebind(bundle, _lines(*cases) + b" \t")
    with pytest.raises(ValueError, match="blank"):
        load_defender_cases(bundle, record)


@pytest.mark.parametrize("separator", [b"\n", b"\r\n"])
@pytest.mark.parametrize("final_newline", [True, False])
def test_cases_accept_supported_line_endings(bundle, cases, separator, final_newline):
    payload = separator.join(_lines(*cases).splitlines())
    if final_newline:
        payload += separator
    record = _rebind(bundle, payload)
    assert load_defender_cases(bundle, record) == cases
