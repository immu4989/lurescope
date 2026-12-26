"""Reject drift after parsing, while the Defender result is being computed."""

import pytest
from test_defender_impact import LABELS, _pins
from test_defender_impact import pilot as pilot
from test_defender_impact import source_pilot as source_pilot

from lurescope import defender, defender_impact


def _change_labels_after(monkeypatch, bundle, module, name, *, call=1):
    original = getattr(module, name)
    calls = 0

    def compute(*args, **kwargs):
        nonlocal calls
        result = original(*args, **kwargs)
        calls += 1
        if calls == call:
            with (bundle / LABELS).open("ab") as log:
                log.write(b" ")
        return result

    monkeypatch.setattr(module, name, compute)


def test_impact_rejects_label_change_during_projection(pilot, monkeypatch):
    bundle, _ = pilot
    pins = _pins(bundle)
    _change_labels_after(monkeypatch, bundle, defender_impact, "project")
    with pytest.raises(ValueError, match="changed during processing"):
        defender_impact.build_impact(bundle, **pins)
    assert (bundle / LABELS).read_bytes() == b" "


def test_report_rejects_label_change_during_paired_performance(pilot, monkeypatch):
    bundle, _ = pilot
    # The native metrics are computed first; change the log during the final pair.
    _change_labels_after(monkeypatch, bundle, defender, "_performance", call=2)
    with pytest.raises(ValueError, match="changed during processing"):
        defender.build_defender_report(bundle)
    assert (bundle / LABELS).read_bytes() == b" "
