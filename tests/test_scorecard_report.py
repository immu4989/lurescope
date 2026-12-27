"""Offline checks of the public HTML renderer using only synthetic observations."""

import json
import re
from html import escape
from html.parser import HTMLParser
from xml.etree.ElementTree import TreeBuilder

import pytest

from lurescope.scorecard_metrics import MEASUREMENT_VERSION, clean_summary, summarize_attacked
from lurescope.scorecard_report import render_card

THRESHOLD = 0.63


def _cell(scores, normalized=None):
    raw = summarize_attacked(scores, THRESHOLD)
    if normalized is None:
        return raw
    other = summarize_attacked(normalized, THRESHOLD)
    return {
        "raw": raw, "normalized": other,
        "evasion_raw": raw["evasion"], "evasion_normalized": other["evasion"],
    }


def _row(clean, attacks):
    _, row = clean_summary(clean, THRESHOLD)
    return {**row, "attacks": attacks}


def _card(total, detectors, panel=None):
    card = {
        "measurement_version": MEASUREMENT_VERSION, "threshold": THRESHOLD,
        "n_fraud": total, "detectors": detectors,
    }
    if panel is not None:
        card["attacks"] = panel
    return card


class _Report(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tree = TreeBuilder()

    def handle_starttag(self, tag, attrs):
        assert len(attrs) == len(dict(attrs)), f"duplicate attribute on {tag}"
        self.tree.start(tag, dict(attrs))
        if tag in {"meta", "br", "hr"}:
            self.tree.end(tag)

    def handle_endtag(self, tag):
        self.tree.end(tag)

    def handle_data(self, data):
        self.tree.data(data)


def _parse(data):
    assert isinstance(data, bytes)
    parser = _Report()
    parser.feed(data.decode("utf-8"))
    parser.close()
    return parser.tree.close()


def _text(node):
    return " ".join(" ".join(node.itertext()).split())


def _rows(section):
    return [[_text(cell) for cell in row] for row in section.findall(".//tbody/tr")]


def _assert_passive(root):
    tags = set("""
        html head meta title style body main header footer section div p h1 h2 strong small
        span bdi table caption thead tbody tr th td
    """.split())
    attrs = set("lang dir class role tabindex scope aria-label aria-hidden style".split())
    for node in root.iter():
        assert node.tag in tags
        if node.tag == "meta":
            assert node.attrib.keys() <= {"charset", "http-equiv", "content", "name"}
            continue
        assert node.attrib.keys() <= attrs
        if "style" in node.attrib:
            assert re.fullmatch(r"width:\s*\d+(?:\.\d+)?%;?", node.get("style"))

    policy, = root.findall(".//meta[@http-equiv]")
    assert policy.get("http-equiv").lower() == "content-security-policy"
    directives = {" ".join(d.split()) for d in policy.get("content").split(";") if d.strip()}
    assert directives == {
        "default-src 'none'", "style-src 'unsafe-inline'", "base-uri 'none'", "form-action 'none'",
    }
    css = " ".join(_text(style) for style in root.iter("style"))
    assert "@media print" in css
    assert not re.search(r"\\|@import|(?:url|src|image-set|expression)\s*\(", css, re.I)


@pytest.mark.parametrize("paired", [False, True])
def test_private_by_default_and_only_escaped_isolated_names_on_opt_in(paired):
    detector = """private-detector שלום <img src="x" onerror='bad'>"""
    attack = "private-test &amp; </bdi><script>bad()</script>"
    cell = _cell([0, 1], [1, None] if paired else None)
    card = _card(2, {detector: _row([1, 1], {attack: cell})}, None if paired else [attack])
    with_metadata = {
        **card, "corpus": {"path": "/private-corpus", "sha256": "a" * 64},
        "experiment": {"private-key": ["<script>private-experiment</script>"]},
        "replay_only": True,
    }
    before = json.dumps(with_metadata)
    hidden = render_card(with_metadata)
    assert hidden == render_card(card, show_names=False)
    renamed = _card(2, {"other": _row([1, 1], {"x": cell})}, None if paired else ["x"])
    assert hidden == render_card(renamed)
    assert b"private-" not in hidden
    root = _parse(hidden)
    _assert_passive(root)
    assert root.findtext(".//h2") == "Detector 1"
    assert _rows(root)[0][0].startswith("Test 1")

    shown = render_card(with_metadata, show_names=True)
    assert shown == render_card(card, show_names=True)
    root = _parse(shown)
    _assert_passive(root)
    assert root.findtext(".//h2/bdi") == detector
    assert [_text(bdi) for bdi in root.findall(".//th/bdi")] == [attack] * (2 if paired else 1)
    for name, count in [(detector, 1), (attack, 2 if paired else 1)]:
        assert shown.count(escape(name).encode()) == count
    assert render_card(with_metadata) == hidden
    assert json.dumps(with_metadata) == before


def test_identifiers_and_accessible_headers_survive_whitespace_collapse():
    card = _card(1, {
        "A B": _row([1], {"x y": _cell([0]), "x  y": _cell([1])}),
        "A  B": _row([1], {"x y": _cell([1]), "x  y": _cell([0])}),
    }, ["x y", "x  y"])
    for i, node in enumerate(_parse(render_card(card, show_names=True)).iter("section"), 1):
        identity = f"Detector {i}"
        assert _text(node.find("h2")).startswith(identity)
        assert identity in node.find("div").get("aria-label")
        assert identity in node.findtext(".//caption")
        assert identity in node.findtext(".//thead/tr/th")
        assert [row[0] for row in _rows(node)] == ["Test 1 · x y", "Test 2 · x y"]


def test_distinguishes_no_cohort_measured_zero_and_missing_outcomes():
    card = _card(5, {
        "missed": _row([0] * 5, {"shift": _cell([])}),
        "unseen": _row([None] * 5, {"shift": _cell([])}),
        "held": _row([1] * 5, {"shift": _cell([1] * 5)}),
        "unknown": _row([1] * 5, {"shift": _cell([None] * 5)}),
        "mixed": _row([1, 1, THRESHOLD, 0, None], {"shift": _cell([0, 1, None])}),
    }, ["shift"])
    root = _parse(render_card(card))
    header = _text(root.find(".//header"))
    assert "5 fraud cases" in header and "Threshold 0.63" in header
    assert "not confidence intervals" in header and "Do not rank" in header
    footer = _text(root.find(".//footer"))
    assert MEASUREMENT_VERSION in footer and "source not authenticated" in footer
    assert "No false-positive estimate or deployment approval" in footer

    missed, unseen, held, unknown, mixed = root.findall(".//section")
    assert "Clean recall: 0.0% · 0 caught of 5 · 0 unscored" in _text(missed)
    assert "Clean recall: 0.0%–100.0% · 0 caught of 5 · 5 unscored" in _text(unseen)
    assert _rows(missed) == _rows(unseen) == [["Test 1", "0 / 0", "0", "No eligible cases"]]
    assert _rows(held) == [["Test 1", "5 / 5", "0", "0.0%"]]
    assert _rows(unknown) == [
        ["Test 1", "0 / 5", "0", "0.0%–100.0% Inconclusive · 5 unscored"],
    ]
    assert "Clean recall: 60.0%–80.0% · 3 caught of 5 · 1 unscored" in _text(mixed)
    assert _rows(mixed) == [
        ["Test 1", "2 / 3", "1", "33.3%–66.7% Inconclusive · 1 unscored"],
    ]
    for section in (missed, unseen, unknown, mixed):
        assert section.find(".//td//*[@style]") is None


@pytest.mark.parametrize("paired", [False, True])
def test_shared_test_numbers_follow_panel_order_not_local_key_order(paired):
    # The flat panel is declared separately; paired cards use the first detector's order.
    def attack(evaded):
        raw = [0] * evaded + [1] * (3 - evaded)
        return _cell(raw, [1 - score for score in raw] if paired else None)

    first = {"z": attack(0), "a": attack(1)}
    second = {"a": attack(2), "z": attack(3)}
    if not paired:
        first = dict(reversed(first.items()))
        second = dict(reversed(second.items()))
    card = _card(3, {
        "zulu": _row([1] * 3, first), "alpha": _row([1] * 3, second),
    }, None if paired else ["z", "a"])
    before = json.dumps(card)
    root = _parse(render_card(card))
    assert json.dumps(card) == before
    assert [h.text for h in root.iter("h2")] == ["Detector 1", "Detector 2"]
    one, two = [_rows(section) for section in root.iter("section")]
    if paired:
        assert one[1::2] == [
            ["Test 1 · Normalized", "3 / 3", "3", "100.0%"],
            ["Test 2 · Normalized", "3 / 3", "2", "66.7%"],
        ]
        assert two[1::2] == [
            ["Test 1 · Normalized", "3 / 3", "0", "0.0%"],
            ["Test 2 · Normalized", "3 / 3", "1", "33.3%"],
        ]
        one, two = one[::2], two[::2]
    suffix = " · Raw" if paired else ""
    assert one == [
        ["Test 1" + suffix, "3 / 3", "0", "0.0%"],
        ["Test 2" + suffix, "3 / 3", "1", "33.3%"],
    ]
    assert two == [
        ["Test 1" + suffix, "3 / 3", "3", "100.0%"],
        ["Test 2" + suffix, "3 / 3", "2", "66.7%"],
    ]


@pytest.mark.parametrize("total,confirmed,missing,expected", [
    (8, 3, 2, "37.5%–62.5%"),        # exact endpoints must not be widened
    (7, 2, 2, "28.5%–57.2%"),        # nearest rounding would narrow both ends
    (4000, 1999, 1, "49.9%–50.0%"),  # one unknown must not vanish
    (4000, 2000, 1, "50.0%–50.1%"),
])
def test_clean_and_attack_intervals_round_outward(total, confirmed, missing, expected):
    remainder = total - confirmed - missing
    clean = [1] * confirmed + [None] * missing + [0] * remainder
    attacked = [0] * confirmed + [None] * missing + [1] * remainder
    card = _card(total, {
        "clean": _row(clean, {"x": _cell([1] * confirmed)}),
        "attacked": _row([1] * total, {"x": _cell(attacked)}),
    }, ["x"])
    first, second = _parse(render_card(card)).findall(".//section")
    assert first.findtext(".//p/strong") == f"Clean recall: {expected}"
    assert _rows(second)[0][-1] == f"{expected} Inconclusive · {missing} unscored"


def test_small_complete_rates_do_not_round_to_zero_or_certainty():
    card = _card(3000, {"edge": _row([1] * 3000, {
        "x": _cell([0] + [1] * 2999, [1] + [0] * 2999),
    })})
    assert _rows(_parse(render_card(card))) == [
        ["Test 1 · Raw", "3,000 / 3,000", "1", "<0.1%"],
        ["Test 1 · Normalized", "3,000 / 3,000", "2,999", ">99.9%"],
    ]


@pytest.mark.parametrize("flag", [None, 0, 1, "false", "true"])
def test_show_names_requires_an_explicit_boolean(flag):
    card = _card(1, {"private": _row([1], {"x": _cell([0])})}, ["x"])
    with pytest.raises(ValueError, match="show_names"):
        render_card(card, show_names=flag)


def test_flat_card_cannot_substitute_zero_for_an_undefined_rate():
    cell = _cell([])
    cell["evasion"] = 0
    card = _card(1, {"missed": _row([0], {"x": cell})}, ["x"])
    with pytest.raises(ValueError):
        render_card(card, show_names=True)


@pytest.mark.parametrize("fault", ["legacy", "panel", "missing_count", "false_point", "alias"])
def test_rejects_invalid_evidence_without_repair_or_name_disclosure(fault):
    cell = _cell([0, None], [1, 1])
    card = _card(2, {"private-detector": _row([1, 1], {"private-test": cell})})
    if fault == "legacy":
        del card["measurement_version"]
    elif fault == "panel":
        card["detectors"]["other"] = _row([1, 1], {"different": cell})
    elif fault == "missing_count":
        del cell["raw"]["n_abstained"]
    elif fault == "false_point":
        cell["raw"]["evasion"] = cell["evasion_raw"] = 1
    else:
        cell["evasion_normalized"] = 0.5  # Inconsistent even though not displayed directly.
    before = json.dumps(card)
    with pytest.raises(ValueError) as exc:
        render_card(card)
    assert "private-" not in str(exc.value)
    assert json.dumps(card) == before
