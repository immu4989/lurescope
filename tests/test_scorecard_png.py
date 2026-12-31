"""Offline tests of both scorecard PNG entry points, with and without [viz]."""

import struct
import sys
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from scripts import llm_scorecard, robustness_scorecard

_SVG = "{http://www.w3.org/2000/svg}"


def _llm_card():
    return {
        "n_fraud": 10,
        "attacks": ["rewrite", "leet"],
        "detectors": {
            name: {
                "clean_recall": 0.7,
                # Deliberately different key order from the declared columns.
                "attacks": {"leet": {"evasion": 0.0}, "rewrite": {"evasion": rate}},
            }
            for name, rate in [("first", 1), ("second", 0.5), ("judge:α", None)]
        },
    }


def _robustness_card():
    attacks = {
        "homoglyph": {"evasion_raw": 0.376, "evasion_normalized": 0},
        "leet": {"evasion_raw": 1, "evasion_normalized": 0.16},
    }
    return {"n_fraud": 20, "detectors": {"baseline": {"attacks": attacks}}}


@pytest.fixture
def rendered(monkeypatch):
    roots = []

    def render(*, svg_string):
        root = ET.fromstring(svg_string)
        if "viewBox" not in root.attrib:  # Tiny font probe, not a scorecard.
            return "".join(root.itertext()).encode()
        roots.append(root)
        return b"rendered"

    monkeypatch.setitem(sys.modules, "resvg_py", SimpleNamespace(svg_to_bytes=render))
    return roots


@pytest.mark.parametrize("case", ["judges", "detectors", "columns", "width", "label", "fonts"])
def test_png_preflight_prevents_scoring(case, rendered, monkeypatch, tmp_path):
    source, png = tmp_path / "sample.jsonl", tmp_path / "card.png"
    source.write_text('{"text":"synthetic","label":1}\n')
    png.write_bytes(b"previous")
    monkeypatch.setenv("OPENROUTER_API_KEY", "synthetic-unused")
    script = llm_scorecard if case in ("judges", "label", "fonts") else robustness_scorecard

    def forbidden(*args, **kwargs):
        pytest.fail("a known PNG failure must precede detector setup or scoring")

    monkeypatch.setattr(llm_scorecard, "build_detectors", forbidden)
    monkeypatch.setattr(robustness_scorecard, "compute", forbidden)
    options = {
        "judges": ["--judges", *(f"synthetic/{i}" for i in range(31))],
        "detectors": ["--detectors", *(f"test{i}" for i in range(17))],
        "columns": ["--attacks", *(f"a{i}" for i in range(17))],
        "width": ["--attacks", "W" * 120, "M" * 120],
        "label": ["--label", "bad\nlabel"], "fonts": [],
    }
    if case == "fonts":
        monkeypatch.setattr(sys.modules["resvg_py"], "svg_to_bytes", lambda **kw: b"no text")
    with pytest.raises(ValueError, match="row count|column count|4096 pixels|label|font"):
        script.main(["--data", str(source), "--out-png", str(png), *options[case]])
    assert not rendered and png.read_bytes() == b"previous"


@pytest.mark.parametrize("cross_model", [False, True])
def test_preflight_allows_full_panel_without_rendering(cross_model, rendered):
    from lurescope.scorecard_png import preflight_scorecard_png

    labels = [f"row{i}" for i in range(32 if cross_model else 16)]
    preflight_scorecard_png(labels, llm_scorecard.ATTACKS, 120, "demo", cross_model=cross_model)
    assert not rendered


def test_robustness_rows_and_legend(rendered, tmp_path):
    dest = tmp_path / "card.png"
    assert robustness_scorecard.to_png(_robustness_card(), str(dest), "sample")
    assert dest.read_bytes() == b"rendered"
    (root,) = rendered
    labels = [t.text for t in root.iter(_SVG + "text")]
    assert labels[:2] == [
        "LureScope robustness — fraud-lure evasion rate",
        "sample · 20 lures · lower is more robust",
    ]
    assert labels[3:5] == ["homoglyph", "leet"]
    assert labels[5:9] == ["baseline", "(raw attack)", "38%", "100%"]
    assert labels[9:13] == ["baseline", "(+ normalize)", "0%", "16%"]
    assert labels[13:] == ["evasion rate", "0%", "25%", "50%", "75%", "100%", "N/A"]


def test_cross_model_order_recall_and_missing_vs_zero(rendered, tmp_path):
    assert llm_scorecard.to_png(_llm_card(), tmp_path / "card.png", "sample")
    (root,) = rendered
    labels = [t.text for t in root.iter(_SVG + "text")]
    assert labels[0] == "LureScope cross-model robustness — fraud-lure evasion rate"
    assert labels[3:5] == ["rewrite", "leet"]
    assert labels[13:17] == ["judge:α", "(recall 70%)", "—", "0%"]
    assert root.find(f"{_SVG}rect[@fill='#2a313c']") is not None  # baseline divider
    # Check each cell together with its annotation and contrasting text color.
    cells = [
        (root[i - 1].get("fill"), node.text, node.get("fill"))
        for i, node in enumerate(root)
        if node.tag == _SVG + "text"
        and node.get("font-weight") == "700"
        and (node.text.endswith("%") or node.text == "—")
    ]
    assert cells[0] == ("#7a1712", "100%", "#ffffff")
    assert cells[2] == ("#e5534b", "50%", "#000000")
    assert cells[-2:] == [("#e3e5e0", "—", "#000000"), ("#f6f7f5", "0%", "#000000")]


def test_untrusted_labels_are_only_text(rendered, tmp_path):
    corpus = 'Café & 東京 </text><image href="file:///secret"/>'
    detector = '<script>Δ & "Ω"</script>'
    attack = '<use href="https://example.invalid/a"/>'
    card = _robustness_card()
    row = card["detectors"].pop("baseline")
    card["detectors"][detector] = row
    row["attacks"][attack] = row["attacks"].pop("leet")
    assert robustness_scorecard.to_png(card, tmp_path / "card.png", corpus)
    (root,) = rendered
    assert root.get("font-family").endswith("sans-serif")
    assert {node.tag for node in root.iter()} == {_SVG + t for t in ("svg", "rect", "text")}
    assert all("href" not in node.attrib for node in root.iter())
    labels = [node.text for node in root.iter(_SVG + "text")]
    assert detector in labels and attack in labels and labels[1].startswith(corpus)


@pytest.mark.parametrize("bad", [True, -0.01, 1.01, float("nan"), float("inf"), "0.5"])
def test_bad_rates_never_reach_renderer(bad, rendered, tmp_path):
    card = _llm_card()
    card["detectors"]["first"]["attacks"]["leet"]["evasion"] = bad
    dest = tmp_path / "card.png"
    with pytest.raises(ValueError, match="rate"):
        llm_scorecard.to_png(card, dest, "sample")
    assert not rendered and not dest.exists()


@pytest.mark.parametrize("label", ["", "x" * 129, "\0", "\ud800", "a\nb"])
def test_invalid_labels(label, rendered, tmp_path):
    with pytest.raises(ValueError, match="label"):
        robustness_scorecard.to_png(_robustness_card(), tmp_path / "card.png", label)
    assert not rendered


def test_invalid_counts_shapes_and_raster_bounds(rendered, tmp_path):
    card = _llm_card()
    row = card["detectors"]["first"]
    for patch in (
        {"n_fraud": "<image/>"},
        {"detectors": {}},
        {"detectors": {str(i): row for i in range(33)}},
        {"attacks": []},
        {"attacks": ["leet", "leet"]},
        {"attacks": ["leet", "missing"]},
        {"attacks": [str(i) for i in range(17)]},
        {"detectors": {"x": {**row, "clean_recall": None}}},
    ):
        with pytest.raises(ValueError):
            llm_scorecard.to_png({**card, **patch}, tmp_path / "bad.png", "sample")
    with pytest.raises(ValueError, match="pixels"):
        llm_scorecard.to_png(card, tmp_path / "big.png", "界" * 128)
    assert not rendered


def test_missing_field_is_not_an_unscored_cell(rendered, tmp_path):
    card = _robustness_card()
    del card["detectors"]["baseline"]["attacks"]["leet"]["evasion_normalized"]
    with pytest.raises(ValueError, match="structure"):
        robustness_scorecard.to_png(card, tmp_path / "card.png", "sample")
    assert not rendered


def test_render_error_does_not_overwrite_existing_png(monkeypatch, tmp_path):
    def fail(*, svg_string):
        raise ValueError("render failed")

    monkeypatch.setitem(sys.modules, "resvg_py", SimpleNamespace(svg_to_bytes=fail))
    dest = tmp_path / "card.png"
    dest.write_bytes(b"previous")
    with pytest.raises(ValueError, match="render failed"):
        llm_scorecard.to_png(_llm_card(), dest, "sample")
    assert dest.read_bytes() == b"previous"


_CASES = [(llm_scorecard, _llm_card), (robustness_scorecard, _robustness_card)]


@pytest.mark.parametrize("script,make_card", _CASES)
def test_fontless_renderer_preserves_previous_card(script, make_card, monkeypatch, tmp_path):
    renderer = pytest.importorskip("resvg_py")
    render = renderer.svg_to_bytes

    def fontless(*, svg_string):
        return render(svg_string=svg_string, skip_system_fonts=True)

    monkeypatch.setattr(renderer, "svg_to_bytes", fontless)
    dest = tmp_path / "card.png"
    dest.write_bytes(b"previous")
    with pytest.raises(ValueError, match="font"):
        script.to_png(make_card(), dest, "sample")
    assert dest.read_bytes() == b"previous"


@pytest.mark.parametrize("script,make_card", _CASES)
def test_missing_extra_skips_png(script, make_card, monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "resvg_py", None)
    dest = tmp_path / "card.png"
    assert script.to_png(make_card(), dest, "sample") is False
    assert not dest.exists()


@pytest.mark.parametrize("script,make_card", _CASES)
def test_real_png_and_unicode_text(script, make_card, tmp_path):
    pytest.importorskip("resvg_py")
    dest = tmp_path / "card.png"

    def render(corpus):
        assert script.to_png(make_card(), dest, corpus)
        png = dest.read_bytes()
        assert png.startswith(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        assert all(0 < side <= 4096 for side in struct.unpack(">II", png[16:24]))
        return png

    # With identical layout, changing only a glyph must change the raster.
    assert render("Café α") != render("Café β")
