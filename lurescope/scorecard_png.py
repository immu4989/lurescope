"""Offline PNG heatmaps. Only this module's fixed shapes and text reach resvg."""

from __future__ import annotations

from html import escape
from math import ceil
from pathlib import Path

# Prefer named, widely available system fonts: the generic family alone can
# resolve to an uninstalled font on a minimal Linux host.
_FONTS = "DejaVu Sans, Liberation Sans, Arial, Helvetica, Noto Sans, sans-serif"
_INK = "#14171c"
_MUTED = "#475569"
_NA = "#e3e5e0"
_RAMP = ((246, 247, 245), (229, 83, 75), (122, 23, 18))
_MAX_ROWS = 32
_MAX_COLUMNS = 16


def _label(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or not value.isprintable()
        or not value.strip()
    ):
        raise ValueError("expected a printable scorecard label of 1–128 characters")
    return value


def _rate(value: float) -> float:
    # The range check also rejects NaN and infinities. Don't coerce strings or bools.
    if type(value) not in (int, float) or not 0 <= value <= 1:
        raise ValueError("expected a finite scorecard rate between 0 and 1")
    return value


def _table(card: dict, cross_model: bool):
    detectors = card["detectors"]
    rows_per_detector = 1 if cross_model else 2
    if not isinstance(detectors, dict) or not 1 <= len(detectors) <= _MAX_ROWS // rows_per_detector:
        raise ValueError("invalid scorecard row count")
    names = card["attacks"] if cross_model else next(iter(detectors.values()))["attacks"]
    if not isinstance(names, (list, tuple, dict)) or not 1 <= len(names) <= _MAX_COLUMNS:
        raise ValueError("invalid scorecard column count")
    attacks = [_label(name) for name in names]
    columns = set(attacks)
    if len(columns) != len(attacks):
        raise ValueError("duplicate scorecard attack")

    rows = []
    for name, row in detectors.items():
        _label(name)
        cells = row["attacks"]
        if not isinstance(cells, dict) or cells.keys() != columns:
            raise ValueError("scorecard rows must cover the same attacks")
        if cross_model:
            recall = _rate(row["clean_recall"])
            variants = (("evasion", f"(recall {recall:.0%})"),)
        else:
            variants = (("evasion_raw", "(raw attack)"), ("evasion_normalized", "(+ normalize)"))
        for key, detail in variants:
            rates = [cells[a][key] for a in attacks]
            rows.append((name, detail, [None if v is None else _rate(v) for v in rates]))
    return attacks, rows


def _color(rate: float) -> str:
    """Interpolate the same light → red → dark red ramp for cells and key."""
    i = 0 if rate <= 0.5 else 1
    t = rate * 2 - i
    rgb = (round(a + t * (b - a)) for a, b in zip(_RAMP[i], _RAMP[i + 1], strict=True))
    return "#" + "".join(f"{channel:02x}" for channel in rgb)


def _text_width(label: str, size: int) -> int:
    # Estimate widths without loading or parsing font files. In particular, the
    # model IDs contain many narrow punctuation marks, unlike CJK corpus labels.
    def em(c):
        if not c.isascii() or c in "MWmw@%":
            return 1.05
        if c in "ilj.:/- ":
            return 0.4
        return 0.8 if c.isupper() else 0.65

    return ceil(size * sum(map(em, label)))


def _scorecard_svg(card: dict, corpus_label: str, cross_model: bool) -> str:
    try:
        count = card["n_fraud"]
        attacks, rows = _table(card, cross_model)
    except (KeyError, TypeError) as exc:
        # A missing field is malformed data, not an explicit unscored (None) rate.
        raise ValueError("invalid scorecard structure") from exc
    if type(count) is not int or not 0 <= count < 10**12:
        raise ValueError("invalid scorecard lure count")
    kind = "cross-model robustness" if cross_model else "robustness"
    title = f"LureScope {kind} — fraud-lure evasion rate"
    subtitle = f"{_label(corpus_label)} · {count} lures · lower is more robust"

    margin, top, row_h = 24, 112, 56
    left = margin + max(150, max(_text_width(name, 14) for name, _, _ in rows) + 20)
    cell_w = max(112, max(_text_width(a, 14) for a in attacks) + 20)
    width = max(740, _text_width(subtitle, 15) + 2 * margin, left + len(attacks) * cell_w + margin)
    height = top + len(rows) * row_h + 82
    # Render at 2x for high-density displays, bounding the native raster allocation.
    if max(width, height) > 2048:
        raise ValueError("scorecard exceeds 4096 pixels per side")
    cell_w = (width - margin - left) / len(attacks)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{2 * width}" height="{2 * height}" '
        f'viewBox="0 0 {width} {height}" font-family="{_FONTS}">',
    ]

    def rect(x, y, w, h, fill, radius=0):
        parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}"/>'
        )

    # Labels are only ever escaped text nodes, never attributes, styles or markup.
    def text(x, y, label, size=14, *, anchor="middle", color=_INK, bold=False):
        parts.append(
            f'<text x="{x}" y="{y}" text-anchor="{anchor}" fill="{color}" '
            f'font-size="{size}" font-weight="{700 if bold else 400}">{escape(label)}</text>'
        )

    rect(0, 0, width, height, "#ffffff")
    text(width / 2, 36, title, 20, bold=True)
    text(width / 2, 63, subtitle, 15, color=_MUTED)
    text(left - 16, top - 13, "detector / attack", anchor="end", color=_MUTED)
    for j, attack in enumerate(attacks):
        text(left + (j + 0.5) * cell_w, top - 13, attack, bold=True)

    for i, (name, detail, rates) in enumerate(rows):
        y = top + i * row_h
        if cross_model and i == 2:  # Separate the two baselines from the judges.
            rect(margin, y - 1, width - 2 * margin, 2, "#2a313c")
        text(left - 16, y + 24, name, anchor="end")
        text(left - 16, y + 43, detail, 13, anchor="end", color=_MUTED)
        for j, rate in enumerate(rates):
            x = left + j * cell_w
            fill = _NA if rate is None else _color(rate)
            label = "—" if rate is None else f"{rate:.0%}"
            # On this ramp white reaches 4.5:1 contrast at 60%; use black below.
            ink = "#ffffff" if rate is not None and rate >= 0.60 else "#000000"
            rect(x + 2, y + 2, cell_w - 4, row_h - 4, fill, 4)
            text(x + cell_w / 2, y + 34, label, 17, bold=True, color=ink)

    x, y = width // 2 - 190, height - 54
    text(x - 24, y + 12, "evasion rate", anchor="end", bold=True)
    for step in range(101):
        rect(x + 4 * step, y, 4, 14, _color(step / 100))
    for step in (0, 25, 50, 75, 100):
        text(x + 4 * step + 2, y + 34, f"{step}%", 13, color=_MUTED)
    rect(x + 440, y, 22, 14, _NA, 2)
    text(x + 470, y + 12, "N/A", anchor="start", color=_MUTED)
    return "".join(parts) + "</svg>"


def _check_label_rendering(render) -> None:
    """A fontless host can return a valid PNG with every annotation missing."""
    def sample(label):
        return render(svg_string=(
            '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="24" '
            f'font-family="{_FONTS}"><text x="2" y="18" font-size="16">{label}</text></svg>'
        ))

    # Same geometry, only one digit changes. This detects complete label
    # loss, not missing individual glyphs in arbitrary user-supplied names.
    if sample("10%") == sample("90%"):
        raise ValueError("PNG labels unavailable: install a system font such as DejaVu Sans")


def _renderer():
    try:
        from resvg_py import svg_to_bytes
    except ModuleNotFoundError as exc:
        if exc.name != "resvg_py":
            raise
        return None
    return svg_to_bytes


def preflight_scorecard_png(detectors, attacks, count, label, *, cross_model: bool) -> None:
    """Check the requested layout before scoring. No files or model calls."""
    render = _renderer()
    if render is None:
        return  # Keep the optional-PNG fallback for JSON and Markdown.
    if not 1 <= len(detectors) <= _MAX_ROWS // (1 if cross_model else 2):
        raise ValueError("invalid scorecard row count; reduce the panel or omit --out-png")
    if not 1 <= len(attacks) <= _MAX_COLUMNS:
        raise ValueError("invalid scorecard column count; reduce attacks or omit --out-png")
    if len(set(detectors)) != len(detectors) or len(set(attacks)) != len(attacks):
        raise ValueError("duplicate scorecard labels")
    # Exercise the actual layout limits with placeholders. Never render or
    # persist this template. Recall uses its widest possible label.
    cell = {"evasion": None, "evasion_raw": None, "evasion_normalized": None}
    row = {"clean_recall": 1.0, "attacks": dict.fromkeys(attacks, cell)}
    template = {"n_fraud": count, "attacks": list(attacks),
                "detectors": dict.fromkeys(detectors, row)}
    _scorecard_svg(template, label, cross_model)
    _check_label_rendering(render)


def write_scorecard_png(
    card: dict, path: str | Path, corpus_label: str, *, cross_model: bool
) -> bool:
    """Return False only when the optional renderer isn't installed."""
    svg_to_bytes = _renderer()
    if svg_to_bytes is None:
        return False

    svg = _scorecard_svg(card, corpus_label, cross_model)
    _check_label_rendering(svg_to_bytes)
    png = svg_to_bytes(svg_string=svg)
    Path(path).write_bytes(png)
    return True
