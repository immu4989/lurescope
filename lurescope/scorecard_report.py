"""Passive, printable views of checked v2 evidence. No plotting or model stack."""

from html import escape

from .scorecard_validation import validate_card

_HEAD = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';
 style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LureScope · Fraud scorecard</title>
<style>
*{box-sizing:border-box}
body{background:#f0f3f1;color:#122e38;font:1rem/1.5 system-ui,sans-serif;margin:0}
main{max-width:66rem;margin:auto;padding:clamp(1rem,4vw,3rem)}
header{border-top:.4rem solid #096758;padding-block:1rem}
h1,h2,p{margin:0 0 .65rem}h1{font-size:clamp(2rem,6vw,3.5rem);line-height:1.1}
h2{font-size:1.4rem;overflow-wrap:anywhere}p{max-width:78ch}
.kicker{text-transform:uppercase;letter-spacing:.1em;font-size:.78rem;
 font-weight:750;color:#095e52}
section{padding:clamp(.75rem,3vw,1.6rem);background:white;border:1px solid #bacdc9;
 border-radius:.6rem;margin-bottom:1.3rem}
.scroll{overflow:auto}.scroll:focus-visible{outline:3px solid #096758}
table{border-collapse:collapse;font-variant-numeric:tabular-nums;width:100%}
caption{text-align:left;margin:.5rem 0;color:#395560}
th,td{padding:.6rem;text-align:left;border-bottom:1px solid #d3dedb;overflow-wrap:anywhere}
thead{background:#e3edea;font-size:.88rem}tbody th{font-weight:600;max-width:18rem}
td:last-child{min-width:10rem}small{display:block;font-size:.85rem}
.unknown{color:#813700;background:#fff3da}.empty{color:#455b66;background:#eef2f4}
.track{display:block;height:.45rem;background:#e4eeec;margin:.3rem 0;border-radius:.2rem}
.bar{display:block;height:100%;background:#096758;border-radius:inherit}
footer{font-size:.9rem;color:#395560}
@media print{
 body,section{background:white;color:black;font-size:10pt}
 main,section{padding:0}section{border:none;margin-block:1.5rem}
 h1{font-size:20pt}.scroll{overflow:visible}tr{break-inside:avoid}
 h2,caption,section>p{break-after:avoid}th,td{padding:.35rem}td:last-child{min-width:0}
 .track{display:none}
}
</style><main>"""


def _name(text: str, index: int, kind: str, show: bool) -> str:
    label = f"{kind} {index}"
    return f"{label} · <bdi>{escape(text)}</bdi>" if show else label


def _rate(n: int, total: int) -> str:
    # Preserve the distinction between a small measured rate and an endpoint.
    if n and n * 1000 < total:
        return "&lt;0.1%"
    if n < total and (total - n) * 1000 < total:
        return "&gt;99.9%"
    return f"{n / total:.1%}"


def _interval(n: int, missing: int, total: int) -> str:
    # Round bounds outwards using integer arithmetic, even for a single missing case.
    low = n * 1000 // total
    high = ((n + missing) * 1000 + total - 1) // total
    return f"{low / 10:.1f}%–{high / 10:.1f}%"


def _result(cell: dict) -> str:
    n, missing, total = cell["n_evaded"], cell["n_abstained"], cell["n_eligible"]
    if not total:
        return '<td class="empty">No eligible cases</td>'
    if missing:
        return (f'<td class="unknown"><strong>{_interval(n, missing, total)}</strong>'
                f'<small>Inconclusive · {missing:,} unscored</small></td>')
    return (f'<td><strong>{_rate(n, total)}</strong>'
            f'<span class="track" aria-hidden="true"><span class="bar" '
            f'style="width:{n * 100 / total:.4f}%"></span></span></td>')


def _table(row: dict, labels: dict, paired: bool, index: int) -> str:
    parts = [
        f'<div class="scroll" tabindex="0" role="region" aria-label="Detector {index} results">',
        f'<table><caption>Detector {index} · Only clean catches are eligible.</caption>',
        f'<thead><tr><th scope="col">Detector {index} · Test</th>'
        '<th scope="col">Scored / eligible</th>',
        '<th scope="col">Evaded</th><th scope="col">Evasion</th></tr></thead><tbody>',
    ]
    for key, label in labels.items():
        item = row["attacks"][key]
        variants = (("Raw", item["raw"]), ("Normalized", item["normalized"])) if paired else (
            ("", item),
        )
        for variant, cell in variants:
            suffix = f" · {variant}" if variant else ""
            parts.append(
                f'<tr><th scope="row">{label}{suffix}</th>'
                f'<td>{cell["n_scored"]:,} / {cell["n_eligible"]:,}</td>'
                f'<td>{cell["n_evaded"]:,}</td>{_result(cell)}</tr>'
            )
    return "".join(parts) + "</tbody></table></div>"


def render_card(card: dict, *, show_names: bool = False) -> bytes:
    """Render only validated aggregates; never interpolate provenance or raw metadata."""
    if type(show_names) is not bool:
        raise ValueError("show_names must be boolean")
    validate_card(card)
    detectors = card["detectors"]
    total = card["n_fraud"]
    paired = "attacks" not in card
    keys = next(iter(detectors.values()))["attacks"] if paired else card["attacks"]
    labels = {key: _name(key, i, "Test", show_names) for i, key in enumerate(keys, 1)}
    privacy = ("Names shown from input." if show_names else
               "Names hidden. Numbers follow this file’s panel order, not a cross-file identity.")
    parts = [
        _HEAD, '<header><p class="kicker">LureScope · Private review</p>',
        '<h1>Fraud scorecard</h1>',
        f'<p><strong>{total:,} fraud cases</strong> · {len(detectors)} detectors · '
        f'{len(labels)} tests · Threshold {card["threshold"]}</p>',
        '<p>Clean recall counts cases flagged before a test. Evasion counts clean catches '
        'that fell below threshold. A detector with fewer clean catches faces a different '
        'test set. Do not rank detectors by evasion alone.</p>',
        '<p>Ranges allow every unscored case to go either way. They are not confidence '
        'intervals. No eligible cases means there is no rate to measure.</p>',
        f'<p>{privacy}</p></header>',
    ]
    for i, (key, row) in enumerate(detectors.items(), 1):
        caught, missing = row["n_caught"], row["clean_abstain"]
        recall = _interval(caught, missing, total) if missing else _rate(caught, total)
        parts.extend((
            f'<section><h2>{_name(key, i, "Detector", show_names)}</h2>',
            f'<p><strong>Clean recall: {recall}</strong> · {caught:,} caught of {total:,}'
            f' · {missing:,} unscored</p>',
            _table(row, labels, paired, i), '</section>',
        ))
    parts.append(
        '<footer>scorecard-outcomes-v2 · Counts checked, source not authenticated. '
        'No false-positive estimate or deployment approval. Keep this report private.'
        '</footer></main></html>'
    )
    return "".join(parts).encode("utf-8")
