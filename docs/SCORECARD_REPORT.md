# Render a scorecard offline (unreleased)

Open an existing `scorecard-outcomes-v2` aggregate as a standalone HTML
report. Use the JSON saved by `--out-json` from
[`scripts/robustness_scorecard.py`](../scripts/robustness_scorecard.py)
(raw and normalized results) or [`scripts/llm_scorecard.py`](../scripts/llm_scorecard.py)
(cross-model results). Rendering uses only the Python standard library
and LureScope. It needs no Pillow, network, provider, API key or scoring run.

```text
lurescope scorecard-report CARD.json --out NEW.html [--expected-sha256 HEX] [--show-names]
```

Use local `.json` and `.html` paths without symlinks or `..`. Choose a new
output name in a trusted private directory that supports hard links and
owner-only permissions (0600). Existing files are never overwritten.
On success, stdout gives a JSON summary with both SHA-256 digests, HTML
byte count and `show_names`. Open the HTML locally to see results.
Exit 2 gives a generic error: check the input, digest, paths and permissions.
If publication cannot be confirmed, a private file may already exist at
the requested path. Inspect it locally; do not share it or assume the
reported operation replaced a previous file.

- **Input:** Use a regular UTF-8 JSON file up to 4 MiB, with 1–64 detectors
  sharing 1–64 attacks and at most 512 detector–attack pairs. `n_fraud`
  must be an integer from 1 through 1,000,000,000. The command rejects
  unversioned, legacy or unknown formats and rates inconsistent with counts.
  Adding a version tag cannot recover missing counts or abstentions.
- **Integrity:** For `--expected-sha256`, supply the 64 lowercase hex digits
  of an independently trusted SHA-256 digest of the exact JSON bytes.
  A mismatch stops rendering. Neither a match nor consistent counts
  authenticate the evidence or establish that the evaluation took place.
- **Confidentiality:** Detector and attack names are hidden by default.
  Labels like `Detector 1` and `Test 1` follow input order, not rank or
  stable identities across files.
  `--show-names` includes the supplied names in the HTML. Keep both files
  confidential even without names: counts and patterns can identify a run.

## Try a synthetic card

With the checkout on Python's import path, run this in a private directory
where `CARD.json` and `NEW.html` do not exist:

```python
import json
from lurescope.scorecard_metrics import (
    MEASUREMENT_VERSION, clean_summary, summarize_attacked,
)

threshold = 0.5
scores = [0.9, 0.8, 0.7, 0.1]
_, row = clean_summary(scores, threshold)
row["attacks"] = {"demo": summarize_attacked([0.1, 0.9, None], threshold)}
card = {
    "measurement_version": MEASUREMENT_VERSION,
    "threshold": threshold,
    "n_fraud": len(scores),
    "attacks": ["demo"],
    "detectors": {"example": row},
}
with open("CARD.json", "x", encoding="utf-8") as out:
    json.dump(card, out, allow_nan=False)
```

Then run `lurescope scorecard-report CARD.json --out NEW.html`.

## Read the counts first

Observed clean recall is **3/4**: three confirmed catches among four fraud
records. Only those three catches are eligible for attack. Two were scored:
one evasion and one detection. The third was an abstention, so the evasion
rate is **inconclusive**, bounded by **1/3 to 2/3** (33.3%–66.7% in the
report). The scored-only rate of 1/2 omits the unknown outcome.

With complete results, divide evasions by eligible cases. With abstentions,
count none and then all of them as evasions to get the two logical bounds,
not confidence intervals. If all eligible outcomes are unknown, the bounds
are 0–100%. With **no eligible** cases, neither a rate nor bounds exist.
Neither missing outcomes nor an empty cohort mean zero evasion.

Clean abstentions widen the clean recall range but never add eligible
cases. Check coverage and cohort sizes before comparing rates. Fraud-only
results cannot estimate false positives or justify deployment on their own.
See [outcome accounting](SCORECARD_MEASUREMENT.md).
