# Browser reference-label review contract

Unreleased extension to the existing private Evidence JSON view. The producer
formats and independent Python consumers remain unchanged. This view recomputes
internal arithmetic, not source hashes, reviewer truth or detector execution.

## Validation and admission

Support `lurebench-label-sensitivity-v1` and `lurebench-label-rates-v1` through
the existing `LureScopeEvidence.parseArtifact(text)` entry point. Reuse the
8 MiB, depth-64, 125,000-value strict JSON intake; do not raise these limits for
other formats. The value budget can reject a report below the producer's case
or byte limits. Offer the existing private CLI for reports beyond browser limits.

All numeric tokens inside these two documents must be integer JSON tokens, not
floats or exponent notation that happen to round to integers. Reject duplicate
keys, non-finite values, unsafe integers, unpaired surrogates and malformed UTF-8
at the existing file boundary. Schema-selected admission must also apply inside
a supported envelope. Signatures remain present-but-unauthenticated.

New standalone UMD asset `label-evidence.js` exports
`LureScopeLabelEvidence.validateSensitivity(value)` and `validateRates(value)`.
CommonJS exports the same functions. Both are pure, non-mutating and perform no
network, DOM, source-file or model access. The caller handles raw JSON admission;
object APIs cannot distinguish lexical `1` from `1.0` after JavaScript decoding.
Validate exact fields and recompute every case, total, review-pair category,
reference count and conditional-rate endpoint independently. Return the same
inspection objects as the Python consumers, without producer imports. Use exact
integer arithmetic for extrema (cross products are at most 2,500,000,000 under
the 50,000-slot limit); retain unreduced endpoint denominators and smallest-size
tie choices. Reject altered limits, types, nulls, endpoint directions or shapes.

The exact existing wire contracts are in the paired LureBench checkout's
`docs/LABEL_SENSITIVITY_CONTRACT.md` and `docs/LABEL_RATES_CONTRACT.md`. Python
consumer implementations are additional independent compatibility references,
not authority for source authenticity.

## Summary and interface

Existing summary keys remain. The two new kinds are exactly
`LureBench reference-label sensitivity` and `LureBench conditional reference rates`.
Status is `Reported / unverified`, tone `neutral`, and signature authentication
stays false. Both summaries expose the validated Python-shaped result in
`labelInspection` and the count inspection in `referenceInspection` (the same
object for the count format). No raw cases, IDs or text are copied to summaries.

Additional presentation arrays, all cells strings:

- `labelCounts`: two rows, fields `label`, `original`, `observed`, `completion`.
- `labelRates`: four rows for rates, otherwise empty; fields `label`, `presence`,
  `classRecords`, `original`, `observed`, `completion`.
- `labelCoverage`: five rows with `label`, `count`.
- `labelPairs`: sixteen ordered review-pair rows with `label`, `count`.

Signed counts have explicit plus signs when positive. Rate endpoints display
exact `numerator/denominator` strings; null is `Not measurable`. Ranges include
the reported direction and remain separate observed/reference and pending-
completion assumptions. Class presence must explicitly say `Always present`,
`Sometimes absent — conditional on presence`, or `Always absent — undefined`.
Class records show required / optional / excluded with labels. No decimal
rounding, risk color, winner, confidence interval or deployment verdict is added.

Use semantic tables with captions and row/column headers, keyboard-focusable
scroll regions, and useful small-screen layout. Explanations must retain:
candidate minus baseline; all scheduled slots rather than answered-only rates;
one reference shared across systems/trials; stored labels may lie outside the
allowed set; sometimes-absent and always-absent classes; distinct marginal
extrema; unreviewed/disputed cases and nonresponses. A signature or arithmetic
match never produces a verified badge. Reset all new rows/sections on any new,
cleared, malformed, unsupported or superseded upload. Never interpolate
untrusted strings into HTML without escaping, and do not echo case IDs in errors.

Provide `verify-label-sensitivity` / `verify-label-rates` source-replay directions
using the original six files. Do not upload reports, retain them in browser
storage, rerun a model, export summaries as authenticated evidence, add hosted
publication, or change the nine-probe compatibility gate.

## Ownership and acceptance

Parent owns this contract, existing `evidence-explorer.js`, source navigation,
changelogs and integration. Parallel disjoint work: standalone validator asset;
`index.html` rendering; independent Node tests; producer/Python/browser parity;
distribution/asset checks; evidence-view guide. No commits, pushes, releases or
paid inference in this milestone. Final verification must include independent
malformed/forged fixtures, raw-token cases, producer parity, existing browser
regressions, installed source/wheel assets, and actual desktop/narrow UI checks.
