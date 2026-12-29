# Keep missing payment decisions in the comparison

**Unreleased · offline · synthetic example.** Start with the approved list of
payments, not just the records returned by both policies. A missing result
is not a decision to skip review. Reconciliation keeps the original list
intact and reports missing records separately from explicit unknowns.

## Try five synthetic payments

From the LureScope checkout, set `PAYMENT_PARENT` to an existing private
directory outside both repositories (mode `0700`, no symlinks). Choose a
new output directory. The demo uses no real payment data or API keys.

```sh
.venv/bin/python -m scripts.run_payment_demo --out "${PAYMENT_PARENT:?}/payment-demo"
```

The demo creates `delivery/`, `register.json` and `cells.json`. Its fourth
payment lacks a candidate decision and label. The fifth has two explicit
unknowns and an unresolved label. The receipt counts **two incomplete
payments totaling 600 cents**, not five gaps as five payments.
The candidate misses between zero and three fewer fraud-labeled payments,
but the missed face value rises by $464–$474. This is not a loss estimate,
payment decision or measure of savings.

Next: [plan one evidence review](PAYMENT_REVIEW.md) on the same demo.

## Check a delivery

Use exactly these five regular, single-link `0600` files in a trusted
`0700` source directory. Use strict UTF-8 JSON, no duplicate keys or
extra fields. The demo files illustrate the full format.

| File | Schema and required fields besides `schema` |
| --- | --- |
| `manifest.json` | `lurescope-payment-delivery-v1`: integer control totals `payments`, `usd_cents`; exact file digests `frame_sha256`, `baseline_sha256`, `candidate_sha256`, `labels_sha256` |
| `frame.json` | `lurescope-payment-frame-v1`: `payments` array of `id`, `usd_cents` pairs |
| `baseline.json`, `candidate.json` | `lurescope-payment-decisions-v1`: `frame_sha256`, `policy` matching the filename stem, `decisions` array of `id`, `decision` pairs |
| `labels.json` | `lurescope-payment-labels-v1`: `frame_sha256`, `labels` array of `id`, `label` pairs |

The manifest limit is 16 KiB; each other input is at most 2 MiB.
Use the [payment register's IDs, values and vocabularies](PAYMENT_EXPOSURE.md).
Only the frame must contain all 1–10,000 payments. The other arrays may
be empty. Order is irrelevant to the join, but all pins cover exact bytes,
including whitespace. Duplicate IDs within a file, IDs outside the frame,
wrong roles, stale frame pins and inconsistent totals stop the comparison.

Obtain the manifest SHA-256 independently as `MANIFEST_PIN`. For the demo
only, use its printed `manifest_sha256`. Replaying requires a **new**
register name outside the delivery. From the same checkout:

```sh
.venv/bin/python -m lurescope.cli reconcile-payments "${PAYMENT_PARENT:?}/payment-demo/delivery" \
  --expected-sha256 "${MANIFEST_PIN:?}" \
  --register-out "$PAYMENT_PARENT/payment-demo/replay.json"
```

Exit 0 means a valid join, not complete coverage. On exit 2 stop and
do not use a file left by the failed run. Missing decisions become
`unknown` and missing labels become `unresolved` in the ID-sorted register.
Only the private receipt preserves the distinction between missing and
explicitly unknown entries. Keep it with the approved manifest pin.

Use `register_sha256` for [LureScope's comparison](PAYMENT_EXPOSURE.md),
then `cells_sha256` for LureBench's ID-free replay. Check that `total`
and `incomplete` match across all three results. Never send private
registers or reconciliation receipts as part of the grouped handoff.
Even grouped amounts can identify payments. Independently check membership
and totals against the original source: digests cannot reveal an omission
already present in an approved frame or prove the labels are correct.
