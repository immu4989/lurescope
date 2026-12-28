# Did reviews meet their deadlines across two adjacent windows?

**Unreleased · offline · synthetic.** Use `review-rollover` when a review
can close in the left window but fall due in the right. Neither window's
`review-delay` summary counts that case as matured: it was not yet due on
the left and was no longer open on the right.

## Prepare the private registers

Confirm the windows cover the same queue, use the same period unit and
have no gap or overlap. Scope cannot verify dates or completeness. Number
each window from 0, including idle periods. Use the same `within` and
`target_bps`, at most 3,660 periods combined and 1–10,000 cases per file.
For each window use the [empty-start cohort](REVIEW_DELAY.md) if nothing
was open at entry, otherwise the [opening register](REVIEW_WINDOW.md).
Include every opening case and every new arrival. Cases closed before the
left window are outside this audit, even if due during it.

Keep random opaque IDs (32 lowercase hex digits) and their mapping local.
Every left case with `closed: null` must appear exactly once at right entry,
with the **same ID** and `right.arrived = left.arrived - left.periods`, even
if already overdue. No other ID may repeat. Never reopen a closed ID or
count a carried case as new.

Synthetic `left.json`:

```json
{
  "schema": "lurescope-review-cohort-v1",
  "periods": 1, "within": 1, "target_bps": 10000,
  "cases": [
    {"id": "b605c1a178ef4887ad9593eeafdc81f2", "arrived": 0, "closed": 0},
    {"id": "74fd330ca2be4b9586290a576be3dd61", "arrived": 0, "closed": null}
  ]
}
```

Synthetic `right.json`:

```json
{
  "schema": "lurescope-review-window-v1",
  "periods": 1, "within": 1, "target_bps": 10000,
  "cases": [
    {"id": "74fd330ca2be4b9586290a576be3dd61", "arrived": -1, "closed": 0}
  ]
}
```

## Run locally and hand off counts

Use a trusted private directory (`0700`) and regular files (`0600`, ≤2 MiB
each), without symlinks or hard links. Set `LEFT_PIN` and `RIGHT_PIN` to the
independently approved SHA-256 of each file's exact bytes (64 lowercase hex
digits). **For this demo only**, use the first field on each corresponding
line of `shasum -a 256 left.json right.json`.

```sh
lurescope review-rollover left.json right.json \
  --expected-left-sha256 "$LEFT_PIN" --expected-right-sha256 "$RIGHT_PIN" \
  --counts-out counts.json
```

Scope rechecks both inputs and prints only the `lurescope-review-rollover-v1`
summary with `counts_sha256`, even if you omit `--counts-out`. Choose a new
output name. The `lure-review-rollover-counts-v1` file (≤256 KiB) contains
only `schema`, `left` and `right`, with each window's original counts intact.

Small counts can reveal activity. Keep registers, input pins and the exact
summary private. Share only approved counts bytes, unchanged. Convey the
approved `counts_sha256` separately as `COUNTS_PIN` for Bench's optional check.

```sh
lurebench review-rollover counts.json --expected-sha256 "$COUNTS_PIN"
```

Exit 0 means a valid result, even for a missed target. On exit 2, stop;
never use a counts file left by a failed run.

## Check the joint result

Both cases are due **by the end of right period 0** (`arrived + within`,
inclusive). The first closed on the left (`closed_ahead: 1`); the second
crossed the boundary (`carried: 1`, `carried_overdue: 0`) and closed on time.
The separate windows report 0 and 1 matured. Add the early closure to both
the denominator and numerator: **2 of 2 on time**, 0 missed, 2 required,
`target_status: met`.

Only deadlines inside the combined window count toward `matured`. Apply
`ceil(matured * target_bps / 10000)` once to that total. With no matured
cases, `required_on_time` is `null` and the status is `no_matured`.
`carried_overdue` counts cases still open past deadline at the boundary;
`overdue_at_end` does the same at the final cutoff. Both include work
already overdue at left entry if still open. Here both are 0.

Bench prints `lure-review-rollover-v1` without a digest. It checks whether
the counts fit together, not case identity. Without assuming queue order,
it reports attainable `low` and `high` bounds separately for `on_time`,
`missed` and `overdue_at_end`. Here the bounds agree with Scope exactly.
If some assignments meet the target and others miss, Bench reports
`indeterminate`. Endpoints need not occur together.
