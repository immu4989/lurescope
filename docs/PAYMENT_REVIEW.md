# If you can resolve only one record

In the [five-payment demo](PAYMENT_RECONCILIATION.md), fully resolving
the fifth payment narrows the missed face-value change from **$10 of
uncertainty to $2**. The $500 payment is already known: reviewing it
again cannot narrow this comparison. No fraud prediction is involved.

## Try it on the synthetic delivery

Follow the linked demo first, in the same shell. Its exact register pin is
shown here for reproducibility. For other inputs follow the
[private register requirements](PAYMENT_EXPOSURE.md) and obtain the pin
independently. Use the source checkout, not a released package.

```sh
.venv/bin/python -m lurescope.cli payment-exposure "${PAYMENT_PARENT:?}/payment-demo/register.json" \
  --expected-sha256 4a6766a7498273bf251db33462434d8956f393893feb21d183bab47b425b5498 \
  --review-budget 1 --review-list-out "$PAYMENT_PARENT/payment-demo/review.json"
```

The two informative records are the fourth ($2, width one) and fifth
($4, width two). With one slot, both objectives select the fifth. Expect
`basis: "register"` and equal low and high endpoints:

| Width | Before | Best reduction | Remaining |
| --- | ---: | ---: | ---: |
| Payments | 3 | 2 | 1 |
| Face value in cents | 1,000 | 800 | 200 |

### Optional private list

Omit `--review-list-out` for a summary without IDs. If supplied, the new
`0600` file in a trusted `0700` directory contains only
`schema: "lurescope-payment-review-list-v1"`, `register_sha256`, `budget`
and the ordered `ids`. Never share it with the aggregate reviewer.
The order maximizes face-value width removed: first by decreasing cents
of width, then by decreasing count width, then ascending ID. A zero
budget or no informative records gives an empty array.

The command requires `--review-budget` to save a list. Never combine
`--review-list-out` and `--cells-out`; use separate runs against the
same pin. The list has its own 512 KiB limit and `review_list_sha256`
in stdout. The existing `cells_sha256` still covers the ID-free cells.
Exit 0 means computed. On exit 2 stop; a file may remain. Never reuse
an output path. The digest checks bytes, not evidence quality.

## What one review buys

The target is the width (high minus low) of the **change in missed fraud**,
candidate minus baseline on the same payments. A review costs one slot.
It must learn **all** unknown decisions and the shared label on one row,
without changing any known facts. It fixes that row's contribution but
does not tell us in advance *where* the narrower interval will land.

For a single payment, a completed change is the fraud indicator times
(baseline referral minus candidate referral). The difference between its
largest and smallest possibilities is `w`, either 0, 1 or 2. The value
width is `w × usd_cents`. Both widths add across independent rows. Only
rows with `w > 0` are `informative` for this question. For example, an
unresolved payment with two known, identical decisions contributes zero.

The `review` object (`lure-payment-review-v1`) reports `initial_width`,
`best_reduction` and `remaining_width`. The last two contain separate
`low` and `high` bounds for each objective. `selected` is the smaller
of the budget and the number of informative rows. Use `--review-budget K`
once with an integer 0–10000, no sign or leading zeros. Omit it to keep the
original report. `--missed-change` is a separate question; it does not
condition the review calculation.

**Two objectives, not one promise.** With one slot, a $2 row with both
decisions unknown and a fraud label removes two count units and $4 of
width. A $10 row with opposing known decisions and an unresolved label
removes one count unit and $10 of width. The count optimum chooses the
first and the value optimum chooses the second. Never add the two optima
or assume one selection attains both.

## After review

[Check what the review actually resolved](PAYMENT_FOLLOWUP.md), including
partial responses, unchanged selections and the remaining uncertainty.

## Interpretation and safeguards

This is an offline exercise on a fixed synthetic register. It is not
a representative sample, a fraud probability, a payment hold, an estimate
of improper payments or a measure of money saved. If reviews have unequal
costs, information remains missing, or one finding constrains another
row, the promised reductions need not hold. Recompute from the updated
evidence and inspect what changed.

The [GAO fraud risk framework](https://www.gao.gov/products/gao-15-593sp)
emphasizes monitoring and feedback; GAO also
[distinguishes improper payments from fraud](https://www.gao.gov/products/gao-24-106608).
This calculation is a project method, not an agency standard or approval.
Keep all outputs and pins private. Small groups and differences across
budgets can expose individual values. Do not publish a query service.
