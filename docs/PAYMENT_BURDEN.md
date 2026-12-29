# Could one fewer miss require one more legitimate referral?

**Yes, in this synthetic example.** The baseline refers neither payment.
The candidate refers both. Their labels are unresolved. The usual report
allows zero to two additional benign referrals. But if the candidate
misses **exactly one fewer** fraud payment, one payment must be fraud
and the other benign. The candidate then sends exactly one more legitimate
payment to review. Zero is impossible under that condition.

[GAO describes why false positives matter to legitimate recipients](https://files.gao.gov/reports/GAO-25-108412/index.html).
This offline comparison counts referrals, **not** delayed or denied
payments. Face value is not a loss, saving, review cost or impact estimate.
The calculation is a research tool, not an agency standard.

## Try two private payments

From the source checkout, use the [private register precautions](PAYMENT_EXPOSURE.md).
Save these synthetic bytes as `burden.json` (UTF-8, one final LF, mode
`0600` in a trusted `0700` directory outside version control; no links).
Set `PAYMENT_DIR` to that directory.

```json
{
  "schema": "lurescope-payment-register-v1",
  "payments": [
    {"id":"11111111111111111111111111111111","usd_cents":1000,"baseline":"not_referred","candidate":"referred","label":"unresolved"},
    {"id":"22222222222222222222222222222222","usd_cents":4000,"baseline":"not_referred","candidate":"referred","label":"unresolved"}
  ]
}
```

```sh
.venv/bin/python -m lurescope.cli payment-exposure "${PAYMENT_DIR:?}/burden.json" \
  --expected-sha256 4692353ec805f89db4d1cd1f3c3b2e8bb766c585a5dc5ae0be02ff5aa9349baa \
  --missed-change -1 --include-burden --cells-out "$PAYMENT_DIR/burden-cells.json"
```

The private report has `basis: "register"`. Its extra benign referral is
worth either $10 or $40 in face value. The lower and upper amounts are
1,000 and 4,000 cents. No intermediate amount is possible here. The
`tradeoff` object allows a change in missed value of −$40 or −$10. A −$40
change **cannot** coincide with +$40 of benign referrals: if the $40
payment is fraud, the benign one is $10.

Export is optional. The same cells pass to LureBench without IDs; its
amount bounds widen to 1–4,999 cents because it sees only the $50 sum.
The count bounds should agree exactly. Keep the register and pins private.

## Reading the result

Use `--include-burden` once, with `--missed-change K`. Read
`burden.benign_referred` as the **change** (candidate minus baseline), not
the candidate's total. Negative values mean fewer referrals or lower
associated value. The condition is on **net miss count**, not the value
of misses, their identities or a statistical estimate. The example gives:

| K | Possible? | Change in benign referral count |
| ---: | :---: | ---: |
| −2 | Yes | 0 |
| −1 | Yes | +1 |
| 0 | Yes | +2 |
| +1 | No | null |

An impossible K gives `feasible: false` and `benign_referred: null` in
`lure-payment-burden-v1`, not zero. A valid query exits 0 either way.
Omit the new flag for the original report. Any [review budget](PAYMENT_REVIEW.md)
still concerns unconditional uncertainty. Do not expose repeated queries
or small groups publicly; changes in endpoints can reveal private amounts.

## Why these limits are attainable

For a single payment let b and c indicate the two referrals and f the
shared fraud label. A completion changes misses by x = f(b − c) and
benign referrals by y = (1 − f)(c − b). Choose the lowest feasible x on
every row. To reach K take exactly K minus the starting sum of x in unit
steps. At each possible x, look up the smallest allowed y to minimize
burden, or the largest to maximize it.

The only rows with two steps have both decisions unknown. Their y values
at x = −1, 0, 1 are either all zero, or 0, −1, 0 for the lower limit
and 0, 1, 0 for the upper. Thus the cheapest steps first for the minimum,
or the most expensive first for the maximum, respect each row's step
order. Each step changes y by −1, 0 or 1. Multiplying by a positive
amount preserves the sign, so an amount-optimal order can attain the
corresponding count limit too. This does not couple the result to a
particular `tradeoff` amount.

For group totals, fix the completions first. Transferring cents toward
the largest y increases or preserves the upper objective; reverse this
for the lower one. Within a cell the payments are interchangeable, so
each optimum admits a split with all but at most one amount at the
allowed minimum or maximum. The grouped checker can price those steps
without inventing IDs or assuming equal amounts.
