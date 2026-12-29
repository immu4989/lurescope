# Can fewer missed fraud cases add up to a higher face value?

**Source branch only · offline · synthetic data.** The baseline misses two
fraud-labeled payments worth $10 and $20. The candidate refers both for
review but misses a $500 payment. That is **one fewer missed payment but
$470 more in missed face value**. Face value is the amount associated with
each case, not money lost, saved, delayed or blocked. Neither command
authorizes a payment or triggers enforcement.

If your source list, policy decisions and labels are in different files,
[reconcile the delivery](PAYMENT_RECONCILIATION.md) before comparing.

## Prepare the private register

Start at the LureScope source root with its existing virtual environment.
Use a trusted, local, non-synced parent directory outside both checkouts.
The following creates a fresh `0700` directory beside the checkout and
a new `0600` file inside it. Use only the synthetic rows below, never live
payment data or personal information.

```sh
PAYMENT_DIR=$(.venv/bin/python -c '
import os
import sys
import tempfile
from pathlib import Path

os.umask(0o077)
folder = Path(tempfile.mkdtemp(prefix="payment-demo-", dir=Path.cwd().parent))
with (folder / "register.json").open("xb") as out:
    out.write(sys.stdin.buffer.read())
print(folder)
' <<'JSON'
{
  "schema": "lurescope-payment-register-v1",
  "payments": [
    {"id":"11111111111111111111111111111111","usd_cents":1000,"baseline":"not_referred","candidate":"referred","label":"fraud"},
    {"id":"22222222222222222222222222222222","usd_cents":2000,"baseline":"not_referred","candidate":"referred","label":"fraud"},
    {"id":"33333333333333333333333333333333","usd_cents":50000,"baseline":"referred","candidate":"not_referred","label":"fraud"}
  ]
}
JSON
)
```

Use strict UTF-8 JSON with exactly these fields, no duplicate keys and
no extra metadata. Include every payment once, including agreements.

- `payments`: 1–10,000 rows. Each `id` is unique, exactly 32 lowercase
  hexadecimal characters. The repeated digits are dummy IDs.
- `usd_cents`: 1–100,000,000,000 per payment, an integer, never a
  boolean, float or string.
- `baseline` and `candidate`: each is `referred`, `not_referred` or
  `unknown`. Keep missing decisions as `unknown`.
- `label`: `fraud`, `benign` or `unresolved`. Both policies share this
  one label. Never infer it from a referral.

## Run LureScope

In the same shell, run `lurescope payment-exposure` from source. The
required pin below covers the exact register bytes above, including
the final LF. The register must be a regular `0600` file of at most
2 MiB in a trusted `0700` directory. No hard-linked inputs, symlinks
anywhere in the paths or concurrent writers. Export requires a filesystem
supporting hard links and a new name in a trusted `0700` directory.

```sh
.venv/bin/python -m lurescope.cli payment-exposure "${PAYMENT_DIR:?}/register.json" \
  --expected-sha256 cbb0080b6f8183ce5839c91b8daf65586d9082007c5767014cc9a344b06f019f \
  --cells-out "$PAYMENT_DIR/cells.json"
```

LureScope rereads the register before writing. It never overwrites a
file. Omit `--cells-out` to skip the export. Either way, stdout contains
the `lure-payment-exposure-v1` report plus `cells_sha256`, the SHA-256 of
the exact export bytes. Each output is at most 16 KiB. On failure, stop
and check the inputs and pins privately. Do not use any export left behind.

## Read both measures

`total` gives 3 payments and 53,000 cents. The other exact amounts,
`unresolved`, `baseline_unknown` and `candidate_unknown`, are all zero
here. They can overlap. Use `incomplete` to count each affected payment
and its amount just once. This should match your reconciliation receipt.

For each policy, `referred` includes all referrals, `missed_fraud` counts
fraud not referred and `benign_referred` counts benign payments referred.
Read `change` as **candidate minus baseline** on the same payments.

| Missed fraud | Payments | Face value (USD cents) |
| --- | ---: | ---: |
| Baseline | 2 | 3,000 |
| Candidate | 1 | 50,000 |
| New misses (only the baseline referred) | 1 | 50,000 |
| Removed misses (only the candidate referred) | 2 | 3,000 |
| **Change** | **−1** | **+47,000** |

The top-level `new_misses` and `removed_misses` show the two directions
behind the net change. All decisions and labels are known here, so both
ends of each range agree. For example, `change.missed_fraud` is:

```json
{"payments":{"low":-1,"high":-1},"usd_cents":{"low":47000,"high":47000}}
```

### When a label or decision is missing

Suppose neither policy refers one `unresolved` payment. If it is fraud,
both miss it; if benign, neither does. Each policy's miss count ranges
from 0 to 1, but the unchanged decision contributes **exactly zero** to
the change. Subtracting independently bounded totals would incorrectly
give −1 to +1.

Each `unknown` decision can independently go either way, even if both
are unknown. Each `unresolved` label can independently be fraud or benign
but must agree across policies for that payment. The bounds are sharp:
each endpoint is possible separately, though different metrics' endpoints
need not occur together. If a change range includes zero, a strict
improvement is not established. These are bounds for this register,
not confidence intervals, forecasts or a policy recommendation.

## Hand off only the cells to LureBench

The `lure-payment-cells-v1` export contains no IDs. It sums `payments` and
`usd_cents` for each nonempty `(baseline, candidate, label)` group in
ascending string order. Here there are just two cells: the two payments
entering review total 3,000 cents and the one leaving totals 50,000 cents.
The export uses compact JSON with sorted keys and one final LF.

Keep the register private. Pass only the unchanged cells file to the
offline checker and convey the approved `cells_sha256` separately. Both
pins are 64 lowercase hex characters. LureBench accepts a regular local
file of at most 16 KiB with no symlinks. Its pin is optional; use it to
detect even a formatting change.

For this example, run `lurebench payment-exposure` in the same shell
with the adjacent LureBench source checkout and its virtual environment:

```sh
(
  cd ../lurebench || exit 1
  .venv/bin/python -m lurebench.cli payment-exposure "${PAYMENT_DIR:?}/cells.json" \
    --expected-sha256 67df637b4f5dbc7bf69c31c23d2554c4d9756446fe573487e0a0b3567dad8fe2
)
```

Compare the JSON objects after excluding only LureScope's `cells_sha256`.
Agreement checks the arithmetic, not register completeness, label accuracy
or origin. Both commands exit 0 for a valid result, even if unfavorable
or inconclusive, and 2 on failure.

## Test a specific change in missed payments

The two marginal ranges cannot tell you which counts and amounts go
together. Add `--missed-change -1` to ask about exactly one fewer miss.
Use a plain integer from −10000 to 10000 (no leading zeros, plus sign
or negative zero). No new export is necessary.

```sh
.venv/bin/python -m lurescope.cli payment-exposure "${PAYMENT_DIR:?}/register.json" \
  --expected-sha256 cbb0080b6f8183ce5839c91b8daf65586d9082007c5767014cc9a344b06f019f \
  --missed-change -1
```

Read `tradeoff.usd_cents`: both endpoints are 47000 in this example.
For a count change of zero, `tradeoff.feasible` is false and the range
is null. A valid query exits 0 either way. The three `*_possible` flags
check **all feasible counts**, independent of the target. Each requires
both changes to occur together. Equal counts need not mean the same
payments. Don't assume every cent between two endpoints is reachable.

LureScope uses the actual amounts (`basis: "register"`). LureBench
accepts the same flag, but considers every allocation consistent with
the grouped cells (`basis: "cells"`). For example, three $1 fraud payments
with both decisions unknown must change missed value by −$1 for one
fewer miss. Their export also fits $2.98, $0.01 and $0.01. Missing the
larger payment instead of the two smaller ones raises missed value by
$2.96. A reversal possible from the cells may be impossible privately.
The private interval should fit inside the grouped one. Compare the
default reports without this option for exact equality.

## Would a change in missed fraud affect legitimate payments?

Add `--include-burden` to `--missed-change K` to
[bound changes in benign referrals at the same K](PAYMENT_BURDEN.md).

## Have time to resolve only a few records?

Use [a fixed review budget](PAYMENT_REVIEW.md) to narrow uncertainty in
the change in missed fraud. This is not a ranking by suspicion.

## Retention

Even an ID-free cell can reveal a single payment's value, as the $500
cell does here. Keep registers, cells, reports, pins and terminal logs
out of source control and shared storage. Repeated private count queries
can reconstruct individual amounts from differences in endpoints.
Do not publish these results or expose a query service. Retain only what the offline
check needs. Remove the demo files and any saved copies when the check
is complete, subject to the applicable retention policy.
