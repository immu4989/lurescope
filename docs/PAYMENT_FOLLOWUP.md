# Did the planned reviews narrow the comparison?

**Source checkout · synthetic evidence · offline.** Reconcile a
[private review list](PAYMENT_REVIEW.md) against the original and updated
registers. The command checks what was learned, not whether to release,
block or refer a payment.

## Replay one partial review

Set `PAYMENT_PARENT` to a trusted local `0700` directory outside both
checkouts, with no symlinks. Choose a new output directory. The demo
reconciles five synthetic payments, plans one review, fills one field,
compares the registers and checks both sets of cell totals.

```sh
.venv/bin/python -m scripts.run_payment_demo --followup \
  --out "${PAYMENT_PARENT:?}/review-demo"
```

Look for `followup` in stdout. To rerun just the comparison, use a fresh
output name. These pins cover the demo bytes only:

```sh
demo="${PAYMENT_PARENT:?}/review-demo"
.venv/bin/python -m lurescope.cli payment-followup \
  "$demo/register.json" "$demo/review.json" "$demo/after.json" \
  --before-sha256 4a6766a7498273bf251db33462434d8956f393893feb21d183bab47b425b5498 \
  --list-sha256 5ad2b0f1b87ba24f9c4c7f3d73293e3531f12ff90954064d62644802ac4f8d5b \
  --after-sha256 114986df6b7fb2dd227008539e27173d30e5501443e6c000e16581d6b52a7535 \
  --changes-out "$demo/replay.json"
```

Obtain each lower-case SHA-256 independently for other inputs. Use
distinct, single-link `0600` files in trusted `0700` directories.
Both [registers](PAYMENT_EXPOSURE.md) are limited to 2 MiB each, the
list to 512 KiB and the optional new changes file to 64 KiB. The program
checks the pins and rereads the input bytes before publishing. It will
not overwrite a file. Do not use any output left by a failed command.

The original pin and list budget must regenerate the **same ordered
IDs**. The two registers must have identical ID sets and amounts; register
order may differ. Only selected payments can change, and only by filling
gaps. Correcting a known value requires a new baseline, not a silent edit.
A changed file with no new observations can still yield zero progress.

## Handoff

LureScope prints `changes_sha256` even without `--changes-out`. Share
only the exact `changes.json` bytes with an authorized LureBench reviewer.
Keep the registers, list and delivery local. Independently confirm the
two canonical cell pins using `payment-exposure` on the two registers.
Send the three approved pins separately. For this demo, from LureBench:

```sh
.venv/bin/python -m lurebench.cli payment-followup "${PAYMENT_PARENT:?}/review-demo/changes.json" \
  --expected-sha256 7c112175a6a5e8918deb9675d2f5c75bb0fa7f930593e2bc534b76239e2aada2 \
  --before-cells-sha256 e776d5e2e412f444b4eb50d1007a9c7e80fa6b355788a94418f69c6a00c32e3d \
  --after-cells-sha256 74c7c9030e5e3290a1504ec16f2dff0a717b93f3d2a37cb0f93d4618b8976fbe
```

Compare the two JSON objects after removing only LureScope's
`changes_sha256`. The ID-free check verifies consistency, not identities.

## Read the result

This synthetic review fills just one label: the fifth payment is benign.
Both decisions are still unknown. The row is **partial**, but it can no
longer affect the missed-fraud comparison.

| Candidate minus baseline | Before | After |
| --- | ---: | ---: |
| Missed payment count | −3 to 0 | −2 to −1 |
| Missed face value | +$464 to +$474 | +$468 to +$470 |

The `lure-payment-followup-v1` report counts all five payments in
`total`. Only the `selected` rows are partitioned into `completed`
(all fields known), `partial` (some new information, still incomplete)
and `unchanged` (no new information). Here those counts are 0, 1 and 0.

`planned_reduction` is the full width the **actual cents-first list**
could remove. This need not equal the [separate count optimum](PAYMENT_REVIEW.md).
`observed_reduction` is the width before minus the width after, not the
change in a midpoint or an endpoint. Here both reductions are two count
units and 800 cents. No money has been saved or recovered. An unchanged
row still counts against the submitted list, but its observed gain is zero.

Exit 0 means a valid comparison, even with no progress. On exit 2 stop
and check the files and pins privately. Results cannot establish that
the inputs were complete or truthful, that a human reviewed a payment,
or that an agency should change a policy. Use only synthetic data in this
demo. Keep inputs, outputs, pins and terminal logs private: even grouped
transitions can reveal an individual amount or label, especially across
repeated runs. Do not publish or expose a query service.
