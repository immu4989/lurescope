# Which cases would change queues?

**Unreleased · offline · no message upload.** Before changing a referral
policy, compare both decisions on one fixed, authorized cohort. Cases on
which both policies agree cancel from the **change** in counts. Reviewers
can focus on cases entering and leaving the queue, even when its total
size looks unchanged. This does not tell you whether either policy is
good enough in absolute terms. Use the [two-queue audit](ROUTING_AUDIT.md)
for that different question.

## Run the synthetic example

From this checkout, choose a new directory under a trusted parent:

```sh
.venv/bin/python scripts/run_referral_shift_demo.py --out ./shift-demo
```

The two policies disagree on 20 of 100 cases: ten enter review and ten
leave it. With every decision pending, the change in fraud referred is
between −10 and +10. Once seven of the entrants and two of the exits are
confirmed fraud, with one unresolved in each direction and all others
confirmed benign, **4 to 6 more fraud cases reach review**. The same
number of legitimate cases avoid referral *on net*. These figures concern
referral decisions, not adjudicated outcomes, dollars or people helped.

## 1. Freeze the cohort and the review protocol

Use an independently approved register. Retain SHA-256 digests separately
from the files they identify. These are pins, not signatures or proof
of origin. Keep every file private (owner-only, e.g. mode 0600) in a
trusted directory, without symlinks. Draw publication requires a filesystem
supporting owner-only permissions and hard links in the output directory.
Use independent, random 128-bit
tokens encoded as 32 lowercase hex characters, unique to this comparison.
Protect the mapping to authorized review evidence separately. Never put
names, identifiers, content or a reversible encoding of them into tokens.

Define two fixed policies, eligibility, the audit period, failures,
duplicate handling, evidence standard, dispute handling, deadlines and
sample sizes **before** drawing. Join the same unique cases using a trusted
mapping, not row positions from independent runs. Every case must have
two known binary decisions. If either is missing, resolve the failed run;
do not drop that row or silently substitute a negative. The tool cannot
check your upstream join or prove cohort completeness.

The private UTF-8 JSON frame has exactly these fields. Replace the
illustrative digest with the approved protocol's real SHA-256. In each row
`true` means referred; `false` means not referred. The minimal example
below is separate from the 100-case demo.

```json
{
  "schema": "lurescope-referral-frame-v1",
  "protocol_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "confidence_bps": 9500,
  "sample_added": 1,
  "sample_removed": 1,
  "cases": [
    {"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","baseline":false,"candidate":true},
    {"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","baseline":true,"candidate":false}
  ]
}
```

Include **all** cases, even agreements. The frame accepts 1–10,000 rows,
at most 1,000 in either direction of change and at most 2 MiB total.
Each sample size must be between zero and its direction's population.
If you sample zero, every outcome in that direction remains possible.
Confidence is 1–9,996 basis points. Retain the approved exact frame digest
before running the draw.

### Check precision before the draw

A manager can set a maximum tolerable **width in cases** (high minus low,
not a plus/minus radius). Specify how many reviews per direction may remain
unresolved. Record these choices in the approved protocol. Check a proposed
frame with its independently retained pin **before** any samples are drawn:

```sh
lurescope referral-shift assess --frame frame.json \
  --expected-frame-sha256 "$FRAME_PIN" --reserve-added 1 --reserve-removed 1 \
  --max-width 2
```

For the two-case file above the worst possible width is 2: even a census
may leave both cases unresolved. The check does not read labels, draw cases
or search for an optimal quota. It considers every mix of fraud and
legitimate labels up to the declared unresolved allowances. The allowances
are whole counts up to the respective population, not percentages. The
width target is 0–2,000. Exit 0 meets it; 1 gives the actual worse width;
2 indicates invalid inputs. Inspect `meets_target` and `worst_width`.
The draw command does not enforce a separate assessment or protocol.

For larger studies use the matching LureBench planner before freezing the
frame. For example, `lurebench plan-referral-shift --added 100 100 2 --removed 100 100 2 --max-width 40`
uses 100 changes per direction, capacity 100 each and an allowance of
two unresolved each. The minimum design is 63 reviews each at 95%
simultaneous confidence. Check those quotas here against your real frame.
The assessment is conditional on the allowances. If more cases remain
unresolved, still report all of them. Precision does not imply a gain.
Coverage is for the original random draws; it is not a conditional
guarantee for just the runs that stay within the allowances.

## 2. Witness one draw and collect reviews

Use lowercase hex digests from that independent register for the shell
variables below. Keep commands and receipts in the authorized environment.

```sh
lurescope referral-shift draw --frame frame.json \
  --expected-frame-sha256 "$FRAME_PIN" --out draw.json
```

The new file mixes both simple random samples without replacement, with
only the frame digest, schema and selected tokens. Its receipt includes
`draw_sha256`. Record this pin immediately. Never retry to get preferred
cases or substitute others. A repeated draw to another filename is
possible; an independent witness and a single-draw register matter.
Keep the roster and policy decisions away from reviewers. Mixing tokens
does not guarantee blinding if other evidence reveals routing.

Have an authorized reviewer classify each selected case using the same
evidence standard. A labels file for the two-case example could be:

```json
{
  "schema": "lurescope-referral-labels-v1",
  "labels": {
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "fraud",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": "uncertain"
  }
}
```

Only `fraud`, `benign` and `uncertain` are accepted. A missing selected
token means unresolved, not cleared. Never reuse labels from a different
draw. Bind the exact labels file and draw pins together in the register.
Draw and labels files are limited to 128 KiB each.

## 3. Replay the counts privately

```sh
lurescope referral-shift report --frame frame.json \
  --expected-frame-sha256 "$FRAME_PIN" --draw draw.json \
  --expected-draw-sha256 "$DRAW_PIN" --labels labels.json \
  --expected-labels-sha256 "$LABELS_PIN"
```

The report checks the pinned bytes, membership and quotas. It cannot
authenticate reviewers, ascertain truth, or prove that a valid-looking
draw was random. Output has aggregate counts only; small groups and
differences between reports can still disclose sensitive facts.

All differences are **candidate minus baseline**. Read `changed` alongside
`delta.referrals`. If the range for `delta.missed_fraud` spans zero, a
reduction is not established. The three effect ranges are linked, not
independent. Results concern these policies and cases, never future risk.

The calculation uses four simultaneous one-sided finite-population
bounds. Each direction allows unresolved cases to be either fraud or
legitimate. It requires stable true status, accurate final labels and
the specified fixed random draws. A full review still retains uncertain
labels. The [Bonferroni construction](https://www.itl.nist.gov/div898/handbook/prc/section4/prc473.htm)
does not cover searching many policies and presenting only the best.
The paired LureBench command `referral-shift` independently reproduces
the arithmetic from counts; this workflow does not import it.

[GAO's evaluation appendix](https://www.gao.gov/products/gao-26-107609)
provides context on evaluating fraud controls, not an endorsement of this
method, a procurement recommendation or authorization to act.
