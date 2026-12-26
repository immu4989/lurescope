# Audit multiple offices without sending their case lists

**Unreleased · offline · fixed populations.** If one office reviews its
entire low-tier queue and another reviews only a small fraction, treating
the combined reviews as one random sample overrepresents the first office.
Register both plans before sampling. Combine the **upper counts** from
the two reports, not the sample rates or the percentages.

## Try the handoff offline

From this source checkout, with the paired LureBench checkout next to it:

```sh
PYTHONPATH=.:../lurebench .venv/bin/python scripts/run_audit_family_demo.py --out ./family-demo
```

Use a new directory. The demo creates synthetic calendar notices, registers
two plans, draws 3 of 8 and 7 of 12, and replays both reports and the summary.
One uncertain and one missing decision count as possible fraud. The resulting
95% family upper count is **11 of 20**. The demo keeps its pins next to the
files for convenience; do not use that as a custody procedure.

## 1. Agree on coverage and freeze the design

For 2–32 offices, define the unit, inclusion window, eligibility, ownership
of duplicates, adjudication rules, sample sizes, stopping time and site order
in one approved protocol. Establish that the frozen populations are disjoint.
Different manifest hashes do **not** establish that. Retain the protocol
SHA-256 in a separate protected register. All pins below are lowercase
64-character SHA-256 values obtained through that independent channel.

For 95% overall confidence and two offices, use **97.5% per office**. With
the paired producer, check the allocation before planning:

```sh
lurebench audit-family-budget --sites 2 --confidence-bps 9500
```

At each office, run the [single-site procedure](UNROUTED_AUDIT.md) through
the plan step only. For example, if A has 100 eligible cases and B has 900:

```sh
lurescope audit-unrouted plan ./shadow-a --sample 100 --confidence-bps 9750 \
  --protocol-sha256 "$PROTOCOL_PIN" --out a-plan.json
lurescope audit-unrouted plan ./shadow-b --sample 50 --confidence-bps 9750 \
  --protocol-sha256 "$PROTOCOL_PIN" --out b-plan.json
```

Keep the approved plan digests separately. Send the coordinator only the
original private plans. Before **either** draw, the coordinator runs:

```sh
lurescope audit-family register --confidence-bps 9500 \
  --plan a-plan.json "$A_PLAN_PIN" --plan b-plan.json "$B_PLAN_PIN" --out family.json
```

Register the returned `family_sha256` as `FAMILY_PIN` with a witnessed
timestamp. The coordinator's file embeds the ordered plans, including
frame sizes and linkable source hashes. Check the count and order against
the approved roster. The tool cannot establish when registration occurred.

### Optional: check staffing and reserves before drawing

Suppose the coordinator can review at most 40 cases in A and 90 in B,
and must plan for one possible event at each site. A possible event means
**confirmed fraud, missing or uncertain**, not just an unfinished review.
The census-plus-50 design above would exceed A's capacity. For a **new**
audit the paired producer can propose a different allocation:

```sh
lurebench audit-allocate --site 100 40 1 --site 900 90 1 --max-total 62
```

The proposal is 40 and 89 reviews. If adopted, put the capacities, reserves,
site order and target into the approved protocol, create the two plans with
those sample sizes at 9,750 basis points, and register them **before drawing**
as above. Now check the actual registered plans, not the producer's proposal:

```sh
lurescope audit-family assess --family family.json --expected-family-sha256 "$FAMILY_PIN" \
  --site 40 1 --site 90 1 --max-total 62
```

Each `--site` here is **capacity, reserve** in order. The population,
sample and confidence come from the registered plans. This read-only check
uses an independent count of event placements without LureBench. It projects
upper counts 10 and 52. It does **not** verify that the total workload of 129
is minimal. Compare the per-site outputs to the independently approved
protocol: the command does not read the protocol text or authenticate its
contents, and the family pin alone does not validate your input limits.

Exit 0 means the registered samples fit each site's capacity **and** meet
the conditional target. Exit 1 means one or both tests failed; review
`within_capacity` and `within_target` separately. Exit 2 means invalid input.
Capacity must be 1 through population, reserve 0 through the smallest of
10, capacity and sample, and target 0 through the smaller of 512 and the
combined population. These limits apply to this planning check only.
If a reserve is exceeded in practice, report the actual counts; never
truncate the evidence, redraw or change targets in response to the results.

## 2. Keep case review local

Each office completes the single-site process: witness one uniform draw
without replacement, verify it, record decisions in a dedicated log, close
the log at the approved time, generate the report and **verify it locally**
against the sources. Protect every approved pin. Do not send the Shadow
bundle, case IDs, draw or review log to the coordinator.

Send the original reports and independently convey their approved digests.
Missing and uncertain reviews stay in the calculation. A missing site or
invalid draw is different: stop, do not silently omit that office or redraw.

## 3. Combine and replay in registration order

```sh
lurescope audit-family report --family family.json --expected-family-sha256 "$FAMILY_PIN" \
  --report a-report.json "$A_REPORT_PIN" --report b-report.json "$B_REPORT_PIN" --out summary.json
lurescope audit-family verify --family family.json --expected-family-sha256 "$FAMILY_PIN" \
  --report a-report.json "$A_REPORT_PIN" --report b-report.json "$B_REPORT_PIN" --out summary.json
```

Retain the returned `summary_sha256` separately. Verification rebuilds the
summary and checks the exact retained bytes without writing. The coordinator
checks plan correspondence, site arithmetic, event accounting and totals
without a model, network or LureBench installation. Site report **creation**
still requires a compatible producer; use the paired source versions.
Success exits 0; invalid evidence or arguments exit 2.

Work in a trusted, quiet private directory. Use regular single-link files,
mode 0600 on POSIX, no symlinks, a filesystem supporting hard links and
fresh output names for creation. Each family input is limited to 128 KiB.
Protect command histories, output, small counts and digests; this is not
an anonymization system.

## Reading the result

For the 100 + 900 example, all reviews clear gives an upper count of
**0 + 62 = 62 of 1,000**. One unresolved selection in B raises this to 93.
The denominator is the full registered unrouted population, not 150.
Do not extrapolate to routed items, failures, future traffic or recall.

With m sites and confidence C in basis points, each site gets an error
allowance of floor((10,000 − C) / m), at least one basis point. The
[Bonferroni inequality](https://www.itl.nist.gov/div898/handbook/prc/section4/prc473.htm)
bounds the probability that any site limit misses by the sum of these
allowances. Three sites at 9,500 use 9,834 each and guarantee at least
9,502 jointly under the design assumptions. This does not require independent
draws **between** offices. It does require a correct fixed sampling design
within each office, complete frames and reliable clearances.

The summary explicitly records `sources_verified: false`,
`disjointness_verified: false` and `randomness_verified: false`.
Arithmetic replay cannot detect a consistent but fabricated evidence set,
selective reporting, incorrect labels or repeated looks. Protect the roster,
provenance and approval records outside this workflow.
