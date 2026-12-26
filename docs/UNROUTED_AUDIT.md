# Audit the messages that did not trigger review

**Unreleased · offline · one fixed Shadow Inbox run.** How much fraud could
be in the queue your team normally never sees? Freeze the low-tier queue,
draw once without replacement and register the results separately from
[pilot labels](SHADOW_INBOX.md). Missing and uncertain judgments count as
possible fraud. The upper limit covers the **whole frozen low-tier queue**,
including the sample. It is not recall, a prediction for future mail, or a
pass for [Pilot Gate](PILOT_GATE.md).

If the question is how many fraud cases reached review or how many legitimate
cases were referred, use the separate [two-queue assessment](ROUTING_AUDIT.md).
It requires additional evidence about the referred population.

## Try it without mail

Use matching source builds. The [installed producer diagnostic](PRODUCER_COMPATIBILITY.md)
must support all 14 v5 checks for a paired evaluation. The current public
LureBench 0.11.0 dependency lacks the new math; there is no fallback.
For adjacent trusted checkouts with an existing LureScope development environment,
run from the LureScope root:

```sh
PYTHONPATH=.:../lurebench .venv/bin/python -m lurescope.compatibility
PYTHONPATH=.:../lurebench .venv/bin/python scripts/run_unrouted_audit_demo.py --out ./sample-demo
```

This uses the synthetic operational pilot. One unique case is unrouted.
Its scripted uncertain review yields **zero confirmed, one unresolved, upper
total one**. The demo verifies the draw and report and rechecks the original
pilot. Its local `pins.json` illustrates the steps; files in the same directory
are not independent trust anchors. A one-case census says nothing about model
quality. The following commands assume the paired entry points are installed.

## 1. Freeze the frame and budget

Keep the original approved export, case mapping and adjudication process
inside the authorized system. Shadow Inbox does not retain source paths.
An authorized integrator can use `run_shadow_inbox(...).inbox.items` at
ingestion to associate `case_id` and `source` in that system. The CLI's run
summary is **not** such a mapping. If linkage is unavailable, do not guess
from filenames, row order, similar text or a second run. Stop or leave the
case unresolved. Do not circulate the raw export or the scoring manifest.

The population is all processed, unique `low` cases, not all deliveries.
The plan records candidate, removed duplicate, failed, routed (high/review)
and unrouted counts separately. Investigate failures outside this audit;
unknown risk there is not bounded. No unrouted cases means no audit.
The Shadow limit is 1,000 candidates. Keep unmodified copies of
`shadow-run.json`, `summary.json` and `manifest.jsonl`. The CLI checks their
binding, indices, routing counts and case identities. This does not prove
complete collection, correct deduplication, score provenance or authenticity.

For example, with 1,000 unrouted cases, find the minimum sample that could
give a 95% upper limit of ten cases **if every sampled case is cleared**:

```sh
lurebench audit-size --population 1000 --max-total 10 --confidence-bps 9500
```

This returns **238**. Use the actual frame size and an independently approved
target, not the example. Before drawing, fix eligibility, the binary definition
of fraud, case linkage, reference evidence, adjudication rules, cut-off time,
confidence, sample size and handling of nonresponse. Protect the protocol
digest in a separate approval record. All pins below are independently retained
64-character lowercase SHA-256 hex strings, never taken from the input being
checked. The plan binds the declared protocol digest, not its contents.

## 2. Register the plan and witness the single draw

Work in a trusted private local directory outside the pilot. Use private
regular files (0600), a quiet workspace with no concurrent writers, and a
filesystem supporting hard links. Every writer requires a new destination.
Keep command history, case IDs, logs, digests and small counts private.

```sh
lurescope audit-unrouted plan ./shadow-pilot --sample 238 --confidence-bps 9500 \
  --protocol-sha256 "$PROTOCOL_PIN" --out plan.json
```

Register the printed `plan_sha256` as `PLAN_PIN` before the draw. Check the
frame counts and that the protocol is the one approved. Sample size must
be positive and at most the unrouted count. Confidence is 1–9,999 basis
points, default 9,500. Do not inspect outcomes to select the design.

```sh
lurescope audit-unrouted draw ./shadow-pilot --plan plan.json \
  --expected-plan-sha256 "$PLAN_PIN" --out draw.json
```

Witness the draw and register `draw_sha256` as `DRAW_PIN` **before review**.
The private draw contains selected IDs and an exact transcript. Starting with
sorted eligible case IDs, step i swaps slot i with slot i plus an independent
uniform offset in [0, N−i). The first n slots are selected. Replay reconstructs
the selection from those offsets, without new randomness:

```sh
lurescope audit-unrouted verify-draw ./shadow-pilot --plan plan.json \
  --expected-plan-sha256 "$PLAN_PIN" --draw draw.json --expected-draw-sha256 "$DRAW_PIN"
```

The receipt cannot prove randomness or rule out discarded draws. Log failed
attempts externally. Do not redraw, replace difficult cases, stop on a
favorable result, or expand the sample after inspecting outcomes. A curated,
clustered or repeatedly selected sample invalidates this interpretation.

## 3. Record the approved judgments

Use a trusted, unrecorded terminal. The operator sees one random case ID
at a time, never message text, model scores or paths. Obtain judgments
through the independently authorized process. Even without displaying scores,
membership in this audit can reveal the tier; the tool does not enforce
blinding. Keep adjudicators separate from routing information.

```sh
lurescope audit-unrouted record ./shadow-pilot --plan plan.json \
  --expected-plan-sha256 "$PLAN_PIN" --draw draw.json --expected-draw-sha256 "$DRAW_PIN" \
  --out sample-log.jsonl
```

Use **b** for cleared benign, **f** for confirmed fraud, **u** for uncertain,
**s** to skip (missing), or **q** to save early. Ctrl-C during input cancels
without saving. To resume, run the same command with a **new** output path,
adding `--previous sample-log.jsonl --expected-previous-sha256 "$PREVIOUS_PIN"`.
Use the separately retained `labels_sha256` of that previous log. Resume keeps
all events and prompts only for missing cases, not uncertain ones.

The log is a dedicated [Shadow analyst event log](SHADOW_INBOX.md#record-analyst-decisions).
The terminal uses reason code `other`. Approved integrations may use the same
bounded JSONL format, including append-only corrections. Only selected IDs
are allowed. The last physical event per ID wins, not the largest timestamp.
An empty **existing** log means no reviews. Missing files are errors.
The log must have a single link, mode 0600 on POSIX, at most 10,000 events
and at most 4 MiB. Never use the pilot's own log or the `shadow label` command
for this exercise. No pilot labels, gates or signed exports are refreshed.

At the preregistered close, protect the **final approved** `labels_sha256` as
`LABELS_PIN` together with the plan and draw pins. Reject superseded logs and
retain the correction history. A consistent old set of files and pins cannot
reveal that a newer adjudication exists. Version control and custody of the
authoritative record are essential.

## 4. Compute and verify the bound

```sh
lurescope audit-unrouted report ./shadow-pilot --plan plan.json \
  --expected-plan-sha256 "$PLAN_PIN" --draw draw.json --expected-draw-sha256 "$DRAW_PIN" \
  --labels sample-log.jsonl --expected-labels-sha256 "$LABELS_PIN" --out report.json
lurescope audit-unrouted verify ./shadow-pilot --plan plan.json \
  --expected-plan-sha256 "$PLAN_PIN" --draw draw.json --expected-draw-sha256 "$DRAW_PIN" \
  --labels sample-log.jsonl --expected-labels-sha256 "$LABELS_PIN" --out report.json
```

Use the final approved filename if you resumed. Verification is read-only
and requires an exact byte match. Success exits 0; invalid evidence, a
mismatch or unavailable producer support exits 2. Store the report digest
outside the working directory. A successful replay is a consistency check,
not a signature, a trusted timestamp or evidence of correct labeling.

The report counts confirmed fraud, benign, uncertain, missing, total events
and revisions. Its upper fraction has the **entire unrouted population** as
denominator. For 238 reviewed selections out of 1,000, zero confirmed and no
gaps give a 95% upper count of ten. One unresolved case raises it to 17. If
none are cleared, the upper count is the full population.

The paired producer inverts the exact [hypergeometric lower tail](https://stat.ethz.ch/R-manual/R-devel/library/stats/html/Hypergeometric.html)
using the confirmed plus unresolved count. See LureBench's
`docs/FINITE_AUDIT.md` for the formula and proof. Over repeated fixed-size
uniform draws from this same population, coverage is at least the nominal
level **if cleared cases truly are benign**. This is not a probability about
this particular answer. No assumption that missing reviews occur at random
is needed, but a wrong clearance can invalidate the bound. Separate audits
do not imply a joint guarantee. To cover multiple disjoint offices, follow
[the family audit procedure](AUDIT_FAMILY.md) **before any draws**.
For monitoring a stream over time, review
[the distinct anytime monitoring protocol](ANYTIME_MONITORING.md).

## 5. Check the math without disclosing the draw

If an oversight team is authorized for aggregate results but not case IDs,
give it just the private `report.json` and convey its approved digest through
an independent protected channel. Even this file contains sensitive counts
and linkable hashes. Do not publish it.

```sh
lurescope audit-unrouted inspect --report report.json --expected-report-sha256 "$REPORT_PIN"
```

Inspection needs neither LureBench nor the private sources. It checks the
exact file digest before parsing, the report structure, cohort and event
accounting, unresolved count, fraction and the numerical endpoint. It returns
`aggregate_arithmetic_only` with `sources_verified` and `randomness_verified`
both false, even on success. A consistent invented study can pass inspection.
Use `verify` with all original sources and their registered digests for replay.

The check is also mandatory during report generation and replay. For a
population of N with K events and a fixed sample of size n, independently
count where the K events could be located. Of the `choose(N,K)` placements,
`choose(n,j) × choose(N−n,K−j)` have j events inside the sample. Sum
through the observed possible count. The resulting fraction must exceed
alpha at the reported upper total, and be at most alpha one count higher
(unless the bound is N). This exact integer calculation checks both ends of
the cutoff without running the producer's search or using floating point.

### How dependent is the result on correct clearances?

Supply the previously approved maximum **count**, not a percentage:

```sh
lurescope audit-unrouted inspect --report report.json --expected-report-sha256 "$REPORT_PIN" \
  --max-total 10
```

The optional `margin` field leaves the original bound untouched. For example,
if 500 of 1,000 cases were sampled, none confirmed and one unresolved, the
95% upper count is seven. One additional mistaken clearance still leaves
the limit within ten (`last_within: 1`). Two put it over
(`first_exceeding: 2`, `upper_at_first_exceeding: 12`). All missing and
uncertain cases are already counted; only recorded clearances are varied.
LureBench's `audit-margin` computes the same quantities from counts.

A first excess of zero means the original limit already exceeds the target
and `last_within` is null. A target equal to the whole population cannot
be exceeded, so both excess fields are null. This calculation cannot tell
you how many clearances were wrong. It does not authenticate the target,
establish label accuracy, or replace independent review. The original
report bytes, review log and registered plan remain unchanged.
