# Did the right cases reach review?

**Unreleased · offline · one frozen Shadow Inbox run.** A reviewer who sees
only alerts cannot know how much fraud the system missed. Combine the
random audit of low-tier cases with a separate log for **every** referral.
This gives ranges for the referral decision, not the outcome of an
investigation, the correctness of a payment, or the effect of enforcement.

The [GAO discussion of fraud analytics](https://files.gao.gov/reports/GAO-25-108412/index.html)
illustrates why both missed cases and false alarms matter. This exercise
uses email triage, not benefit eligibility or payment decisions. It does
not show deployment readiness or agency endorsement.

## Try eight aggregate values

Download the [standalone worksheet](../lurescope/static/referrals.html)
as raw HTML from a trusted checkout or copy it from this unreleased build:

```sh
lurescope referral-worksheet --out ranges.html
```

Choose a new filename in a trusted directory on a POSIX filesystem supporting
hard links. The copy command reports its byte length and SHA-256 digest. Open
the file in a modern browser with JavaScript and BigInt. The worksheet needs
no server, account, model or other files. It has no upload, network, storage
or export feature. Use a trusted device; browsers, extensions, printouts and
screen sharing are outside that boundary. Treat small counts as sensitive.

1. Choose **Try synthetic counts**. Of 900 unflagged cases, 50 were drawn
   uniformly without replacement. All 50 were cleared. Of 100 referrals,
   18 were fraud, 72 legitimate and 10 unresolved.
2. At 9500 basis points (95%), the missed count is **0 to 50**, not
   necessarily zero. The legitimate referrals number **72 to 82**.
   The fraction of fraud referred could be as low as **9/34**.
3. Change **Unresolved in sample** to 1 and recalculate: the upper count
   increases to **80**. A missing decision is not a clean review. Select
   **Clear all** to empty the worksheet.

Use one complete period, up to 1,000 cases in each queue. The unflagged
population and its sample must both be nonempty. A rate without a denominator
is undefined, not zero. The worksheet cannot verify the sampling process,
confirm labels, detect omitted cases or authenticate an audit. For reviewable
evidence, use the logged workflow below.

## Replay a synthetic audit

Try this with the paired sources from the LureScope checkout, using a new
private directory:

```sh
PYTHONPATH=.:../lurebench .venv/bin/python scripts/run_routing_demo.py --out ./routing-demo
```

The synthetic exercise compares no low-tier decisions with a partial review
on the same draw. Its local pins illustrate replay only; keep real approvals
separate from the files being checked.

## 1. Approve one protocol before looking at results

Define the population and duplicates, fraud criteria, permissible evidence,
review dates and treatment of uncertainty. In this workflow, **high** and
**review** mean referred; **low** means not referred. Investigate processing
failures separately. Do not change these definitions after seeing results.

Follow [the single-queue protocol](UNROUTED_AUDIT.md) to register the plan,
witness a single fixed-size draw, retain the sample log and verify the
aggregate report. The draw must be uniform without replacement from the
full low-tier population. Keep the plan, draw, log and report pins in a
protected register. Creating the report requires the paired producer.

## 2. Record referrals in their own log

On an authorized private terminal, keep the output outside the pilot:

```sh
lurescope audit-unrouted record-routed ./shadow-pilot \
  --plan plan.json --expected-plan-sha256 "$PLAN_PIN" \
  --draw draw.json --expected-draw-sha256 "$DRAW_PIN" --out routed.jsonl
```

This prompts for the entire referred population in sorted case-ID order,
not the low-tier sample. Use the approved mapping and evidence, not the
score, to label each case. Enter **f** for fraud, **b** for benign, **u**
for uncertain, **s** to skip or **q** to save early. Ctrl-C cancels without
saving. Use a new output filename and add
`--previous routed.jsonl --expected-previous-sha256 "$PREVIOUS_PIN"` to resume
missing decisions. The receipt's `sample` here is the full referral count.

Retain the final approved `labels_sha256` as `ROUTED_PIN`. Even with no
referrals, retain a distinct empty private file. No reviews means missing,
not benign. Never substitute the pilot's analyst log, reuse the sample
file or merge the two queues. Each dedicated log must be single-link,
mode 0600 on POSIX, at most 4 MiB and at most 10,000 events. The last
physical event for each case controls. Retain the original history.

## 3. Reconcile both queues, read-only

```sh
lurescope audit-unrouted routing ./shadow-pilot --plan plan.json --draw draw.json \
  --labels sample-log.jsonl --report report.json --expected-report-sha256 "$REPORT_PIN" \
  --routed-labels routed.jsonl --expected-routed-labels-sha256 "$ROUTED_PIN"
```

The approved report carries the plan, draw and sample-log digests. The
command checks those exact files against the frozen frame, reviews and
sample arithmetic without calling the producer. Compare the retained pins
to your authoritative register: a consistent old bundle does not reveal
later changes. The separate referral pin prevents an unnoticed switch of
the approved log. Success exits 0; invalid inputs exit 2. No pilot, gate or
review files are written. Output omits identifiers, paths and digests;
even small aggregate counts may be sensitive.

## Read the denominators

Look at `frame`, `sample_reviews` and `routed_reviews` before interpreting
`result`. Only processed, unique cases are covered. Counts exclude copies
and failures. There must be at least one low-tier case.

- **Referral recall:** of fraud cases, what fraction reached review?
- **False-positive rate:** of benign cases, what fraction reached review?
- **Precision:** of referrals, what fraction were fraud? If no cases were
  referred, this is undefined, not zero.

For example, of 100 referrals suppose 18 are confirmed fraud, 72 benign
and 10 unresolved. Another 900 cases were not referred and a random 50
were all cleared. At 95% confidence the low-tier audit's upper count is
50. The referral recall range is **9/34 to 1**, not a measured 100%.
Between 72 and 82 referrals could involve benign cases, corresponding to
a false-positive rate of 2/27 to 41/466. Precision is 9/50 to 7/25.

The counts jointly allow the unknown status of every missing or uncertain
review. All ranges rely on the same upper bound for missed cases; extremes
need not occur together. When `undefined_possible` is true, a class could
be absent. Endpoints concern only completions with a nonzero denominator;
two null endpoints mean the rate is never defined. Both positive and
negative final judgments must be accurate. Replay cannot establish that,
complete collection, provenance or an honest draw. See the paired
LureBench guide `docs/ROUTING_BOUNDS.md` for the count-only calculation.
