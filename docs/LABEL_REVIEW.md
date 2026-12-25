# Compare reviews before treating labels as evaluation evidence

Unreleased source-branch feature. This workflow compares two retained Shadow
Inbox analyst logs against the same cohort, preserves missing/uncertain decisions,
and produces a queue for human review. It does not decide which reviewer is right,
authenticate reviewers, enforce blinding, or approve a deployment.

If you received an individual LureBench assignment instead, follow the
[private terminal review](REVIEW_ASSIGNMENT.md) guide. Its reply uses
per-assignment tokens, not Shadow case IDs. The formats are not interchangeable.

## Why this matters

[NIST's AI RMF measurement guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
emphasizes documented measurement processes, context and validity. Research on
[human label variation](https://arxiv.org/abs/2211.02570) cautions against treating
all disagreement as noise or assuming a single unquestionable ground truth.
Our practical response is to expose review coverage and disagreement before
using labels to judge a detector. This is not NIST endorsement or conformance.

Two reviewers can agree and still both be wrong. A high agreement fraction is
not detector accuracy, label validity, statistical independence, or proof that
the chosen taxonomy fits the mission.

## Try the synthetic example

From a checkout installed with its dependencies:

```bash
python scripts/run_label_review_demo.py --out ./synthetic-review-example
lurescope shadow verify-label-comparison \
  ./synthetic-review-example/synthetic-pilot \
  --first ./synthetic-review-example/first-review.jsonl \
  --second ./synthetic-review-example/second-review.jsonl \
  --out ./synthetic-review-example/review-comparison
```

The script accepts no mailbox input. It uses the packaged synthetic pilot and
deliberately creates one conflicting label, one uncertain label, and one missing
review. The comparison remains `incomplete`, with three cases requiring review;
its read-only replay succeeds. The original pilot's labels and signed evidence
remain unchanged. These are scripted toy judgments, not independent human reviews
or a measurement of annotation quality.

## Use an approved organizational cohort

1. Agree on the meaning of fraud, benign and uncertain, the review evidence that
   is permitted, the sampling frame, and an adjudication process **before** looking
   at detector results. Record those decisions through your organization's process.
2. Use one retained Shadow Inbox cohort. Case IDs from separately rerunning ingestion
   are different; do not join unrelated runs by row position or message similarity.
3. Collect two separate logs using the existing [analyst event format](SHADOW_INBOX.md#record-analyst-decisions).
   Each JSONL event has exactly `schema`, `schema_version`, `labeled_at`, `case_id`,
   `label`, and `reason_code`; no free-text rationale or reviewer name is accepted.
   Use an approved secure channel for the underlying message and supporting evidence.
   Keep model results and the other reviewer's decisions out of that channel if
   blinded review is required. This CLI does **not** establish access separation.
4. Preserve each log. Corrections append a new event; the last physical event for
   a case controls that log, not the largest self-reported timestamp. An existing
   empty file means no decisions; a missing/unreadable file is an error, not an
   empty review. The two source logs must use the same original cohort IDs.
5. Compare without modifying either log or the pilot:

   ```bash
   lurescope shadow compare-labels ./shadow-pilot \
     --first ./first-review.jsonl --second ./second-review.jsonl \
     --out ./review-comparison
   ```

6. Inspect `comparison.json` and, privately, `review-queue.json`. Resolve gaps using
   the pre-agreed human process and appropriate independent evidence. Preserve
   uncertainty when a decision cannot be justified. Do not force agreement to
   improve a metric. This command never writes an adjudicated label automatically.
7. After authorized adjudication, record the decision separately using the existing
   `lurescope shadow label` workflow. Retain the original reviewer logs and prior
   reports. That separate label command refreshes pilot reports/gates and can make
   older signed/exported artifacts stale; rebuild and reverify dependent evidence
   through the normal workflow rather than editing it in place.
8. Reproduce a retained comparison with the exact original sources:

   ```bash
   lurescope shadow verify-label-comparison ./shadow-pilot \
     --first ./first-review.jsonl --second ./second-review.jsonl \
     --out ./review-comparison
   ```

## Reading the result

The 4×4 matrix uses first-review labels as rows and second-review labels as columns:
`fraud`, `benign`, `uncertain`, `missing`. Every processed case occurs exactly once.
Failed processing cases are counted separately and cannot receive review events.
Duplicate case IDs or input indices in the bound cohort are rejected, even if an
unsigned summary digest has been updated to match.

`matching_label_fraction` includes matching uncertain labels, with both-reviewed
cases as its denominator. `matching_binary_label_fraction` includes only pairs
where both decisions are fraud/benign. Both carry explicit numerator/denominator;
an empty denominator produces `null`, never perfect agreement. Coverage, binary
disagreements and pairs involving uncertainty are reported alongside those ratios.
There is no kappa estimate, population confidence interval or accuracy claim.

| State | Meaning |
|---|---|
| `not_evaluable` | No processed cases exist, even if failure records exist |
| `incomplete` | At least one processed case lacks one or both reviews |
| `needs_adjudication` | Every processed case has two reviews, but some disagree or are uncertain |
| `concordant` | Every processed case has matching binary labels; correctness remains unverified |

The queue includes missing, uncertain and disagreeing cases, with fixed reason
codes. Two uncertain decisions still require review. Raw-identical logs are flagged;
different bytes do not prove different or independent reviewers. No reviewer
identity or blinding claim is inferred from a filename, timestamp, or log hash.

Comparison exit codes: **0** concordant, **1** any other valid state, **2** invalid
sources/output or I/O failure. Code 0 is not a processing-success or deployment
gate; inspect the separate failed-input count. Replay exits **0** for exact
reproduction of any state, **1** for changed report/queue bytes, **2** for invalid
or unavailable source/artifact input. Replay never repairs files.

## Evidence, privacy and resource boundaries

The new output directory is mode `0700` and files are `0600` on POSIX, without
overwriting an existing destination. `comparison.json` contains aggregate counts
and SHA-256 bindings to the exact parsed run, summary, manifest and two logs.
`review-queue.json` binds the exact comparison bytes and contains opaque case IDs
and the two decisions, not message bodies, scores, free text or reviewer identities.
The aggregate omits case IDs, but small counts and hashes can still be identifying.
The queue is sensitive operational data, not an anonymous public dataset.

Run/summary inputs are limited to 2 MiB each, manifest to 16 MiB/1,000 events,
each log to 4 MiB/10,000 events, and each result to 1 MiB. Strict decoding rejects
ambiguous JSON and malformed fields. Intake and output-size failures occur before
publication; an I/O failure during publication may leave a partial **new** directory.
No partial output is returned as a successful result. Use a new destination after
inspection instead of silently overwriting retained files.

Readers hash the same buffers they parse, but this is not an atomic multi-file
snapshot, multi-writer protocol, authenticated log, trusted timestamp, rubric
preregistration, signature check of the source proofs, or verified review history.
Use quiescent, access-controlled directories with trusted ancestors. The published
[report](../spec/label-comparison-v1.schema.json) and
[queue](../spec/label-review-queue-v1.schema.json) schemas describe structure;
read-only replay is what checks this implementation's derived semantics.
