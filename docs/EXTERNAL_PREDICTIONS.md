# Inspect results from your own detector

**Unreleased source-branch workflow; not in PyPI 0.11.0 or necessarily the hosted
lab.** LureBench now accepts strict, offline external prediction exports.
LureScope displays their import receipts and existing comparison reports locally.
Neither tool needs the detector's credentials or performs new inference.

For multiple executions of the same cases, the paired source branch now provides
[explicit repeated-trial accounting](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/REPEATED_TRIALS.md).
It preserves errors, abstentions and pending slots without flattening trials into
the single-outcome cache. Its bounds concern unfinished scheduled work, not future
reliability. LureScope's local [repeated-trial view](EVIDENCE_EXPLORER.md#repeated-trial-report-claims)
checks displayed arithmetic and shows per-trial counts, but cannot verify source
bindings or case membership. Use the producer's `verify-trials` CLI and retain
the evidence alongside the approved pilot.

## Try it with synthetic data

In a reviewed LureBench checkout and development virtual environment
(installation may fetch build tooling; the tutorial itself is offline):

```sh
python -m pip install -e .
python scripts/run_prediction_demo.py --out ./prediction-tutorial
lurebench verify-predictions --dataset ./prediction-tutorial/messages.jsonl \
  --predictions ./prediction-tutorial/candidate-predictions.json \
  --bundle ./prediction-tutorial/candidate
lurebench verify-panel --dataset ./prediction-tutorial/messages.jsonl \
  --plan ./prediction-tutorial/plan.json --report ./prediction-tutorial/report.json
```

Run the matching LureScope checkout locally using the
[Quickstart](../README.md#quickstart). In **Evidence JSON**, open:

- `prediction-tutorial/candidate/import.json` for declared detector identity,
  scored/abstained counts, unique text entries and source/cache byte digests;
- `prediction-tutorial/tutorial.json` for the explicitly labeled synthetic
  paired comparison, shared answered cohort and missing-outcome bounds.

The tutorial's scores are label-based fixtures, **not measured detector quality**.
For real data, use the producer's
[external-prediction contract and walkthrough](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/EXTERNAL_PREDICTIONS.md).
A narrow, unreleased [Inspect probability bridge](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/INSPECT_BRIDGE.md)
now converts reference-tested Inspect 0.3.291 single-epoch JSON exports before
this workflow. It requires explicit probability semantics and complete evidence;
general vendor log parsing is not claimed. A correctness or safety grader score
is not automatically a fraud probability. Run `verify-inspect-predictions` against
the retained original log before importing, then keep the existing import and
panel replay checks. LureScope does not parse or authenticate Inspect logs.

For repeated epochs, the matching local LureBench source additionally offers
`convert-inspect-trials` and `verify-inspect-trials`. Its separate declared
0.3.291 profile binds a predeclared trial plan and preserves the complete
case/epoch grid, including native sample errors without scores; it does not use
aggregate epoch means. Follow the “Individual epochs into a trial study” section
in the producer's `docs/INSPECT_BRIDGE.md`, then `evaluate-trials` and
`verify-trials`. Partial runs, unscored sentinels and unsupported failure semantics
reject rather than disappear. These bundles are **not** prediction-import
receipts or source-verified browser evidence; retain them separately. The browser
accepts the downstream `lurebench-trial-report-v1` from `evaluate-trials`, not the
Inspect log, conversion bundle or plan. No installed public-producer compatibility,
Inspect runtime execution or deployment approval is added by this workflow.

The matching producer also offers `compare-trials` and
`verify-trial-comparison` for two full grids on the same dataset, task, threshold
and trial count. That source-based comparison retains case IDs, labels and
separate new/recovered patterns, including unresolved pending evidence; it does
not pair trial ordinals or infer significance. Follow the producer's
`docs/REPEATED_TRIALS.md`. The comparison is more identifying than an aggregate
trial report and is **not supported by this browser view**. Keep it private and
use the producer's CLI replay rather than renaming its schema for display.

## What this view does and does not verify

### Development regressions (unreleased paired producer)

For a smaller, repeatedly reused development suite, the matching LureBench source
now provides `prepare-regressions`, `check-regressions` and
`verify-regressions`. In that checkout, run:

```sh
python scripts/run_regression_demo.py --out ./regression-tutorial
lurebench verify-regressions --dataset ./regression-tutorial/cases.jsonl \
  --plan ./regression-tutorial/plan.json \
  --predictions ./regression-tutorial/predictions.json \
  --report ./regression-tutorial/report.json
```

The tutorial intentionally retains one mismatch and one abstention among six
synthetic cases. Verification returns exit **1** with `matches_replay: true`:
the failing result reproduced; it did not become a pass. No model was tested.
For a real detector, provide complete external fraud probabilities under a fixed,
declared context and threshold. Pending/error/missing rows invalidate the run;
they are not silently dropped or converted into negative predictions.

LureScope does not natively parse these new regression report schemas. Keep them
as separately verified development evidence; do not load them as a Pilot Gate,
LureEval receipt or held-out accuracy result. The full contribution contract is
in the local LureBench `docs/COMMUNITY_RESEARCH_ROADMAP.md`, under
“Development regression cases (unreleased).” Both producer corpus builders reject
explicitly marked regression records, but removed or incomplete provenance can
bypass that guard; it is not a contamination-proof testbed.

### Score the bundled detector locally (unreleased)

With reviewed matching LureScope/LureBench source installations, the local
detector can produce the predictions itself:

```sh
lurescope regressions run --dataset ../lurebench/data/samples/regression.jsonl \
  --threshold 0.5 --out ./local-regression-run
lurescope regressions verify ./local-regression-run
```

The example path assumes adjacent checkouts. This command is not available with
the published Bench 0.11.0 dependency: it refuses missing producer capabilities,
without falling back to another scoring path or installing packages. Use a
separate research installation; do not disable production policy enforcement.
`bound`, `risk_controlled_bound` and invalid enforcement settings reject before
input reading or model loading. There is no provider, endpoint, credential, model
download or custom-model option.

The command uses the bundled hash-pinned, data-only TF-IDF model with raw case
text only. It does **not** apply deployed policies, a configured policy threshold,
email-header context, HTML extraction, normalization defenses or mailbox routing.
The explicit threshold is a development criterion, not a calibrated deployment
setting. A private source snapshot is validated and scored; labels and metadata
are withheld from the scoring object's interface, then used separately for grading.
That separation is not proof of training-data independence or prevented leakage.

The automatic prediction context binds the exact model artifact, portable
inference source, scoring-wrapper source and declared runtime. Verification loads
the current bundled model and recomputes every score and report, then compares
complete bytes. Changes to any bound identity, dataset, prediction or report
reject. Reverification requires the same code/runtime identity; it is not a
cross-platform tolerance check or a new independent stochastic trial. For review
without rerunning a model, use the producer's `verify-regressions` against the
retained files; that verifies grading, not the origin of supplied scores.

The bundle contains `cases.jsonl`, `plan.json`, `predictions.json`,
`report.json` and `run.json`. **It includes unredacted input text and metadata.**
Synthetic flags, licensing and review states are declarations, not authenticated
facts or automatic privacy screening. Do not upload bundles to issues, public
viewers or third parties without permission and review.

On POSIX the directory/files are private (`0700`/`0600`), and verification
rejects more permissive modes, symlinks, missing files and extra entries. Windows
ACLs require separate operator review. Inputs/artifacts are bounded; the producer's
1,000-case, 4 MiB dataset and 64 KiB line limits apply, with 4 MiB per artifact and
64 KiB for the run record. Trusted ancestors and quiescent bundles are required.
Computation and replay happen in private temporary staging before the new output
directory is created. Publication is record-last, not an atomic directory
transaction: an I/O failure can leave a partial directory, which verification
rejects and a retry will not overwrite.

Exit **0** means every declared case expectation met; **1** means a complete,
replayable run with at least one mismatch; **2** means invalid/incomplete evidence
or a rejected operation. At threshold 0.5, the local November 30 run matched five
of six illustrative labels and flagged the synthetic security reminder as fraud.
That preserved mismatch is a development observation, not a false-positive-rate
estimate or a reason to tune this tiny cohort until it passes.

NIST's [AI RMF Measure guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
emphasizes matching measurements to purpose and documenting what remains
unmeasured. Here, operational generalization, label validity, adversarial
robustness and agency suitability remain unmeasured. The unsigned bundle provides
local consistency, not issuer identity, trusted time, actual-execution attestation
or a government approval. A complete self-consistent replacement is not
detectable as forgery.

### Review changes across retained regression runs

With the matching unreleased producer, compare two local run bundles without
loading either model:

```sh
lurebench compare-regressions --dataset baseline-run/cases.jsonl \
  --baseline-plan baseline-run/plan.json --baseline-predictions baseline-run/predictions.json \
  --candidate-plan candidate-run/plan.json --candidate-predictions candidate-run/predictions.json \
  --out change-review.json
lurebench verify-regression-comparison --dataset baseline-run/cases.jsonl \
  --baseline-plan baseline-run/plan.json --baseline-predictions baseline-run/predictions.json \
  --candidate-plan candidate-run/plan.json --candidate-predictions candidate-run/predictions.json \
  --report change-review.json
```

Both runs must bind the same exact case bytes and threshold. The report retains
new failures, recoveries, continuing failures and all abstention transitions,
including separate benign/fraud breakdowns. An improved total cannot cancel a
newly broken case. Exit 1 retains any candidate failure even if replay matches;
exit 2 means invalid input or failed replay. No new failures is not the same as
all expectations met, and neither is deployment approval.

This compares **supplied predictions**, not model execution: it does not verify
either `run.json`, validate an old runtime, or reconstruct old model probabilities.
Use `lurescope regressions verify` in each run's matching trusted runtime for
that separate check. No browser support, policy enforcement or held-out claim
is added. See the producer's
[change-review limits](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/COMMUNITY_RESEARCH_ROADMAP.md#compare-candidate-changes-without-cancelling-new-failures).

### Existing browser boundary (unchanged)

The browser checks the receipt's shape, digest formatting and count consistency.
It displays **Import claim · unverified**, never a deployment pass. It does not
read the underlying dataset/cache, rehash their bytes or authenticate a vendor.
Use `lurebench verify-predictions` against retained original sources, then
`verify-panel` against the declared analysis plan. These are same-implementation
reproduction checks, not independent authentication or scientific validation.

File contents are parsed locally; the explorer does not upload them. Import
receipts exclude message bodies, IDs and per-message scores, but their names and
unsalted hashes may still be identifying. Keep private templates and caches out
of public issues. Scores, semantics, experiment context and detector identities
remain self-reported. Coverage is not representative sampling, and repeated
cache replay is not a fresh model trial.

The producer's [research and community roadmap](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/COMMUNITY_RESEARCH_ROADMAP.md)
explains the primary-source research, current gaps and acceptance criteria for
native adapters, independent pilots and consented regression cases.
