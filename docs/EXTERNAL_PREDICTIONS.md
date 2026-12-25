# Inspect results from your own detector

**Unreleased; use matching reviewed source checkouts.** The public LureBench
0.11.0 lock still fails the [14-check v5 gate](PRODUCER_COMPATIBILITY.md).
Do not assume hosted support. LureBench accepts offline external prediction exports.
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

The paired producer also offers unreleased `prepare-trial-slices`,
`evaluate-trial-slices` and `verify-trial-slices` commands for declared operational
groups such as language or channel. They retain missing, invalid and unlisted
attributes, empty expected groups and every trial outcome. See the producer's
`docs/REPEATED_TRIALS.md` for the declaration and source-replay procedure. The
converted outcomes from the local handoff evaluator below can be used directly;
no new scoring is needed. Keep slice reports private: small groups, declared
values and hashes are not anonymized. This descriptive workflow does not establish
fairness or deployment safety. The unreleased LureScope browser now displays
[single-study group reports](EVIDENCE_EXPLORER.md#operational-group-report-claims),
including coverage gaps, with neutral reported/unverified status. It checks
aggregate accounting, not source membership or hashes; use the producer CLI for
exact replay.

For two runs, the producer's `compare-trial-slices` and
`verify-trial-slice-comparison` additionally require the same dataset, task,
threshold, trial count and ordered group declaration. They preserve newly
worsened cases separately from recoveries within each group, including when
the pooled score improves. Use both original plans, both outcome files and both
slice declarations; changed cohorts are rejected, not silently intersected.
This comparison is also private and descriptive. The unreleased browser now
[displays group comparisons](EVIDENCE_EXPLORER.md#cross-run-operational-group-comparison-claims)
without authenticating their sources or selecting a winner.

## Private review bundles

Both Bench bundles retain **unsanitized messages, labels, identifiers and
metadata**. Only approved reviewers may receive them. Neither is a label-withheld
supplier handoff or browser upload. Keep the directories and CLI output private.
Both exports require `--include-private-source` even for synthetic data, an exact
retained report and a new output directory under a trusted existing parent.

- **Reference labels (eight files):** `export-label-review` retains the dataset,
  two plans, two outcome files, reviewer evidence, `report.json` and `manifest.json`.
  Specify `--kind sensitivity` for counts or `--kind rates` for conditional rates
  on both export and verification. See Bench's `docs/LABEL_REVIEW_BUNDLE.md`.
- **Operational groups (nine files):** `export-trial-review` retains both slice
  declarations instead of reviewer evidence. Neither Bench group command takes
  `--kind`. See the paired producer's `docs/TRIAL_REVIEW_BUNDLE.md`.

From the matching LureBench checkout and environment, try offline source replay:

```sh
python scripts/run_label_review_demo.py --out private-labels
lurebench verify-label-review --kind sensitivity --bundle private-labels/sensitivity
lurebench verify-label-review --kind rates --bundle private-labels/rates
python scripts/run_trial_review_demo.py --out private-groups
lurebench verify-trial-review --bundle private-groups/review
```

For a delivery, preserve private permissions and run `lurescope check-review-transfer`
with `--bundle`, the expected `--kind` (`sensitivity`, `rates` or `groups`) and
`--expected-manifest-sha256` set to the export's separately protected
`manifest_sha256`, never a digest from the delivery. This checks bytes only
(see the [transfer checklist](REVIEW_TRANSFER.md)).
Stop on any failure. On success, run the matching Bench verifier on that directory
and compare its manifest digest with the protected expectation again.

Bench verification exits **0** for exact replay, **1** for a report or manifest
mismatch and **2** for invalid inputs, unsafe layout or access/size failures.
Replay does not authenticate execution or waive incomplete-review stop conditions.
Open only `report.json` in the local viewer; it remains reported/unverified.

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

For failures becoming more frequent on already-failing cases, add the producer's
`--count-changes` flag to `compare-trials`. The opt-in v2 report retains separate
per-case count changes in wrong/correct responses, errors, abstentions and
no-decisions, with marginal bounds for pending slots and class-specific direction
counts. Equal accuracy or unchanged binary patterns can still hide these changes.
Default v1 reports remain byte-compatible and replayable. Use the matching source
producer's CLI and private retained inputs; **neither comparison version is a
browser-supported artifact**, a significance result or a deployment gate.

For an approved outside evaluator, the paired producer's
[repeated-trial handoff](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/LABEL_WITHHELD_HANDOFF.md#repeated-trial-handoff)
now offers `prepare-trial-handoff`, `verify-trial-handoff`,
`convert-trial-handoff` and `verify-trial-handoff-outcomes`. Retain the dataset,
original trial plan and private mapping plan; share only approved request/template
files. Message text remains unredacted. Returned explicit errors, abstentions and
pending slots survive the full-grid rejoin; missing coordinates reject.
Evaluate the private converted outcomes with `evaluate-trials` before using this
browser's aggregate trial-report view. The handoff request, response, mapping and
conversion receipt are **not browser-supported**. Reproduce them with the producer
CLI; no new hosted capability, independent execution or deployment approval is
established by this workflow.

## Score a label-withheld trial request offline (unreleased)

LureScope now supplies a narrow recipient for the paired producer's repeated-trial
handoff. It consumes **only the approved shared request and pending template**,
not the assessor's labeled dataset, original trial plan or secret mapping. It
uses the bundled data-only TF-IDF fraud detector; it does not load a custom model,
unpickle a model, call a provider or send messages anywhere.

This closes a local exchange/rejoin workflow, not a blind-evaluation guarantee.
The bundled detector is deterministic. Repeated equal answers are not fresh
stochastic evidence or proof of reliability; message bodies may themselves expose
labels. [Evaluation guidance distinguishing tasks and trials](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)
motivates keeping actual calls and recomputation explicit rather than treating
replayed results as new trials. Neither the guidance nor this workflow endorses
the detector's quality or suitability for a deployment.

### Declare the evaluator before preparing the handoff

On the recipient's actual reviewed installation, run:

```sh
lurescope trial-handoff describe
```

Provide the returned `detector.name` and `detector.context` to the assessor through
approved coordination. The assessor copies those exact values into
`lurebench prepare-trials --detector-name ... --context ...` before generating the
handoff. The context binds the bundled model artifact, portable implementation,
runner source and declared runtime profile. A different model, code revision or
runtime requires a newly reviewed declaration and plan; names alone do not match.
These unsigned hashes are not proof of the supplier's identity, actual execution,
trusted time, or an independent audit. No transport or external coordination is
performed by these commands.

### Run and reverify on the recipient side

Copy only approved shared files to the recipient, then use a new output directory
outside the assessor's retained handoff layout:

```sh
lurescope trial-handoff run --request request.json \
  --template response-template.json --out local-evaluation
lurescope trial-handoff verify local-evaluation
```

The request must declare the `fraud` task and this exact evaluator identity.
Provenance detection is unsupported. All records and the full pending template
are validated before scoring, including opaque IDs, text digests, exact request
bytes, complete coordinates and unchanged task semantics. Labels or other extra
record fields reject. The scorer receives a new text-only object for each call,
never the opaque ID, original metadata, truth labels or trial number.

One local scoring call is made for each coordinate, in request-record order and
ascending trial number. There is no score cache, automatic retry, silent fallback,
or extra recomputation disguised as initial-run verification. Handled scoring
exceptions become explicit `error/other` rows without their diagnostic text;
invalid or missing model probabilities become `error/invalid_output`, not invented
abstentions. The bundled model has no abstention policy. Fatal unexpected failures
abort without a successful run record. No execution environment isolation or
independence between calls is established.

The new private directory retains `request.json`, `response-template.json`,
`response.json` and a record-last `run.json`. It therefore contains **unredacted
message text**. The record binds model/code/runtime identity, exact input/output
bytes, execution order and scoring-call/outcome counts. Initial run returns 0 for
complete accounting or 1 when handled scoring errors were retained; neither is
an accuracy or deployment pass. Invalid inputs, a mismatched identity, an existing
output or I/O failure return 2 without replacing existing evidence.

Verification is read-only but **recomputes the local scores**, invoking the model
once per coordinate again. It returns 0 for exact reproduction (including an
error-containing run), 1 for different replay bytes and 2 for invalid evidence or
an incompatible installation. This is not a new independent study. Verification's
ordinary summary hashes describe reconstructed outputs; `supplied_run_sha256`
and `supplied_response_sha256` separately identify the retained bytes. Nondeterministic
failures may not reproduce; do not repair the retained response to force a match.

Return only the approved `response.json` to the assessor, retain the local bundle
under the agreed evidence policy, and use the producer's
`convert-trial-handoff` / `verify-trial-handoff-outcomes` with the original private
sources. The assessor can then evaluate and compare trial grids. Supplier-side
recomputation and assessor-side source reconstruction prove different things;
neither authenticates the other party or establishes acceptable performance.

### Limits and demonstration

The runner requires research mode and rejects enforced or invalid production-policy
modes before loading inputs/models. It scores raw text only, without MIME, sender,
authentication or deployed-policy context. Probabilities are not newly calibrated.
It requires the matching unreleased producer; public 0.11.0 lacks the capability
and cannot trigger a compatibility fallback.

Limits are 10,000 records, 2–100 trials and 50,000 coordinates; 16 MiB per request,
template or response; 64 KiB for the run record; 100,000 characters per text; and
**32 MiB summed UTF-8 message bytes across all scheduled calls**, checked before
model loading/scoring. Explicit re-verification incurs that work again. Local
filesystem inputs must be regular, nonsymlink files with trusted ancestors. New
bundles/files are 0700/0600 on POSIX, and replay enforces private permissions.
Ordinary rereads detect input changes, not atomic capture or hostile filesystem
writers. An interrupted publication may leave an incomplete new directory; reuse
is refused rather than repaired.

From matching reviewed source installations:

```sh
python scripts/run_trial_handoff_demo.py --out synthetic-local-trial-handoff
```

This scores two synthetic messages across three slots each using the actual local
detector, explicitly rechecks those six calls, privately rejoins the response and
reproduces the resulting trial report. It records **6 initial local calls, 6 replay
calls, 0 provider calls**. It is not held-out accuracy, independent stochastic
replication, a field pilot or proof of blind evaluation. The downstream aggregate
trial report can be displayed in the existing unverified browser view; the local
run bundle itself is not a browser-supported or signed artifact.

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

## Inspect reference-label sensitivity (unreleased)

Disputed human references can reverse an apparent detector improvement. The
paired source-branch LureBench workflow retains all cases and computes finite
candidate-minus-baseline count bounds over permitted reference labels, with a
separate envelope for pending trial completions. It does not change the corpus,
run models, select a winner or estimate confidence intervals. See the producer's
[offline demo, preparation and replay guide](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/LABEL_SENSITIVITY.md).

Inspect a private report using the matching unreleased LureScope checkout:

```sh
lurescope inspect-label-sensitivity private-label-sensitivity.json
```

This CLI inspector admits at most 8 MiB, checks exact supported fields and
integer types, independently recomputes case/aggregate bounds and reconciles the
complete two-reviewer matrix. Exit 0 means internally consistent arithmetic;
exit 2 means rejected input. Success always reports `reported_unverified` and
`source_verified: false`. It cannot verify the supplied hashes against original
sources, associate individual reviews with cases, or authenticate model execution.
Use the producer's six-source `verify-label-sensitivity` command for exact replay.

Reports contain raw IDs, labels, counts and hashes: keep them private, even when
message bodies are absent. Producer reports above 8 MiB are not supported by
this consumer; do not silently remove cases. The matching source branch also
offers a [private browser review](EVIDENCE_EXPLORER.md#reference-label-counts-and-conditional-rates)
of the same arithmetic, with an additional 125,000-value intake budget. It
displays aggregate counts and every reviewer-state pair without copying case
identifiers to the summary. Neither interface authenticates reviewers. For
relocatable source replay, use a [private review bundle](#private-review-bundles).

## Inspect conditional reference rates (unreleased)

A disputed reference can change both an error count and how many cases belong
to the benign/fraud class. Dividing independently bounded counts does not give
the exact rate range. The paired producer's
[conditional-rate workflow](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/LABEL_RATES.md)
optimizes class membership and each count difference together, with the same
reference class and denominator for baseline and candidate.

```sh
lurescope inspect-label-rates private-label-rates.json
```

The independent consumer checks the complete nested count report and recomputes
false-positive response, false-negative response and class-specific no-decision
rate bounds. Endpoints retain exact signed count numerators and scheduled-slot
denominators; no floating-point rounding decides a direction. A class may be
always present, sometimes absent or always absent under allowed references.
Bounds condition on the class existing, and an absent rate is `null`, not zero.
Original-label rates can also be undefined or outside the allowed-reference bounds.

All scheduled slots remain in the selected class's denominator, including errors,
abstentions and pending work. No-decision counts include all three; pending slots
may complete either as a decision or a nonresponse. A lower error-response rate
can accompany more no-decisions and does not by itself establish improvement.
Separate metric/class endpoints need not be attainable simultaneously. These are
finite sensitivity envelopes, not confidence intervals or population predictions.

Whole-file intake is capped at 8 MiB. Exit 0 means internally consistent supplied
claims, always `reported_unverified` and `source_verified: false`; exit 2 means
rejected input. Use the producer's six-source `verify-label-rates` for exact
read-only source replay. Both the nested report and console output remain private.
The source branch's [private browser review](EVIDENCE_EXPLORER.md#reference-label-counts-and-conditional-rates)
also shows these exact fractions and undefined-class limits. Its 125,000-value
JSON budget is additional to the 8 MiB cap; keep larger reports in the CLI
workflow rather than removing cases. This does not project staffing or costs,
run models or approve deployment.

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
