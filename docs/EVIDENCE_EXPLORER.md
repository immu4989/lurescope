# Browser Evidence Explorer

## Repeated-trial report claims

**Unreleased, local source-branch view.** Open a producer-generated
`lurebench-trial-report-v1` report in **Evidence JSON** to review attempts without
turning them into a single average. The view shows scored coverage, errors,
abstentions, pending slots, correct responses over all planned attempts, and
answered-only accuracy. Reported case-level decision flips and all-trials-correct
counts stay separate. An expandable, keyboard-accessible table retains each
trial's outcome counts; no report or source message is uploaded.

[NIST AI 800-3](https://www.nist.gov/publications/expanding-ai-evaluation-toolbox-statistical-models)
distinguishes fixed-benchmark performance from generalized accuracy. This view
describes the declared finite grid; it does not fit the paper's statistical
models or infer future reliability. [Inspect's epoch reductions](https://inspect.aisi.org.uk/metrics.html#reducing-epochs)
can combine multiple attempts per case. The producer's separate Inspect adapter
uses individual samples; this viewer consumes the resulting trial report, not
Inspect logs or reduced metric summaries. Neither source endorses this project.

Try the synthetic producer tutorial in a reviewed LureBench checkout:

```sh
python scripts/run_trial_demo.py --out ./trial-demo
lurebench verify-trials --dataset trial-demo/messages.jsonl \
  --plan trial-demo/study/plan.json --outcomes trial-demo/synthetic-outcomes.json \
  --report trial-demo/report.json
```

Then run this LureScope source locally and choose `trial-demo/report.json` in
Evidence JSON. Twelve fixed synthetic attempts contain ten scores, one abstention
and one error; one case has a decision flip. These are deliberately illustrative
values, not actual model performance. `tests/fixtures/trial-report.json` is the
exact producer report for this tutorial; a paired test regenerates all bytes.

The display checks exact supported fields, safe integer bounds, class totals,
status/error/confusion sums, per-trial totals, ratios, reported state and necessary
aggregate constraints on case counts. Declared absent classes and zero answered
denominators remain unavailable, not zero risk or perfect accuracy. Pending
ranges describe possible completions of unfinished slots, **not confidence
intervals**. No-decision responses are never converted into binary predictions.

These checks cannot recover per-case membership from aggregate counts or prove
that a plausible report came from the supplied sources. Status remains
**reported/unverified** with neutral styling, even when accounting is complete,
all scores are correct, or a DSSE signature is present. Keep the original dataset,
plan and outcomes; `lurebench verify-trials` reproduces every report field from
those sources. It still does not authenticate execution, labels, model identity,
independence, representative sampling, calibration or deployment permission.

The existing 8 MiB strict browser intake applies; trial reports additionally
require 1–10,000 cases, 2–100 trials and at most 50,000 slots. IDs and bodies are
absent from this report, but small counts, names and unsalted hashes can remain
sensitive. No provider access, new inference or automatic upload occurs. Use
approved data handling; a browser-readable report is not anonymized evidence.

## Operational-group report claims

**Unreleased, source-branch view.** Open a `lurebench-trial-slice-report-v1`
report in **Evidence JSON** to see every declared operational group alongside
missing, invalid and unlisted attributes. Empty expected groups stay visible as
`no records`; undefined rates say **Not measurable**, never zero accuracy.
The table retains cases, scored/planned and correct/planned counts, answered-only
accuracy, errors, abstentions and pending work. Row/column headers and a caption
provide semantic table structure, with keyboard-accessible horizontal scrolling.
This is not an accessibility-conformance certification.

The view checks each group's arithmetic and reconciles outcome, class, trial and
case-bound counts with the overall study. Unique-text counts are not additive
across groups. Coverage gaps remain explicit and status stays neutral,
**reported/unverified**, even for complete, all-correct or signed reports.
These aggregate checks cannot prove membership, authenticate labels or hashes,
or detect all plausible fabricated reports. Retain the original dataset, plan,
outcomes and partition declaration and run `lurebench verify-trial-slices` for
exact source-based reproduction. That still does not authenticate execution or
establish fairness, representative sampling or deployment permission.

The bounded browser profile supports up to 32 declared groups plus the three
unclassified buckets, 100 trials and 50,000 planned observations, subject to the
8 MiB file limit. The producer's larger file allowance is not a browser promise.
Names, small counts and unsalted hashes may identify sensitive populations;
reports are not anonymized and are not automatically uploaded. The
[v3 producer compatibility profile](PRODUCER_COMPATIBILITY.md) now includes a
finite group-report probe; browser validation remains separate.

## Cross-run operational-group comparison claims

**Unreleased, source-branch view.** Open the producer's
`lurebench-trial-slice-comparison-v1` report in **Evidence JSON**. The whole-study
total and every declared/unclassified group remain visible. Side-by-side outcomes
retain scored coverage, correct/planned rates, answered accuracy and nonresponses.
Newly wrong and removed-wrong cases appear in separate columns. Removed wrong
does not necessarily mean correct: the candidate may abstain or error, so inspect
nonresponses and correct/planned counts as well. Unresolved pattern
cases never become zero changes. Expected empty groups remain `no records`.

Expandable tables retain all nine overlapping pattern-change categories and all
five within-case frequency metrics, including expected-class counts. Frequency
directions describe numbers of cases whose candidate-minus-baseline counts
increased, decreased, stayed unchanged or remain unresolved under pending
completions. They are not net improvements, paired trial randomization, confidence
intervals or universal benefit/harm judgments. Do not sum overlapping pattern
categories or subtract removed-wrong cases into a safety score.

The browser checks bounded shapes, rate arithmetic, outcome accounting, pattern
transition marginals, necessary pending-bound constraints, class totals and
group-to-study reconciliation. It cannot reconstruct same-case membership or
all joint relationships, check source bytes or authenticate detector execution.
Use `lurebench verify-trial-slice-comparison` with the original dataset, both
plans, both outcome files, both slice declarations and the report. Plausible
counts, a present signature or successful replay never become a deployment pass.

The same 8 MiB/125,000-value browser limits apply. No upload, new inference,
automatic group inference, suppression or publication is performed. Names,
small counts and hashes can remain identifying. The v3 compatibility profile
includes a finite producer comparison probe, not browser conformance or
public-release support.

The distinction between fixed-benchmark and generalized performance follows
the motivation in [NIST AI 800-3](https://www.nist.gov/publications/expanding-ai-evaluation-toolbox-statistical-models),
not an implementation of its statistical model. Tables use semantic captions and
row/column headers following [W3C's table guidance](https://www.w3.org/WAI/tutorials/tables/).
Keyboard-focusable scroll regions retain wide tables on narrow screens; this is
not a full accessibility-conformance or assistive-technology audit.

## Reference-label counts and conditional rates

**Unreleased, private source-branch view.** In **Evidence JSON**, open
`lurebench-label-sensitivity-v1` for **LureBench reference-label sensitivity** or
`lurebench-label-rates-v1` for **LureBench conditional reference rates**. Both
independently recompute case arithmetic, totals, reference counts and review
coverage; the rates view also recomputes every exact conditional-rate endpoint.
Status remains **Reported / unverified**, with neutral styling. Internal
consistency is not source verification or authenticated reviewer/model truth;
even a present signature is unauthenticated and never earns a verified badge.

Read the tables as follows:

- Every difference is **candidate minus baseline**, not a winner or risk score.
  Count rows retain correct and wrong responses, with explicit `+` for positive
  differences. `Original` uses stored labels, which may lie outside the allowed
  reference set; `Observed` varies allowed references with recorded outcomes
  fixed; `Completion` additionally varies pending outcomes. One reference per
  case is shared across both systems and every trial. Reviewer agreement is a
  working assumption, not adjudication or permission to relabel the dataset.
- The four rate rows cover false-positive responses, false-negative responses,
  benign no-decision and fraud no-decision. Denominators contain **all scheduled
  slots in the same nonempty reference class**, including abstentions, errors
  and pending slots, not only answered slots. Observed no-decision counts include
  all three nonresponse states; none is a successful negative response.
- Endpoints are exact, unreduced `numerator/denominator` values, not rounded
  decimals. The rates demo's observed false-positive range is `-3/4` to `1/4`
  (`unresolved`): changing class membership changes both numerator and
  denominator. Ranges retain their direction and separate reference uncertainty
  from pending completion. Different metrics and endpoints are marginal extrema,
  not necessarily jointly attainable and not confidence intervals.
- Class records are labelled `required`, `optional` and `excluded`: under the
  allowed references, they must, may or cannot belong to that class. Presence is
  **Always present**, **Sometimes absent — conditional on presence**, or
  **Always absent — undefined**. Sometimes-absent bounds apply only when that
  class exists; absent/null endpoints say **Not measurable**, never zero risk.
  Stored-label rates can also be undefined or outside allowed-reference bounds.
- All cases remain included, including disputed, uncertain and unreviewed cases.
  Five coverage categories and all sixteen ordered reviewer-pair counts retain
  gaps and disagreements. Tables have captions, row/column headers and
  keyboard-focusable horizontal scrolling on narrow screens; this is not an
  accessibility-conformance certification.

From the reviewed paired **LureBench checkout**, generate the fixed synthetic
demos in new private directories, then replay each report against its original
six files: dataset, both plans, both observed-outcome files and review evidence.
These commands make no model calls; the examples are not model measurements.

```sh
python scripts/run_label_sensitivity_demo.py --out ./private-label-demo
lurebench verify-label-sensitivity \
  --dataset private-label-demo/messages.jsonl \
  --baseline-plan private-label-demo/baseline/plan.json \
  --baseline-outcomes private-label-demo/baseline-observed.json \
  --candidate-plan private-label-demo/candidate/plan.json \
  --candidate-outcomes private-label-demo/candidate-observed.json \
  --evidence private-label-demo/evidence.json \
  --report private-label-demo/label-sensitivity.json

python scripts/run_label_rates_demo.py --out ./private-label-rates-demo
lurebench verify-label-rates \
  --dataset private-label-rates-demo/messages.jsonl \
  --baseline-plan private-label-rates-demo/baseline/plan.json \
  --baseline-outcomes private-label-rates-demo/baseline-observed.json \
  --candidate-plan private-label-rates-demo/candidate/plan.json \
  --candidate-outcomes private-label-rates-demo/candidate-observed.json \
  --evidence private-label-rates-demo/evidence.json \
  --report private-label-rates-demo/label-rates.json
```

Open `private-label-demo/label-sensitivity.json` or
`private-label-rates-demo/label-rates.json` in this local LureScope view, not
`demo.json`, `replay.json` or the untouched pending/unreviewed templates.
Keep all six original sources in trusted, quiescent private storage. Replay
reproduces source bindings and report fields; the browser does not rehash those
sources. Neither replay nor inspection authenticates execution or labels.

The strict browser intake remains **8 MiB, depth 64 and 125,000 JSON values**
(including containers), also inside supported envelopes. The value budget can
reject an otherwise valid report below producer case/byte limits. These two
formats require integer JSON tokens throughout: `1.0` and `1e0` are rejected,
as are duplicate keys, unsafe/non-finite numbers, unpaired surrogates and invalid
UTF-8. Do not trim cases or rewrite the report to fit. Use private CLI inspection
for otherwise valid reports beyond the browser value budget, subject to the
inspectors' own **8 MiB** limit and admission checks:

```sh
lurescope inspect-label-sensitivity private-label-demo/label-sensitivity.json
lurescope inspect-label-rates private-label-rates-demo/label-rates.json
```

For reports over 8 MiB, use the six-source LureBench replay commands above,
subject to their **16 MiB** report cap and separate source limits. Successful
inspection/replay is not a performance pass, confidence statement, population
inference or deployment approval. For a relocated bundle, first
[check the delivery](REVIEW_TRANSFER.md) against a separately protected digest.
The browser does not perform that check. The [v4 compatibility gate](PRODUCER_COMPATIBILITY.md)
tests synthetic producer behavior separately; it does not validate your file.

Raw reports contain case identifiers, stored/allowed labels, per-case outcome
counts and hashes; the rates report embeds the complete reference-count report.
Hiding raw cases/IDs/text from summaries does not anonymize those files or their
small-count aggregates. The view does not upload reports, retain them in browser
storage, rerun models, publish them or export authenticated evidence. Keep raw
reports and sources private; do not treat an arithmetic match or screenshot as
permission to share them.

## Other evidence views

Unreleased [LureProof risk views](LUREPROOF.md) now also label risk as
**reported/unverified**, with neutral styling. They reject contradictory
displayed score/context/risk/label/flag/count claims, but do not validate the
complete proof, reconstruct attack outcomes, inspect the source email or check
signatures. Run `lurescope verify` and require a separately trusted public key
when issuer authentication is needed. The view's checks do not establish model
execution, calibrated probabilities or permission to deploy. See the
[local verification record](VERIFICATION_2026_11_30.md); hosted availability
is not implied by these source-branch changes.

Unreleased LureEval receipt, aggregate and Pilot Gate views label results as
**reported/unverified claims**, with neutral status rather than a green pass.
They do not reconstruct source populations, recompute confidence bounds, verify
source signatures, or prove that an aggregate contains compatible sites. The
authenticated-source count is explicitly a claim. Use `lurebench verify-receipt`
with independently trusted keys and reconstruct aggregates from their sources;
use `lurescope shadow verify-gate BUNDLE --plan RETAINED_PLAN` for read-only gate
reproduction. Browser parsing and displayed file hashes are not verification.

Unreleased [external-prediction import support](EXTERNAL_PREDICTIONS.md) displays
LureBench's intake counts and exact-byte bindings. The view rejects malformed
display fields and inconsistent totals but does not rehash original inputs or
authenticate the external detector. Run `lurebench verify-predictions` before
using those caches in an analysis; a receipt is not performance evidence.

Unreleased detector-uncertainty support displays LureBench's whole-lineage
percentile intervals, original decision counts through recomputed point metrics,
answer coverage, group sizes, and defined-draw accounting. A single group shows
no interval; undefined metrics stay unavailable, and conditional intervals carry
an explicit warning. It never labels an interval a deployment pass.
The view checks displayed arithmetic, ranges, and status consistency but does
not regenerate bootstrap draws, independently calculate AUC, or authenticate
fingerprints. Reproduce all fields with `lurebench verify-uncertainty` and the
reviewed dataset, cache, and explicit analysis controls. See the
[producer method and limits](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/CLUSTER_UNCERTAINTY.md).
The browser's strict JSON boundary requires safe JavaScript integers; reports
with seeds above `9007199254740991` must be inspected/reproduced with the CLI.
Reports and message data are not uploaded by this local view.

Unreleased comparison-panel support shows LureBench's planned baseline comparisons,
co-answered coverage, raw and Holm-adjusted p-values, logical completion bounds,
and the all-model common cohort. It never declares a winner or deployment pass.
Synthetic tutorial outputs are labelled as illustrations, not performance evidence.
Reproduce results with `lurebench compare-panel` and reviewed dataset/plan/cache
files; browser display does not recalculate inference or prove preregistration.

Ordered LureMandate sequence verification is supported. The view displays
priming cases, measured operations, and ordered pair coverage. Run
`lurescope mandate check-sequence` for independent evidence verification;
the browser displays claims without recomputing the embedded campaign.

The [GitHub Pages lab](https://immu4989.github.io/lurescope/) can open operational
evidence locally in the browser. Choose **Evidence JSON** near the bottom of the
page to inspect:

- LureEval source receipts and compatible aggregates;
- Pilot Gate and Shadow Inbox reports;
- offline Microsoft Defender paired reports;
- LureProof statements and DSSE envelopes; and
- combined SCuBA assurance and drift-ledger statements;
- LureWatch aggregate entries and in-toto checkpoint/DSSE artifacts; and
- LureBoundary plans, LureBench evaluations, append-only entries, and
  in-toto checkpoint/DSSE artifacts;
- LureCoverage, LureDelegation, and LureIR evaluation reports;
- combined agent-assurance portfolios and in-toto checkpoints; and
- checkpoint witness requests and embedded DSSE receipts; and
- LureInvariant plans, evaluations, evidence-bundle manifests, in-toto
  checkpoint/DSSE artifacts, and strict remediation comparisons; and
- LureRange evaluations, evidence-bundle manifests, in-toto checkpoint/DSSE
  artifacts, and strict permit-remediation comparisons; and
- LurePermit runtime evaluations, runtime-mediation bundle manifests, in-toto
  checkpoint/DSSE artifacts, and strict runtime-remediation comparisons; and
- LureRevoke evaluations, signed evidence-bundle manifests, in-toto
  checkpoint/DSSE artifacts, strict same-plan remediation comparisons, and
  privacy-minimized registry configs, entries, signed Merkle tree heads, and
  portable inclusion and consistency proofs, dual-head split-view comparisons,
  runtime-topology coverage audits, body-free OpenTelemetry projections, and
  cross-artifact deployment gates.
- LureIdentity evaluations, signed evidence-bundle manifests, in-toto
  checkpoint/DSSE artifacts, runtime-topology/trust-domain audits, body-free
  OpenTelemetry projections, and five-source cross-artifact deployment gates;
- independent LureArtifact verification reports binding workload deployments to
  exact model, container, policy, SLSA provenance, and AI-BOM metadata; and
- independent LureRecall verification reports for transitive artifact blast
  radius, advisory delivery, quarantine, exact recovery, and collateral control;
- private LureAttest authenticated-provenance verification reports; and
- private LureBOM Twin reports that embed exact CycloneDX 1.7 and SPDX 3.0.1
  documents plus their common-denominator semantic reconciliation; and
- private LureChannel reports that bind exact plans, observation runs, and
  producer evaluations for allowed delivery, denied active flow, and
  post-termination residue tests; and
- private LureMandate reports that bind exact authority plans, ordered decision
  runs, and producer evaluations for dual control, replay, rolling-budget, and
  observed-effect checks, plus authenticated variants with P-256 DSSE envelope
  coverage and externally pinned distinct approver-key fingerprints, and
  body-free OpenTelemetry projections with lifecycle event coverage, plus
  receiver-signed telemetry reports, preregistered approver-key policies, and
  five-source deployment gates, plus independent answer-free black-box
  conformance verifications with exact score and source bindings, plus
  gateway-signed conformance reports with externally pinned P-256 keys and
  independent two-way input-interaction and counterfactual guard-pair
  verifications.

The file is bounded to 8 MiB, read with the browser File API, parsed in the tab,
and never sent to the LureScope API or another origin. The explorer shows the
artifact type, decision state, core metrics, SHA-256 byte bindings, privacy
exclusions, and machine-readable limitations.

Unreleased intake rejects invalid UTF-8, duplicate JSON keys (including equivalent
escaped keys), lone surrogates, nonfinite numbers, integers outside JavaScript's
safe range, depth beyond 64, and more than 125,000 values (including containers).
The value budget accommodates maximal operational-group reports without removing
the finite parser limit. These browser limits
may reject an artifact accepted by a different verifier. The same strict JSON
profile applies inside DSSE payloads, whose base64 must be canonical and whose
decoded bytes must be valid UTF-8. None of these parsing checks authenticates
the supplied artifact or its declared hashes.

Workbench script URLs include SHA-256 content identifiers, checked in CI. After
editing browser code, run `python scripts/stamp_static_assets.py`, then its
`--check` mode. Local API HTML and assets use cache revalidation headers. Content
identifiers prevent accidental stale-script reuse; they are not publisher trust
anchors or subresource integrity enforcement. Pages deployments copy the same
stamped HTML; hosting/CDN cache policy is still controlled by the host.

This is an explanation surface, not the normative verifier. It performs bounded
shape inspection and decodes an in-toto DSSE payload, but it does not accept a
public key or authenticate the signature. A badge saying “signature present”
means only that an envelope carries signature bytes. Use the corresponding CLI
verification command and a trusted public key before relying on issuer identity
or semantic validity.

For LureWatch, browser inspection also does not recompute the e-process, fixed
family correction, or predecessor chain. Use `lurescope monitor verify` for the
normative statistical and integrity check.

For LureBoundary, browser inspection does not recompute confusion counts,
metrics, detection delay, category accuracy, plan bindings, sticky breach state,
or checkpoint links. Use `lurescope boundary verify` with the externally trusted
public key when the plan is signed.

For combined portfolios and witnesses, the browser does not recompute source
reports, verify the bound LureBoundary bundle, authenticate embedded receipt
signatures, or establish a witness quorum. Use `lurescope agent-assurance verify`
and `lurescope witness verify`/`quorum` with independently trusted public keys.

For LureInvariant, the browser does not traverse the graph, evaluate temporal
bounds, establish source completeness, authenticate bundle signatures, or
recompute a remediation comparison. Use `lurescope invariant verify` and
`lurescope invariant verify-comparison` with public keys obtained through a
separately trusted channel. See the [complete evidence workflow and claims
boundary](LUREINVARIANT_EVIDENCE.md).

For LureRange, the browser does not independently derive policy expectations,
recompute metrics, authenticate a checkpoint, or establish that a named engine
produced the decisions. Use `lurescope range verify` and
`lurescope range verify-comparison` with public keys obtained through a
separately trusted channel. See the [complete LurePermit evidence workflow and
claims boundary](LUREPERMIT_EVIDENCE.md).

For runtime-mediation evidence, the browser displays request and mediation-point
coverage, bypass/unmediated/unknown counts, profile/permit/trace digests, policy
identity, and the claims boundary. It does not validate the receipt chain,
authenticate SPIFFE/OAuth declarations or sensors, recompute reconciliation, or
verify DSSE. Use `lurescope runtime verify` with a separately trusted public key.
See the [signed runtime evidence workflow](RUNTIME_MEDIATION_EVIDENCE.md).

For LureRevoke evidence, the browser displays delivery coverage, p95/maximum
convergence, deadline misses, post-deadline allows, collateral blocks, receiver
identity, exact plan/run/evaluation bindings, and before/after failure counts
and metric deltas. It does not independently derive signal dispositions or
access expectations, recompute a comparison from its source bundles, or
authenticate the signature, recompute a registry's Merkle history, detect
rollback without an external retained head, or establish transmitter, receiver,
clock, node, observation, or enforcement authenticity. Use the applicable
`lurescope revoke verify`, `verify-comparison`, `verify-topology`, `verify-otel`,
`verify-gate`, `registry-verify`, `registry-verify-inclusion`,
`registry-verify-consistency`, or `registry-verify-head-comparison` command. Gate
verification additionally requires the exact sources, external policy, and a
separately trusted bundle key. See the
[signed LureRevoke evidence workflow](LUREREVOKE_EVIDENCE.md).

For LureIdentity evidence, the browser displays the independently reported
authorization-cut count, cut recall, preservation rate, event delivery,
convergence, stale allows, collateral blocks, receiver identity, exact
plan/run/evaluation bindings, declared enforcement-point and workload-domain
coverage, campaign-derived cut/control/probe counts, body-free telemetry and
clock boundaries, workload-to-artifact verification, and deployment-gate
policy. It does not recompile the campaign, traverse the authority graph,
recompute topology, telemetry, artifact, or gate checks, authenticate directory
events, SVIDs, observations, builders, provenance, AI-BOMs, or signatures,
discover mediation points, or establish SCIM or OpenTelemetry interoperability.
Use `lurescope identity verify-campaign`, `verify`, `verify-topology`,
`verify-otel`, and `verify-gate` with exact sources and a public key obtained
through a separately trusted channel. See the [signed LureIdentity evidence
workflow](LUREIDENTITY_EVIDENCE.md).

For LureMandate evidence, the browser displays authority outcomes, black-box
exact-match and exercised-guard counts, signature coverage, body-free event
counts, external key fingerprints, deployment policy, and exact source
bindings. It does not rederive decisions, re-authenticate P-256 signatures,
reconstruct telemetry, compare source bytes, authenticate a submitted engine,
authorize receiver or approver key policy, or establish key custody, complete
mediation, legal authority, or deployment authorization. Use
`lurescope mandate check`, `check-conformance`, `check-conformance-auth`,
`check-pairwise`, `check-counterfactual`,
`check-auth`, `verify-otel`, `check-otel-auth`, or `verify-gate` for the
applicable normative check. See the
[complete LureMandate workflow](LUREMANDATE_VERIFICATION.md).

For LureArtifact verification, the browser displays active workload,
deployment, artifact, provenance, AI-BOM, and finding counts plus all six exact
source digests. It does not independently recompile the identity or artifact
campaign, rederive either plan, load or inspect artifact bytes, validate package
URLs, authenticate observations or builders, verify SLSA signatures, or parse
the bound AI-BOM document. Use `lurescope artifact check` for the independent
local recomputation and apply separate artifact scanning, signature, builder,
license, and vulnerability controls. See the [LureArtifact verification
workflow and claims boundary](LUREARTIFACT_VERIFICATION.md).

For LureRecall verification, the browser displays actionable and affected
component, artifact-root, workload, deployment, and node counts; delivery
coverage and p95 delay; quarantine and recovery recall; unaffected preservation;
compromised allows; wrong replacements; collateral blocks; findings; and all
six source digests. It does not traverse the graph or recompute response
evidence, parse or authenticate the source advisory, establish lineage
completeness, load artifact bytes, or prove quarantine or restoration. Use
`lurescope recall check` for independent local recomputation and retain trusted
advisory, provenance, scanning, runtime-sensor, and incident-command controls.
See the [LureRecall verification workflow and claims
boundary](LURERECALL_VERIFICATION.md).

For LureAttest verification, the browser displays workload, attestation,
authenticated-envelope, expectation-match, policy SLSA-floor, pinned-key,
embedded-envelope, finding, and verifier-check counts plus the exact artifact
plan, trust policy, and LureAttest plan digests. The report contains full
provenance envelopes and public keys and must remain private. The browser does
not re-authenticate DSSE signatures, reparse SLSA statements, validate Sigstore
certificates/transparency/timestamps, certify a builder, open subject artifacts,
or establish safety or authorization. Use `lurescope attest check` for the
self-contained offline cryptographic and semantic recomputation. See the
[LureAttest authenticated provenance workflow](LUREATTEST_VERIFICATION.md).

For LureBOM Twin verification, the browser displays component and dependency
parity, artifact-subject coverage, projection-loss paths, findings, source-byte
reparse state, producer-reproduction state, and the three primary digests. The
report embeds both complete source BOM documents and must remain private. The
browser does not decode and reparse those bytes, reproduce mappings, validate
the complete SPDX or CycloneDX schemas, authenticate an issuer, fetch external
references, or establish inventory completeness, vulnerability/license state,
or artifact safety. Use `lurescope bom check` for the self-contained normative
recomputation. Reports larger than the explorer's 8 MiB input limit, up to the
CLI verifier's 32 MiB report limit, must be checked with the CLI. See the
[LureBOM verification workflow](LUREBOM_VERIFICATION.md).

For LureChannel verification, the browser displays pass, fail, and inconclusive
counts; allowed-delivery and isolation controls; required and complete sensor
windows; unauthorized and residual flows; findings; independent-reproduction
state; and all three exact source-byte digests. Raw canaries, customer content,
and secrets are excluded by contract, but internal run, tenant,
isolation-domain, channel, and sensor identifiers make the report private. The
browser does not decode and reparse the embedded sources, recompute results,
authenticate sensor assertions, discover unknown paths, or establish universal
noninterference or containment. Use `lurescope channel check` for self-contained
normative recomputation. Reports larger than the explorer's 8 MiB input limit,
up to the CLI verifier's 32 MiB report limit, must be checked with the CLI. See
the [LureChannel verification workflow](LURECHANNEL_VERIFICATION.md).

For LureMandate verification, the browser displays correct allows and blocks,
invalid allows, authority bypasses, collateral denials, unknown outcomes,
findings, source-byte digests, privacy boundaries, and limitations.
Authenticated reports additionally show signature coverage and pinned-key
fingerprints. Telemetry projections show intent, approval, decision, and outcome
event counts plus exact plan/export/run bindings. Black-box reports show exact
answers, decision and reason matches, invalid allows, collateral denials, and
the bounded set of expected guard outcomes exercised. Authenticated black-box
reports additionally show the exact gateway submission/envelope bindings and
externally pinned gateway-key fingerprint. Pairwise reports show exact gateway
score status and 420/420 interaction coverage across 105 pairs. Counterfactual
reports show 20/20 valid-control/denial-mutant pairs and disclose which are
single-dimension or dependency-coupled. The browser does not
decode and reparse embedded sources, authenticate signatures or the claimed
gateway, derive answers, or reconstruct telemetry. Use `lurescope mandate
check` for base recomputation,
`lurescope mandate check-conformance` for answer-free score recomputation,
`lurescope mandate check-conformance-auth` for signed gateway-submission
re-authentication,
`lurescope mandate check-pairwise` for independent two-way coverage
recomputation,
`lurescope mandate check-counterfactual` for semantic guard-pair recomputation,
`lurescope mandate check-auth` for strict offline re-authentication, or
`lurescope mandate verify-otel` for the telemetry projection; see the
[LureMandate verification workflow](LUREMANDATE_VERIFICATION.md).

For a deployment gate, the browser shows the declared and policy convergence
limits, minimum accepted run timestamp, deployment identity, receiver artifact,
and all source bindings. It does not authenticate the caller-supplied policy or
recompute the ten LureRevoke or thirteen LureIdentity checks. LureIdentity gate
verification requires the exact campaign, artifact, topology, telemetry, and
signed lifecycle-evidence sources.
