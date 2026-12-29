# An evidence-first path to agency evaluation

Research and implementation assessment, 19 November 2026. This is an evaluation
guide, not a claim of agency adoption, government approval, procurement eligibility,
certification, or an authorization to operate. New changes are local source-branch
work; they are not automatically present in PyPI 0.11.0 or hosted demos.

**Current release blocker:** paired source tests are not proof that the locked
public dependency supports new capabilities. Run the offline
[`check-compatibility` gate](PRODUCER_COMPATIBILITY.md); the current lock fails it.
Publish a reviewed new producer and update the consumer lock before a consumer
release or a deployment evaluation claiming those capabilities.

### Which offline check answers my question?

| Decision | Evidence to retain privately | What it cannot establish |
|---|---|---|
| Can I rehearse this pilot? | [Pilot preflight](PRODUCER_COMPATIBILITY.md#pilot-preflight-opt-in-unreleased), with the import context and all three statuses | Release readiness or optional review-file support |
| Did all received attempts reach the report? | [Replay the handoff](PILOT_ATTEMPT.md#let-a-second-reviewer-replay-the-accounting) and reconcile with the intake desk's separately approved log | A return omitted from both, participation or elapsed time |
| Can we replace the release dependency? | [Locked v5 check and coordinated release procedure](PRODUCER_COMPATIBILITY.md#coordinated-release-procedure-not-performed) | Approval to publish or deploy |

Keep a failed check in the record even when another environment passes.
For example, a working local pair and a failing public dependency mean
“source rehearsal only,” not “ready to distribute.”

For subsequent private deployment evaluation, [opt-in HTTP metrics](HTTP_METRICS.md)
keep operational failures/latency separate from model-quality evidence. Use one
worker per scrape target, dedicated monitoring credentials, and independently
approved access/retention rules; aggregates can still disclose activity patterns.

## What the public evidence suggests

[GSA and NIST's evaluation partnership](https://www.gsa.gov/about-gsa/newsroom/news-releases/gsa-and-nist-partner-to-boost-ai-evaluation-science-in-federal-procurement-03182026)
emphasizes interpretable benchmarks, testing in federal workflows, and reusable
evaluation guidance. [NIST AITE](https://www.nist.gov/news-events/news/2026/07/announcing-nists-artificial-intelligence-technology-evaluation-aite)
uses blind data and a sequestered environment to reduce contamination. Its initial
tasks are not this project's email-fraud tasks; this project is not an AITE testbed.
[NIST's OSCAL overview and FAQ](https://csrc.nist.gov/Projects/open-security-controls-assessment-language/faqs)
describe machine-readable control and assessment information for interoperability.

Our inference: make a narrow, useful workflow independently reproducible, protect
its evidence boundary, and explain what remains outside the measurement. More
feature names or an OSCAL file alone do not establish operational readiness.
None of these organizations endorses LureScope or LureBench.

For an example of why repeatable evidence matters, see the independent
evaluation discussion in [OMB M-25-22, p. 10](https://www.whitehouse.gov/wp-content/uploads/2025/02/M-25-22-Driving-Efficient-Acquisition-of-Artificial-Intelligence-in-Government.pdf#page=10).
The [offline rehearsal](OPERATIONAL_PILOT.md#rehearse-a-five-slot-study-unreleased)
helps teams practice accounting for every attempt. It deliberately uses
public fixtures; it cannot substitute for an independent assessment using
agency-defined data or establish that the evaluators were independent.

### Does a new version help the same evaluators?

[GAO-26-107859, p. 31 of the PDF](https://www.gao.gov/assets/gao-26-107859.pdf#page=31)
reports that GSA officials described testing new versions to judge whether
the changes justify their cost. A narrower question for this toolkit is
whether the **same assigned evaluators** can verify an offline workflow on
two revisions. A setup rehearsal does not measure a model's performance,
price or value.

Use two separately approved [pilot plans and returns](PILOT_ATTEMPT.md).
For the unreleased LureBench `pilot-comparison` workflow, retain an approved
one-to-one assignment before observing results. Include each first attempt
even if it failed or stopped. Balance which revision comes first; a second
run may benefit from cached dependencies or practice. Matching slot numbers
alone is not evidence of matching people. Keep the participant map local.

Example: 4 of 6 returned baseline attempts verified versus 3 of 4 returns
on the candidate. Ignoring two absent candidate reports suggests a gain.
With all six assignments, the candidate might instead have **one fewer**
verification or **one more**. Check confirmed regressions individually before
acting. Never treat an inconclusive result as evidence of equivalence.

**Try it offline (unreleased).** From LureScope with a provisioned development
environment and a reviewed sibling LureBench supporting `pilot-comparison`:

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m scripts.run_pilot_comparison_demo
```

The example runs seven synthetic bundles, replays the summary after reversing
submission order, and checks that copying evidence between revisions fails.
It prints aggregate counts and removes the temporary files. Both roles use
the **same local code**. Revision identifiers, timing, failures and pairings
are illustrative. For the 60-second deadline, look for **2–3 gains**,
**1–3 losses** and **−1 to +2 net change**. A successful rehearsal checks
the plumbing, not the installed public package or the merits of either build.
If the comparison module is missing, it exits 2 without a result.

## Start with a bounded mission problem

An agency security team could evaluate suspicious-message review workload and
routing quality on an approved offline export. A supplier could compare a fixed
baseline and candidate using private, held-out predictions. A cloud-security team
could reconcile approved ScubaGear results with a separately measured email pilot.
These are proposed uses, not documented deployments or measured economic benefits.

Keep the initial pilot **offline, no-enforcement, and human-reviewed**. Do not
connect production mailboxes, upload controlled information, or change delivery,
payments, access permissions, or security policy based solely on a passing report.

| Stage | Repository capability | Evidence still needed outside the repository |
|---|---|---|
| Reproduce the software path | [Synthetic operational pilot](OPERATIONAL_PILOT.md), source/wheel checks, installed pilot replay | Independent team reproduces the exact revision and records environment/setup failures |
| Account for replication attempts | [Record a plan-bound return](PILOT_ATTEMPT.md) and [rehearse the handoff](OPERATIONAL_PILOT.md#rehearse-a-five-slot-study-unreleased) (unreleased) | Assign slots before kickoff, record the start/stop convention and separately establish who participated |
| Approve a study before results | [Pilot Gate](PILOT_GATE.md), fixed control, explicit sample and workload limits | Mission owner, data approval, sampling frame, review protocol, trusted preregistration |
| Keep labels independent | [External prediction workflow](EXTERNAL_PREDICTIONS.md) and fixed-vocabulary analyst log | Actual access separation, blinded review, label adjudication, protected held-out data |
| Evaluate without dropping failures | [Shadow Inbox](SHADOW_INBOX.md), coverage/error/uncertain counts and exact per-metric bounds | Representative sampling and correct labels; small synthetic fixtures cannot establish effectiveness |
| Check what may have been missed | [Random audit of the unrouted queue](UNROUTED_AUDIT.md), with unresolved reviews included | Complete frozen frame, witnessed single draw, independently retained pins, authorized case linkage and sound adjudication |
| Examine both missed cases and the burden of false alarms | [Reconcile referral and low-tier reviews](ROUTING_AUDIT.md) | Retain every incomplete review, check both label directions and investigate excluded failures separately; referrals are not final actions |
| Check timeliness alongside fraud controls | [Measure review delay](REVIEW_DELAY.md) with overdue cases included | Agree on the clock, final closure and target before measuring; reconcile the complete queue and distinguish review delay from payment delay |
| Reconcile unfinished cases between reports | [Opening inventory](REVIEW_WINDOW.md) and [two-window handoff](REVIEW_ROLLOVER.md) | Independently verify adjacency, identity continuity, prior closures, reopens and transfers; matching counts do not prove identity |
| Budget review capacity before a surge | [Offline worksheet](REVIEW_WORKSHEET.md) and [reservation proof](REVIEW_RESERVE.md) | Verify the empty-start assumption, available staff, actual handling times, and authority to book standby; a slot is not a person |
| Combine offices that sample at different rates | [Register and replay a family audit](AUDIT_FAMILY.md) using aggregate documents | Establish disjoint frames and one protocol before sampling; require every office and verify each site's evidence locally |
| Share minimized, verifiable observations | [Federal Email Assurance](FEDERAL_EMAIL_ASSURANCE.md), signed receipts, offline SIEM exports | Trusted key distribution, retention/access rules, approved recipients and independent interpretation |
| Decide whether to proceed | Gate result and explicit limitations | Human decision, rollback plan, monitored trial, incident ownership, lifecycle funding and external security review |

The declared `full_blinded_review` protocol is **not technically enforced**.
The local [two-reviewer comparison](LABEL_REVIEW.md) now exposes complete-cohort
coverage, disagreements and uncertainty, with a private human-review queue and
read-only replay. It does not authenticate reviewers, adjudicate automatically,
or turn agreement into proof of correctness or independence.
The label/body-free prediction template is not a sequestered evaluation service.
The source branch also supports [reference-count and conditional-rate sensitivity](EXTERNAL_PREDICTIONS.md#inspect-reference-label-sensitivity-unreleased):
keep disputed/unreviewed cases, expose potentially absent reference classes and
check whether the reported direction depends on those assumptions. This is a
diagnostic before adjudication, not permission to waive incomplete-label stop
conditions. No sampling uncertainty, real loss estimate or deployment decision
is inferred from the finite envelopes.
When a second team is approved to see the full labeled source, retain the export
manifest digest in a separate protected record. The receiving team can
[check the delivery independently](REVIEW_TRANSFER.md), replay the matching
study, then compare the replay digest to the protected record. Never use the
raw review bundle as a label-blind supplier handoff.
Hashes are not authentication, anonymization, or trusted timestamps. OSCAL exports
are limited observations, not control-satisfaction or authorization decisions.

## Example: fewer missed payments, more value outside review

A fraud team comparing two referral policies could count one fewer missed
fraud case yet leave an additional $470 in face value outside review. The
[synthetic payment comparison](PAYMENT_EXPOSURE.md) shows how that happens.
Use a fixed payment register, not a count of related emails. Reconcile it
to an independently approved population and amount total first. Keep unknown
decisions and unresolved labels visible. A second reviewer can recompute
the bounds from grouped counts and cents without receiving payment IDs.
Exact totals may still identify a payment; obtain approval before sharing.

[GAO distinguishes improper payments from fraud](https://www.gao.gov/products/gao-24-106608).
[Treasury explains that Do Not Pay matches inform, but do not make, payment
determinations](https://fiscal.treasury.gov/payment-integrity/do-not-pay-dnp/help-center).
Neither a match nor an improper-payment flag is a fraud label. This offline
example does not query a government system, decide eligibility or measure
losses, recoveries or savings.

## Example: a backlog crosses a reporting boundary

[GAO-26-108116](https://www.gao.gov/products/gao-26-108116) describes the IRS
correspondence backlog and competing service demands. That is a reason
to test how a queue is measured, not evidence that this model fits IRS
operations. Neither the examples nor their deadline rules come from IRS.

Start with two synthetic reports. Check original case ages and whether every
open case appears once in the next register. If the handoff fails, investigate
the source export, transfers, changes in identifiers and reopened cases before
reporting a rate. Keep already-overdue cases visible but separate from new
misses. Use the joint report when the next window's denominator would omit
cases completed early. A complete inventory still does not measure waiting
time before intake or the effects of a review on someone receiving a service.

## Implemented reliability work

The November intake hardening addresses observed implementation defects rather
than adding another profile. Pilot, Shadow, operational-pilot, assurance, SCuBA,
and drift paths share bounded, strict JSON admission where applicable. Duplicate
keys, non-finite numeric overflow, unpaired Unicode surrogates, excessive JSON
structure, and coerced identity/claim types are rejected. This follows the
interoperability concerns discussed in [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259),
with project-specific size and semantic limits; it is not a JSON certification.

Shadow manifest verification hashes the exact parsed bytes. Gate replay preserves
JSON types instead of equating `true` and `1`. Producer-generated v1 artifacts and
statistical rules remain unchanged; input admission is deliberately stricter.
Plan validation and hashing also share a byte buffer, while manifest schema
errors no longer echo untrusted keys. Supported ScubaGear UTF-8 BOM inputs retain
their original raw-byte digest. See [admission boundaries](PILOT_GATE.md#evidence-admission-and-replay-boundaries)
and the [verification record](VERIFICATION_2026_11_19.md).

The installed-wheel pilot check runs outside the checkout, without environment
credentials, network access, pickle/joblib, or ML framework imports. It exercises
packaged fixtures, signing, OSCAL, exports, read-only verification, and rejection
of tampering. This tests that the delivered software path works; it does not
test real-world detection accuracy or provide an OS-enforced sandbox.

The next evidence-binding milestone reconstructs complete signed LureEval claims
and OSCAL observations against their current pilot. Optional policy attachments
must match the registered detector, threshold and bound artifact. A valid
signature or matching policy name alone is insufficient. This applies the
expectation-checking principle described in
[SLSA verification guidance](https://slsa.dev/spec/v1.2/verifying-artifacts);
it does not establish a SLSA level or trusted agency issuer.

Reviewers can now use `lurescope shadow verify-gate` without overwriting evidence.
The browser shows LureEval and gate results as unverified claims. The paired
producer rejects inconsistent population/routing/slice claims and ships an
expanded language-neutral conformance kit. These are useful independent-review
tools, not substitutes for access separation or an external operational study.

## Stop conditions and remaining work

### Local readiness snapshot — 30 November 2026

Subsequent work closed specific reproducible gaps in the source branch:

| Review concern | Implemented safeguard | Important remaining limit |
|---|---|---|
| An email authentication assertion is misread | Bounded, shared-vector interpretation of Authentication-Results; unsupported syntax retains an inspection-gap cue | Uploaded headers are not trusted gateway evidence; no DNS or sender authentication |
| A signed or exported report hides its own review cues | [Proof and inbox checks](LUREPROOF.md) reject risk below the stored score/context lower bound across all six exports | A coherent claim is not proof of execution, correct labels or incident confirmation |
| An uploaded report looks independently approved | [Evidence viewer](EVIDENCE_EXPLORER.md) labels LureProof risk as reported/unverified and checks displayed consistency | Full proof verification, trusted keys and source review remain separate |
| Held-out evaluation reuses training messages or mutable adapter state | Producer cross-generator evaluation rejects normalized-text overlap before all training and isolates callback copies | No semantic/pretraining contamination guarantee, malicious-code isolation or label withholding |

The [dated local verification record](VERIFICATION_2026_11_30.md) retains the
reproductions, limitations and exact artifacts. Final checkout tests passed
3,655 producer cases and 2,896 paired consumer cases; the browser suite passed
160. Actual installed-wheel checks and extracted-source tests also passed, with
their separate skip/warning counts recorded. The 1,072-record local model study
reproduced all six fold results after callback isolation. These are software and
numerical regression checks, not independent agency effectiveness measurements.

Nothing in this snapshot changes the release blocker above, resolves retained
advisory findings, grants deployment approval, or establishes economic benefit.
The next adoption evidence is still an independently reproduced, consented,
mission-scoped pilot with recorded workload and failure outcomes. The existing
public releases and hosted demos have not been updated by this local work.

The [checked lockfile SBOM projection](LOCK_SBOM.md) reconciles declared component
and dependency-edge coverage and has a separate reference-schema check. It is a
universal lock inventory, not an installed-product SBOM: component provenance,
licenses, artifact hashes, author signatures and deployment inventory still need
separate review. Successful export does not waive advisory findings.

The [portable core matrix](PORTABLE_CORE.md) adds installed-wheel, isolated checks
for selected evidence operations. It must not be substituted for target-platform
service/container validation or reviewed Windows ACLs. Remote runner success has
to be observed, not inferred from the presence of a workflow file.

The [dependency advisory workflow](DEPENDENCY_AUDIT.md) now retains locked inputs,
raw advisory results and explicit incomplete states. The local all-extras audits
flag Pillow in LureScope and Accelerate in LureBench; neither advisory listed a
patch at review time. Use a separate environment for optional PNG rendering.
[Compare the pilot's retained installation](DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline)
with the intended profile, including packages left from previous experiments.
Investigate unexpected packages, source references and version differences
before proceeding. Also [test the installed producer](PRODUCER_COMPATIBILITY.md):
matching names and versions do not prove the required capabilities are present.

Stop an evaluation if evidence cannot be reproduced, source bindings differ,
labels are incomplete, malformed inputs are rejected, control identity changes,
or a gate is insufficient/failing. Do not repair inputs silently, selectively
omit failures, tune thresholds on the reporting cohort, or relabel a synthetic
success as production evidence. Follow the documented error and recovery path.

Priority work still needed before recommending real deployment:

1. An independent team reproduces an approved pilot and reports useful decisions,
   analyst time, false-positive burden, missing outcomes, and uncertainty.
2. A protected held-out evaluation and independently reviewed methodology account
   for lineage, model selection, repeated inspection, and distribution shift.
3. Deployment-specific security review covers trust roots, secrets, permissions,
   data retention, operational recovery, monitoring, and release/update ownership.
4. Publish a consented case study with reproducible minimized evidence and limits;
   never publish private messages or claim endorsements that were not granted.

The current filesystem checks assume trusted ancestors and a quiescent local
bundle. They are not an atomic multi-file snapshot, a multi-writer protocol, or
remote attestation. Synthetic test counts, stars, and forks cannot replace
independent operational evidence.
