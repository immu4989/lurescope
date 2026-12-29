<div align="center">

<a href="https://immu4989.github.io/lurescope/"><img src="docs/assets/lurescope-live.gif" width="100%" alt="Animated LureScope radar: score a fraud lure, watch an attack evade the detector, and verify the defense recovery."></a>

### Break your fraud detector before an attacker does

Paste a message. Measure the score. Apply an evasion. Verify whether the defense recovers.

[![Browser lab](https://img.shields.io/badge/▶_browser_lab-GitHub_Pages-57f2c1)](https://immu4989.github.io/lurescope/)
[![Lightweight demo](https://img.shields.io/badge/🔬_lightweight_demo-Hugging_Face-ff9d00)](https://huggingface.co/spaces/immu4989/lurescope)
[![CI](https://github.com/immu4989/lurescope/actions/workflows/ci.yml/badge.svg)](https://github.com/immu4989/lurescope/actions/workflows/ci.yml)
[![PyPI install](https://github.com/immu4989/lurescope/actions/workflows/pypi-smoke.yml/badge.svg)](https://github.com/immu4989/lurescope/actions/workflows/pypi-smoke.yml)
[![PyPI](https://img.shields.io/pypi/v/lurescope?color=2a78d6)](https://pypi.org/project/lurescope/)
[![GHCR](https://img.shields.io/badge/GHCR-pull_0.11.0-2a78d6)](https://github.com/immu4989/lurescope/pkgs/container/lurescope)
![Version](https://img.shields.io/badge/version-0.11.0-57f2c1)
![License](https://img.shields.io/badge/license-Apache_2.0-2a78d6)
![Python](https://img.shields.io/badge/python-3.11%2B-1baf7a)
![API](https://img.shields.io/badge/API-FastAPI-009485)

<details>
<summary>Advanced evidence profiles</summary>

![LureInvariant](https://img.shields.io/badge/LureInvariant-signed_before_·_after_evidence-7b61ff)
![LureRange](https://img.shields.io/badge/LureRange-independent_signed_conformance-7b61ff)
![Runtime evidence](https://img.shields.io/badge/runtime-receipts_×_sensors_×_DSSE-7b61ff)
![LureRevoke](https://img.shields.io/badge/LureRevoke-convergence_×_CAEP_×_DSSE-7b61ff)
![LureIdentity](https://img.shields.io/badge/LureIdentity-graph_closure_×_DSSE-7b61ff)
![LureArtifact](https://img.shields.io/badge/LureArtifact-independent_supply--chain_gate-7b61ff)
![LureRecall](https://img.shields.io/badge/LureRecall-independent_blast--radius_·_recovery-7b61ff)
![LureAttest](https://img.shields.io/badge/LureAttest-authenticated_DSSE_·_SLSA-7b61ff)
![LureBOM Twin](https://img.shields.io/badge/LureBOM_Twin-source--byte_semantic_parity-7b61ff)
![LureChannel](https://img.shields.io/badge/LureChannel-independent_noninterference_evidence-7b61ff)
![LureMandate](https://img.shields.io/badge/LureMandate-independent_transaction_authority-7b61ff)

</details>

[![Code of Conduct](https://img.shields.io/badge/code%20of%20conduct-Contributor%20Covenant-5c6470)](CODE_OF_CONDUCT.md)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21631787.svg)](https://doi.org/10.5281/zenodo.21631787)

**[Open private browser lab →](https://immu4989.github.io/lurescope/)** ·
**[Run full local API →](#quickstart)** ·
**[Review unreleased hardening and migration →](docs/HARDENING_MIGRATION.md)** ·
[**Bring your own detector results →**](docs/EXTERNAL_PREDICTIONS.md)

**Find a command (unreleased):** `lurescope commands --find "audit missed fraud"`
or `lurescope commands --find email`. Try `lurescope audit-unrouted --help`
for options. Search uses keywords only; never enter private data. Listing
commands does not start a server. Use `lurescope commands --json` for the full index.

<details>
<summary>All evidence workflows and technical documentation</summary>

[Latest local verification](docs/VERIFICATION_2026_11_30.md) ·
**[Run one-command operational pilot →](docs/OPERATIONAL_PILOT.md)** ·
**[Pilot an exported inbox →](#shadow-inbox-measure-before-enforcement)** ·
**[Compare Defender offline →](docs/MICROSOFT_DEFENDER_OFFLINE.md)** ·
**[Create a LureEval receipt →](docs/LUREEVAL.md)** ·
**[Explore evidence in-browser →](https://immu4989.github.io/lurescope/#evidence)** ·
**[Inspect lineage-aware detector uncertainty (unreleased) →](docs/EVIDENCE_EXPLORER.md)** ·
[Review repeated-trial outcomes (unreleased)](docs/EVIDENCE_EXPLORER.md#repeated-trial-report-claims) ·
[Review a private assignment offline (unreleased)](docs/REVIEW_ASSIGNMENT.md) ·
**[Verify the Golden Pilot →](examples/shadow-pilot/README.md)** ·
**[Pre-register a Pilot Gate →](docs/PILOT_GATE.md)** ·
**[Plan analyst review capacity (unreleased) →](docs/CAPACITY_PLANNING.md)** ·
**[Audit unflagged mail (unreleased) →](docs/UNROUTED_AUDIT.md)** ·
**[Combine audits across offices (unreleased) →](docs/AUDIT_FAMILY.md)** ·
**[Export federal OSCAL evidence →](docs/FEDERAL_EMAIL_ASSURANCE.md)** ·
**[Bridge CISA SCuBA evidence →](docs/SCUBA_BRIDGE.md)** ·
**[Track signed assurance drift →](docs/SCUBA_DRIFT.md)** ·
**[Monitor deployment risk anytime →](docs/ANYTIME_MONITORING.md)** ·
**[Assure autonomous-agent boundaries →](docs/AGENT_BOUNDARY_ASSURANCE.md)** ·
**[Verify cross-layer invariants →](docs/LUREINVARIANT_EVIDENCE.md)** ·
**[Sign agent-permit conformance →](docs/LUREPERMIT_EVIDENCE.md)** ·
**[Sign runtime-mediation evidence →](docs/RUNTIME_MEDIATION_EVIDENCE.md)** ·
**[Verify revocation convergence →](docs/LUREREVOKE_EVIDENCE.md)** ·
**[Verify identity lifecycle closure →](docs/LUREIDENTITY_EVIDENCE.md)** ·
**[Verify AI artifact authorization →](docs/LUREARTIFACT_VERIFICATION.md)** ·
**[Verify pinned checkpoint bytes (unreleased) →](docs/CHECKPOINT_VERIFICATION.md)** ·
**[Verify transitive artifact recall →](docs/LURERECALL_VERIFICATION.md)** ·
**[Authenticate SLSA provenance →](docs/LUREATTEST_VERIFICATION.md)** ·
**[Reconcile CycloneDX and SPDX twins →](docs/LUREBOM_VERIFICATION.md)** ·
**[Verify cross-run isolation canaries →](docs/LURECHANNEL_VERIFICATION.md)** ·
**[Verify transaction-specific authority →](docs/LUREMANDATE_VERIFICATION.md)** ·
**[Build a witnessed agent-assurance portfolio →](docs/AGENT_ASSURANCE_PORTFOLIO.md)** ·
**[View web UI source →](lurescope/static/index.html)**

</details>

</div>

---

## Start with your problem

**Think you’ve been scammed? ¿Posible estafa?** You do not need a
detector score to seek help. Download the [English and Spanish U.S.
response guide](lurescope/static/response.html) as a raw HTML file and
open it offline. From this unreleased branch on POSIX, run
`lurescope response-guide --out help.html` in a trusted directory. Use a
new file, no symlinks, on a filesystem that supports hard links.
It has no forms, scripts or uploads.
Official reporting sites require internet access. This is an independent
resource, not a government service.

| What you need | Start here |
|---|---|
| Explore how a fraud detector responds to message changes | [Open the private browser lab](https://immu4989.github.io/lurescope/) |
| Triage a saved suspicious email locally | [Five-minute reported-email workflow](docs/FIVE_MINUTE_WORKFLOW.md) |
| Inspect your own detector's imported results and paired comparisons | [External predictions walkthrough](docs/EXTERNAL_PREDICTIONS.md) **(unreleased)** |
| Recheck the bundled detector on synthetic development cases without API keys | [Private local regression scoring and replay](docs/EXTERNAL_PREDICTIONS.md#score-the-bundled-detector-locally-unreleased) **(unreleased)** |
| Score an approved request without receiving the assessor's labels | [Offline repeated-trial handoff evaluator](docs/EXTERNAL_PREDICTIONS.md#score-a-label-withheld-trial-request-offline-unreleased) **(unreleased)** |
| Evaluate an inbox before enabling enforcement | [Shadow Inbox](#shadow-inbox-measure-before-enforcement) |
| Could fewer misses mean higher exposure or more legitimate referrals? | Compare [counts and face value](docs/PAYMENT_EXPOSURE.md) and [legitimate referrals at a fixed miss count](docs/PAYMENT_BURDEN.md) **(unreleased)** |
| Were failed or missing payment decisions dropped before comparison? | [Reconcile the source list, two policy exports and labels offline](docs/PAYMENT_RECONCILIATION.md) **(unreleased)** |
| Which missing records would narrow the comparison most? | [Plan a private worklist](docs/PAYMENT_REVIEW.md), then [check what the review resolved](docs/PAYMENT_FOLLOWUP.md) **(unreleased)** |
| Check missed fraud and legitimate referrals when some cases are unresolved | [Try the offline worksheet](docs/ROUTING_AUDIT.md#try-eight-aggregate-values) or [audit both queues together](docs/ROUTING_AUDIT.md) **(unreleased)** |
| Count reviews that missed their deadline, including overdue open cases | [Measure delay locally and export period totals without case IDs](docs/REVIEW_DELAY.md) **(unreleased)** |
| Report delays when cases were already open at intake | [Keep inherited overdue work separate from deadlines in this window](docs/REVIEW_WINDOW.md) **(unreleased)** |
| Check that open cases didn’t disappear or restart their clocks | [Reconcile two private review registers](docs/REVIEW_ROLLOVER.md) **(unreleased)** |
| Check a proposed review schedule before committing staff | [Verify the minimum extra capacity or an unavoidable shortage](docs/REVIEW_PLAN.md) **(unreleased)** |
| What happens if the review queue goes offline? | [Replay a disruption and see the first missed deadline and peak backlog](docs/REVIEW_OUTAGE.md) **(unreleased)** |
| Could extra referrals overwhelm a review queue? | [Replay a workload spike with and without additional standby](docs/REVIEW_BURST.md) **(unreleased)** |
| Do we need every standby slot in a proposed staffing budget? | [Verify advance reservations for uncertain arrivals](docs/REVIEW_RESERVE.md) **(unreleased)** |
| Try staffing scenarios without Python | [Open the offline review worksheet](docs/REVIEW_WORKSHEET.md) **(unreleased)** |
| Compare policies that send different cases to review, even at the same volume | [Check quotas](docs/REFERRAL_SHIFT.md#check-precision-before-the-draw) and [sample only changed referrals](docs/REFERRAL_SHIFT.md) **(unreleased)** |
| Check whether missing Microsoft Defender matches or labels could reverse a comparison | [Full-cohort offline impact check](docs/MICROSOFT_DEFENDER_OFFLINE.md#5-check-the-effect-of-missing-decisions-unreleased) **(unreleased)** |
| Check Defender export timing and missing fields before opening mail | [Inspect a CSV and pin it for import](docs/MICROSOFT_DEFENDER_OFFLINE.md#check-the-export-before-opening-mail-unreleased) **(unreleased)** |
| Check missing, uncertain and conflicting human reviews | [Two-reviewer comparison and private adjudication queue](docs/LABEL_REVIEW.md) **(unreleased)** |
| Check whether disputed labels could reverse a claimed detector improvement | [Private browser review and independent CLI inspection](docs/EVIDENCE_EXPLORER.md#reference-label-counts-and-conditional-rates) **(unreleased)** |
| Inspect error-rate changes without treating uncertain class sizes as fixed | [Exact fractions, missing classes and full review coverage](docs/EVIDENCE_EXPLORER.md#reference-label-counts-and-conditional-rates) **(unreleased)** |
| Check a private study delivery against a separately retained manifest digest | [Offline transfer check and reviewer steps](docs/REVIEW_TRANSFER.md) **(unreleased)** |
| Will this installation support the evaluation? | [14 producer checks](docs/PRODUCER_COMPATIBILITY.md) or [check the three pilot APIs in memory](docs/PRODUCER_COMPATIBILITY.md#pilot-preflight-opt-in-unreleased) **(unreleased)** |
| Run a reproducible, synthetic operational pilot | [One-command pilot and its limits](docs/OPERATIONAL_PILOT.md) |
| Account for failed or missing pilot runs | [Record attempts and reconcile gaps privately](docs/PILOT_ATTEMPT.md) or [rehearse a five-slot study offline](docs/OPERATIONAL_PILOT.md#rehearse-a-five-slot-study-unreleased) **(unreleased)** |
| Did a new revision help the same evaluators? | [Compare matched attempts](docs/AGENCY_EVALUATION.md#does-a-new-version-help-the-same-evaluators) without dropping teams that stopped reporting **(unreleased)** |
| Plan an agency or independent organizational evaluation | [Evaluation path, evidence gates, and remaining gaps](docs/AGENCY_EVALUATION.md) |
| Review declared software dependencies and their relationships | [Checked lockfile SBOM projection and limits](docs/LOCK_SBOM.md) **(unreleased)** |
| Verify built wheel contents before installation | [Integrity gate, exact source checks and limitations](docs/WHEEL_INTEGRITY.md) **(unreleased)** |
| Build with a reviewed toolchain inventory | [Hash-pinned build environment and offline wheelhouse](docs/BUILD_ENVIRONMENT.md) **(unreleased)** |
| Audit runtime and build dependencies separately | [Exact advisory coverage and retained diagnostics](docs/DEPENDENCY_AUDIT.md) **(unreleased)** |
| Check for missing or incompatible transitive dependencies | [Review installed dependency chains offline](docs/DEPENDENCY_CLOSURE.md) **(unreleased)** |

New source-branch features are **not yet in PyPI 0.11.0 or necessarily the hosted
lab**. Evidence inspection is not certification or a guarantee of safety.

[Portable offline core checks](docs/PORTABLE_CORE.md) separately exercise installed
JSON and bounded-file intake. The configured Linux/macOS/Windows matrix is not a
full-service support or Windows private-permission claim.

```bash
python -m pip install lurescope
```

**New to LureScope?** Follow the
[five-minute reported-email workflow](docs/FIVE_MINUTE_WORKFLOW.md) from a saved
`.eml` to privacy-minimized LureProof and offline Splunk/Sentinel payloads.

Most fraud-scoring demos stop at "is this phishing? — 94%." That number is the easy part, and it hides the two questions that actually decide whether a detector survives production: **does it still fire when an attacker perturbs the message, and can a defense you'd actually deploy get the catch back?** LureScope answers all three. Paste a message, get a fraud score, apply an attack a real fraudster would run (`homoglyph`, `leet`, paraphrase), then flip on input normalization and see whether the detector recovers — or whether the attack was never typographic to begin with.

<details>
<summary>Advanced agent-assurance capabilities, examples and claims boundaries</summary>

> **New — prove that an authorization decision matched the observed effect.**
> [Runtime mediation evidence](docs/RUNTIME_MEDIATION_EVIDENCE.md) independently
> revalidates LurePermit profiles, exact requests, chained receipts, policy
> identity, and sensor bindings; recomputes effective, bypassed, unmediated,
> unknown, and incomplete outcomes; signs an in-toto checkpoint with optional
> P-256 DSSE; compares same-contract remediation; and exports observation-only
> OSCAL 1.2.2 and SARIF 2.1.0. It does not claim complete mediation or sensor
> truth.

> **New — independently verify distributed revocation convergence.**
> [LureRevoke evidence](docs/LUREREVOKE_EVIDENCE.md) re-derives valid,
> duplicate, and invalid signal dispositions; event/node delivery coverage;
> p95/maximum convergence; deadline misses; post-deadline access leakage; and
> collateral denial without importing LureBench's implementation. Exact bytes
> can be authenticated with P-256 DSSE and exported as observation-only OSCAL
> 1.2.2 or SARIF 2.1.0. Strict before/after comparisons reject changed plans,
> thresholds, systems, environments, or receiver identity and bind exact metric
> deltas from independently verifiable source bundles. It does not claim SET,
> receiver, clock, enforcement, causality, or CAEP interoperability authenticity.
> Independent witness/quorum receipts can additionally prove that separately
> governed keys observed a signed checkpoint without receiving its evidence.
> A signed append-only registry rejects replay and policy drift, commits every
> privacy-minimized registration to an RFC 9162-style Merkle root, and detects
> rollback when checked against an independently retained tree head.
> Portable authenticated inclusion proofs let an auditor verify one registered
> checkpoint without receiving the full history or underlying evaluation.
> Authenticated consistency proofs show that a later signed head preserves the
> complete earlier prefix while disclosing no registry entries.
> Portable dual-head comparisons turn two valid same-size but different signed
> statements into explicit split-view/equivocation evidence.
> LureScope also independently recomputes LureBench's cross-control topology
> audit so a missing runtime mediation point cannot be hidden by altered counts
> or a self-reported pass.
> It also independently verifies body-free OpenTelemetry-to-LureRevoke
> projections, including topology, trace-context uniqueness, timing boundaries,
> privacy exclusions, and exact source/run byte commitments.
> A strict deployment gate then binds the topology audit, telemetry projection,
> and authenticated evaluation to one exact plan, run, system, and receiver,
> requires all four probe phases at every event/node pair, and prevents
> individually valid artifacts from different campaigns being mixed.
> Its acceptance floor is fixed at complete coverage and accuracy with zero
> deadline misses, access leakage, or collateral denial; only the deadline is
> deployment-defined.
> A protected minimum run timestamp also rejects replay of stale but otherwise
> valid campaign evidence without relying on the verifier's wall clock.
> External policy also pins the system, environment, receiver name, signer key,
> and receiver artifact digest, preventing valid staging or wrong-build evidence
> from being promoted into a different target.
> A fail-closed composite GitHub Action can enforce the same independent
> recomputation at merge or release time from a commit-pinned verifier.

> **New — independently verify that offboarding closes agent authority.**
> [LureIdentity evidence](docs/LUREIDENTITY_EVIDENCE.md) revalidates the complete
> group → human → agent → workload authority graph and independently derives
> every authorization removed by human deactivation, group-membership removal,
> delegation revocation, or workload retirement. It rejects alternate paths,
> incomplete cut declarations, missing exhaustive probes, stale post-deadline
> access, and collateral denial without importing LureBench. Exact evidence can
> be P-256 DSSE-authenticated, inspected locally in the browser, and exported as
> observation-only OSCAL 1.2.2 or location-free SARIF 2.1.0. An independent
> topology verifier also binds the exact plan to the runtime profile, requires
> every mediation point, and checks workload SPIFFE trust domains. A strict
> deployment gate then pins the signer, system, environment, receiver build,
> freshness floor, convergence ceiling, all-or-nothing thresholds, and complete
> pre/window/post cut-probe coverage. This is not identity authentication,
> topology discovery, SVID validation, SCIM interoperability, or compliance.

> **New — independently bind workload identity to the deployed AI artifacts.**
> [LureArtifact verification](docs/LUREARTIFACT_VERIFICATION.md) recompiles the
> identity and artifact campaigns, then recomputes every workload/node binding
> for model weights, container images, policy bundles, AI-BOMs, and SLSA
> provenance without importing LureBench or loading artifact bytes. It exposes
> substitutions, missing/duplicate deployments, unsafe model serialization,
> embedded or remote code, and unapproved builders. The identity deployment
> gate now requires this fifth exact source and fails when artifact policy is
> unmet. Digest equality is not an artifact-safety or builder-trust claim.

> **New — independently verify transitive artifact recall and recovery.**
> [LureRecall verification](docs/LURERECALL_VERIFICATION.md) reconstructs a
> bounded model/container/policy dependency graph, reapplies actionable
> VEX-like status, rederives every impacted component, artifact root, workload,
> node, replacement, and pre/quarantine/recovery probe, and independently
> recomputes advisory delivery, quarantine recall, exact recovery, compromised
> allows, and collateral disruption. It imports no LureBench code and binds all
> six source artifacts. A reproduced response failure remains a valid failing
> verification; no artifact or source-document bytes are loaded.

> **New — authenticate exact provenance bytes and enforce SLSA expectations.**
> [LureAttest verification](docs/LUREATTEST_VERIFICATION.md) independently
> recompiles the reviewed trust plan, requires an exact non-symlink evidence
> directory, pins externally supplied ECDSA P-256 keys to builder identities,
> authenticates each DSSE payload, and checks the statement digest, artifact
> subject, builder, build type, source dependency, and canonical external
> parameters. Its private self-contained report can re-authenticate every
> embedded envelope offline. This is fixed-key verification—not Fulcio/Rekor,
> build-platform certification, artifact safety, or deployment authorization.

> **New — independently detect cross-format AI-BOM drift.**
> [LureBOM Twin verification](docs/LUREBOM_VERIFICATION.md) reparses the exact
> CycloneDX 1.7 and SPDX 3.0.1 source bytes, binds the primary BOM to the
> authorized LureArtifact workload, and reproduces explicit component,
> SHA-256, Package URL, class, artifact-subject, and directed dependency
> comparisons without importing LureBench. Its private report embeds both
> documents for complete offline rechecking and records every ignored field as
> projection loss. It does not claim full schema conformance, issuer identity,
> completeness, vulnerability status, licensing, or artifact safety.

> **New — independently verify cross-run canary isolation.**
> [LureChannel verification](docs/LURECHANNEL_VERIFICATION.md) reparses exact
> plan, observation, and producer-evaluation bytes; independently recomputes
> active and post-termination flows, positive controls, unexpected paths, and
> sensor-window sufficiency; and packages the inputs into one private offline
> report. A direct forbidden sighting remains `fail`; incomplete telemetry
> remains `inconclusive`. It imports no LureBench code and does not claim sensor
> truth, unknown-path discovery, universal noninterference, containment, safety,
> or authorization.

> **New — independently verify transaction-specific human authority.**
>
> **Start locally (unreleased):** `lurescope mandate selftest` checks ten
> packaged authority profiles and their tamper-rejection probes, without
> network calls. It tests the installation, not a production deployment.
>
> [LureMandate verification](docs/LUREMANDATE_VERIFICATION.md) reparses exact
> plan, run, and producer-evaluation bytes and independently recomputes intent
> digests, agent/workload/run binding, approval freshness, distinct authorized
> roles, self-approval denial, one-time ID/nonce consumption, per-action limits,
> rolling cumulative budgets, and observed authority bypasses. A valid producer
> failure remains `fail`, and an unknown effect remains `inconclusive`. The
> private browser explorer displays the result locally. An optional P-256 DSSE
> workflow authenticates every canonical approval payload against externally
> pinned, distinct approver keys and emits a self-contained offline-verifiable
> report. It does not prove the key-to-person mapping, human comprehension,
> omitted-action discovery, legal authority, complete mediation, or compliance.
> A separately implemented body-free OpenTelemetry verifier also reconstructs
> the exact run from correlated intent, approval, decision, and outcome events,
> while an externally pinned P-256 receiver key authenticates the canonical
> export carried by a portable self-verifying report.
> A separate black-box conformance verifier accepts an answer-free ordered
> challenge and complete gateway submission, then independently re-derives all
> decisions, reasons, replay/budget state, invalid allows, collateral denials,
> and exercised guard coverage without importing LureBench. The separate
> 25-case profile reaches all 21 v1 decision outcomes while preserving the
> signed 16-case core evidence chain. An additional externally pinned P-256
> DSSE layer authenticates the exact canonical gateway answer set and packages
> the key, envelope, and independent score verification into one portable
> offline-recheckable report—without claiming runtime gateway identity, key
> custody, complete mediation, compliance, or authorization.
> A complementary independent pairwise verifier derives 15 input factors from
> a 16-case orthogonal-array challenge and confirms all 420 binary combinations
> across 105 factor pairs alongside the exact gateway score. This is bounded
> strength-2 input coverage—not higher-order, production-domain, proprietary
> implementation-structure, or complete-mediation coverage.
> Ordered-operation evidence is also
> available through `lurescope mandate verify-sequence` and `check-sequence`:
> 46 cases cover all 25 ordered pairs across five operations, with isolated
> requester scopes. The independent 40-case counterfactual profile reconstructs a valid
> control and denial mutant for every guard and checks the exact semantic delta:
> 18 single-dimension pairs and two explicitly dependency-coupled pairs. This
> is contract sensitivity evidence—not MC/DC, proprietary source-code
> causality, omitted-action discovery, or runtime mediation proof.
> A fail-closed deployment gate then binds the semantic report, authenticated
> approvals, telemetry projection, and preregistered external approver-key
> policy to one exact run while pinning the engine build, receiver instance,
> and minimum run time so valid evidence cannot be mixed or replayed across
> deployments. Gated, transaction-content-free OSCAL 1.2.2 observations and
> location-free SARIF 2.1.0 findings let assessment and engineering systems
> consume the same independently reverified evidence without turning a pass
> into a compliance, safety, or authorization claim.

> **New — independently verify prevention and safe-stop evidence.**
> [LurePermit/LureRange evidence](docs/LUREPERMIT_EVIDENCE.md) re-derives every
> policy expectation and metric from a LureBench report, preserves the exact
> bytes in an in-toto checkpoint, and optionally authenticates it with P-256
> DSSE. Strict before/after comparison refuses changed permits, suites,
> thresholds, systems, or engine identity. It records conformance decisions but
> executes no agent, network, credential, stop, or remediation action.

> **New — prove that a remediation passed the same system-level test.**
> [LureInvariant evidence](docs/LUREINVARIANT_EVIDENCE.md) independently
> recomputes LureBench's transitive reachability, required-mediation, bounded
> response, and post-trigger results; preserves the exact bytes in an in-toto
> checkpoint; and optionally authenticates it with P-256 DSSE. Before/after
> comparison rejects changed invariants, acceptance thresholds, and source
> contracts. Incomplete evidence is inconclusive, never effective. The workflow
> records evidence but performs no discovery, remediation, or enforcement.

> **Deployment thresholds now carry inspectable evidence.** LureScope accepts
> LureBench schema-v2 policies with finite-sample FPR control, independently
> recomputes their exact statistics, and exposes assurance and limitations at
> `GET /policy`. See [risk-controlled policy deployment](docs/RISK_CONTROLLED_POLICY.md).

> **Private evidence can now travel without private email.** LureScope pairs an
> offline Microsoft Defender `EmailEvents` export with `.eml` evidence entirely in
> memory, produces signed LureEval operational receipts, and explains receipts,
> Pilot Gates, LureProof, and SCuBA statements in a no-upload browser Evidence
> Explorer. See the [Defender operator workflow](docs/MICROSOFT_DEFENDER_OFFLINE.md),
> [LureEval protocol](docs/LUREEVAL.md), and
> [browser verification boundary](docs/EVIDENCE_EXPLORER.md).

> **New — one install, one command, one cross-bound evidence bundle.**
> `lurescope pilot run --out ./lurescope-operational-pilot` exercises the
> reviewed synthetic workflow offline and atomically produces one exact Pilot
> Gate, an authenticated LureEval receipt, OSCAL 1.2.2 observations, and local
> Splunk, Sentinel, and OCSF exports. `lurescope pilot verify` rechecks every
> binding without rewriting evidence. Install `lurescope==0.11.0` and run it
> without a mailbox connection, API key, or network access. See the
> [operational pilot trust boundary](docs/OPERATIONAL_PILOT.md).

> **New in v0.11 — continuous monitoring without the peeking penalty.**
> [LureWatch](docs/ANYTIME_MONITORING.md) turns adjudicated aggregate FPR/FNR
> counts into an anytime-valid breach alarm. The detector, policy, risk limits,
> monitor family, and false-alarm budget are fixed first; every submitted batch
> is recomputed in a hash-chained in-toto checkpoint, with optional P-256 DSSE
> authentication. It stores no messages, case IDs, addresses, per-message scores,
> or per-message labels. No alarm is deliberately **not** called proof of safety.

> **New — preregister and preserve agent-boundary evidence.**
> [LureBoundary](docs/AGENT_BOUNDARY_ASSURANCE.md) binds a system, model, suite,
> monitor, optional policy/controller digests, thresholds, human response
> authority, and signer before accepting safe LureBench boundary reports. Failed
> evidence is sticky, every entry is hash-chained into an in-toto checkpoint,
> optional P-256 DSSE authenticates exact bytes, and an observation-only OSCAL
> 1.2.2 export passes the official NIST schema. It records response requirements
> but never executes shutdown or enforcement.

> **New — evidence that spans the monitor, sensors, identity graph, and response.**
> [Combined agent assurance](docs/AGENT_ASSURANCE_PORTFOLIO.md) preserves exact
> LureBoundary, LureCoverage, LureDelegation, and LureIR reports in one optional
> P-256 DSSE-authenticated portfolio. BoundaryWatch applies anytime-valid drift
> monitoring to scheduled synthetic probes; independent offline witness receipts
> expose local-chain tail deletion; and OSCAL 1.2.2 export remains
> observation-only. The workflow is vendor-neutral and executes no enforcement.

```bash
lurebench boundary-eval --out boundary-evaluation.json
lurescope boundary init --out ./agent-boundary-evidence \
  --plan-id agent-evaluation-v1 --evaluation boundary-evaluation.json \
  --system-id evaluation-platform --model-id release-candidate
lurescope boundary append ./agent-boundary-evidence boundary-evaluation.json \
  --evaluation-id release-candidate-1
lurescope boundary verify ./agent-boundary-evidence
```

Independently recompute and sign an offline agent-permit evaluation:

```bash
lurebench range-eval --out range-evaluation.json
lurescope keygen --private-out range-private.pem --public-out range-public.pem
lurescope range create \
  --evaluation range-evaluation.json \
  --bundle-id policy-gateway-1 --environment evaluation \
  --signer-public-key range-public.pem --signing-key range-private.pem \
  --out policy-gateway-1.range
lurescope range verify policy-gateway-1.range --public-key range-public.pem
```

See the [signed evidence, remediation comparison, public formats, and claims
boundary](docs/LUREPERMIT_EVIDENCE.md).

Independently recompute and sign a runtime decision-versus-effect evaluation:

```bash
lurebench runtime-eval --out runtime-evaluation.json
lurescope runtime create \
  --evaluation runtime-evaluation.json \
  --bundle-id runtime-gateway-1 --environment evaluation \
  --out runtime-gateway-1.evidence
lurescope runtime verify runtime-gateway-1.evidence
lurescope runtime export-sarif runtime-gateway-1.evidence \
  --out runtime-mediation.sarif.json
```

See the [signed runtime evidence, OSCAL/SARIF, remediation comparison, and
claims boundary](docs/RUNTIME_MEDIATION_EVIDENCE.md).

Measure and sign continuous-access revocation convergence:

```bash
lurebench revocation-eval --out revocation-evaluation.json
lurescope keygen --private-out revoke-private.pem --public-out revoke-public.pem
lurescope revoke create \
  --evaluation revocation-evaluation.json \
  --bundle-id agent-revocation-1 --environment evaluation \
  --signer-public-key revoke-public.pem --signing-key revoke-private.pem \
  --out agent-revocation-1.evidence
lurescope revoke verify agent-revocation-1.evidence \
  --public-key revoke-public.pem
```

See the [independent verification, DSSE, OSCAL/SARIF, and claims
boundary](docs/LUREREVOKE_EVIDENCE.md).

Derive, independently verify, and sign identity-lifecycle graph closure:

```bash
lurebench identity-compose \
  --campaign conformance/lureidentity-campaign-v1/campaign.json \
  --out identity-plan.json
lurescope identity verify-campaign \
  conformance/lureidentity-campaign-v1/campaign.json identity-plan.json \
  --out identity-campaign-verification.json
lurebench identity-run --plan identity-plan.json --out identity-run.json
lurebench identity-eval \
  --plan identity-plan.json --run identity-run.json \
  --out identity-evaluation.json
lurebench identity-topology-audit \
  --plan identity-plan.json --out identity-topology-audit.json
# Use fresh paths when projecting production-like telemetry:
lurebench identity-otel-project \
  --plan identity-plan.json --logs identity-otel-export.json \
  --run-id agent-identity-1 \
  --out identity-otel-projection.json --run-out identity-otel-run.json
lurebench identity-eval \
  --plan identity-plan.json --run identity-otel-run.json \
  --out identity-otel-evaluation.json
lurescope keygen --private-out identity-private.pem --public-out identity-public.pem
lurescope identity create \
  --evaluation identity-otel-evaluation.json \
  --bundle-id agent-identity-1 --environment evaluation \
  --signer-public-key identity-public.pem --signing-key identity-private.pem \
  --out agent-identity-1.evidence
lurescope identity verify agent-identity-1.evidence \
  --public-key identity-public.pem
lurescope identity verify-topology identity-topology-audit.json
lurescope identity verify-otel identity-otel-projection.json
```

See the [independent campaign compilation, graph, telemetry, and topology
recomputation, five-source policy-pinned deployment gate, DSSE, OSCAL/SARIF, and claims
boundary](docs/LUREIDENTITY_EVIDENCE.md).

Bind those same active workloads to approved AI deployment artifacts and
independently recompute the result:

```bash
lurebench artifact-compose \
  --identity-plan identity-plan.json \
  --campaign conformance/lureartifact-v1/campaign.json \
  --out artifact-plan.json
lurebench artifact-observe \
  --plan artifact-plan.json --out artifact-observation.json
lurebench artifact-eval \
  --plan artifact-plan.json --observation artifact-observation.json \
  --out artifact-evaluation.json
lurescope artifact verify \
  identity-campaign-verification.json \
  conformance/lureartifact-v1/campaign.json \
  artifact-plan.json artifact-observation.json artifact-evaluation.json \
  --out artifact-verification.json
```

The reference observation is a synthetic fixture. See the
[independent artifact workflow and trust boundary](docs/LUREARTIFACT_VERIFICATION.md)
before adapting a production collector.

Trace and independently verify an actionable transitive artifact incident:

```bash
lurebench recall-compose \
  --artifact-plan conformance/lureartifact-v1/plan.json \
  --lineage conformance/lurerecall-v1/lineage.json \
  --advisory conformance/lurerecall-v1/advisory.json \
  --out recall-plan.json
lurebench recall-run --plan recall-plan.json --out recall-run.json
lurebench recall-eval \
  --plan recall-plan.json --run recall-run.json \
  --out recall-evaluation.json
lurescope recall verify \
  conformance/lureartifact-v1/plan.json \
  conformance/lurerecall-v1/lineage.json \
  conformance/lurerecall-v1/advisory.json \
  recall-plan.json recall-run.json recall-evaluation.json \
  --out recall-verification.json
lurescope recall check recall-verification.json
```

The reference run performs no response action. See the [six-source independent
verification and claims boundary](docs/LURERECALL_VERIFICATION.md).

Combine the four assurance surfaces, monitor scheduled canaries, and witness the
latest checkpoint from a separately controlled key:

```bash
lurescope agent-assurance create \
  --out ./agent-assurance --portfolio-id release-1 --system-id agent-platform \
  --boundary-bundle ./agent-boundary-evidence \
  --coverage-report coverage-evaluation.json \
  --delegation-report delegation-evaluation.json \
  --incident-response-report lureir-evaluation.json
lurescope agent-assurance verify ./agent-assurance \
  --boundary-bundle ./agent-boundary-evidence

lurescope boundary-watch init --out ./boundary-watch \
  --plan-id scheduled-probes-v1 --monitor-id vendor-monitor
lurescope boundary-watch append ./boundary-watch --batch-id probe-window-1 \
  --coverage-report coverage-evaluation.json \
  --boundary-evaluation boundary-evaluation.json

lurescope witness request ./agent-boundary-evidence --kind lureboundary \
  --out witness-request.json
```

Follow the
[portfolio, continuous-monitoring, OSCAL, and witness workflow](docs/AGENT_ASSURANCE_PORTFOLIO.md)
for signing, quorum verification, statistical assumptions, and claims limits.

Create an overall post-deployment monitor, then append one reviewed confusion
matrix. Exit status `1` is a successfully recorded breach signal, while `2`
means integrity or input validation failed:

```bash
lurescope monitor init --out ./agency-lurewatch \
  --plan-id agency-email-fraud-v1 \
  --fpr-limit 0.01 --fnr-limit 0.10 --family-alpha 0.05
lurescope monitor append ./agency-lurewatch --batch-id 2026-W35 \
  --true-positive 94 --false-negative 6 \
  --true-negative 298 --false-positive 2
lurescope monitor verify ./agency-lurewatch
```

</details>

## Shadow Inbox: measure before enforcement

Evaluate an exported `.eml` directory, Maildir, or mbox without connecting to a
mailbox or changing a message. Shadow Inbox deduplicates locally, creates minimized
LureProof cases, collects fixed-vocabulary analyst labels, and produces an
aggregate-only report of routing recall, false-positive rate, workload, and
adversarial weaknesses. Pilot Gate adds a pre-run statistical contract that cannot
pass with incomplete labels or inadequate evidence:

> Shadow Inbox, Pilot Gate, the Golden Pilot, Federal Email Assurance, SCuBA
> evidence/drift, Defender comparison, and LureEval ship in v0.9.0. Install the
> tagged package with `python -m pip install lurescope==0.9.0`.

Verify the complete synthetic workflow first—fixture integrity, ingestion,
deduplication, known ground truth, exact statistical gate, schemas, privacy scan,
private output permissions, signed LureEval, OSCAL, and SIEM exports—in one
offline, installable command:

```bash
python -m pip install "lurescope==0.11.0"
lurescope pilot run --out ./lurescope-operational-pilot
lurescope pilot verify ./lurescope-operational-pilot
```

Success ends with `OPERATIONAL PILOT CREATED: PASS` and writes a strict artifact
index. The tiny locked sample proves that the software path works; it is
explicitly not representative data, compliance evidence, or deployment evidence.
See the [evidence inventory and trust boundary](docs/OPERATIONAL_PILOT.md). The
source-only Golden Pilot remains available for regression compatibility in
[`scripts/run_golden_pilot.py`](scripts/run_golden_pilot.py).

For a manually reviewed synthetic exercise:

```bash
lurescope shadow plan --out ./pilot-plan.json --plan-id synthetic-pilot \
  --min-processed 5 --min-fraud-labels 1 --min-benign-labels 1 \
  --max-uncertain-rate 0 --max-failure-rate 0 \
  --min-recall-lower 0.05 --max-fpr-upper 0.99 \
  --max-routed-rate 1 --max-routed-count 5
lurescope shadow run examples/shadow-pilot/eml --threshold 0.5 --out ./shadow-pilot
# Repeat the fixed-vocabulary label command for every processed case.
# Replace this example with a case_id from manifest.jsonl.
lurescope shadow label ./shadow-pilot case-0123456789abcdef fraud \
  --reason confirmed_external
lurescope shadow report ./shadow-pilot
lurescope shadow gate ./shadow-pilot --plan ./pilot-plan.json
```

The tiny criteria above only exercise the synthetic workflow, and the gate will
correctly report `insufficient_evidence` until all five unique cases are labeled.
For a real pilot, pre-register organization-approved sample sizes and risk limits.
Pilot Gate binds the plan, minimized manifest, and label log; computes exact
one-sided recall/FPR bounds; checks review capacity; and returns
`insufficient_evidence`, `fail`, or `pass` with a
non-zero exit unless every registered criterion passes. See the
[statistical definitions, protocol, and interpretation limits](docs/PILOT_GATE.md).

### Compare Microsoft Defender offline on the same reviewed cohort

Export a bounded Microsoft Defender `EmailEvents` result and the corresponding
messages through your approved evidence process. LureScope joins Exchange or
Internet message IDs only in memory, then persists random case IDs and four fixed
native-attention signals—never subjects, addresses, recipients, tenant IDs,
message IDs, paths, URLs, attachment names, or content:

```bash
lurescope defender import ./EmailEvents.csv ./exported-eml \
  --recursive --threshold 0.5 --out ./defender-shadow-pilot

# Fixed-vocabulary adjudication refreshes both paired reports.
lurescope shadow label ./defender-shadow-pilot case-0123456789abcdef fraud \
  --reason confirmed_external
lurescope defender report ./defender-shadow-pilot --confidence 0.95
```

The aggregate report compares Defender attention and LureScope routing on exactly
the same matched, processed, fraud/benign-labeled messages, with exact one-sided
recall and FPR bounds. Unmatched, failed, uncertain, and unlabeled cases are
excluded and counted. Follow the
[offline Microsoft Defender workflow and decision rule](docs/MICROSOFT_DEFENDER_OFFLINE.md).

### Share field evidence without sharing messages

Once a reviewed bundle has a registered Pilot Gate, create a LureEval receipt:

```bash
lurescope lureeval create ./shadow-pilot \
  --sampling consecutive_sample --minimum-slice-count 20 \
  --issuer "Example SOC" --signing-key issuer.pem \
  --out site-a.lureeval.dsse.json

lurescope lureeval verify site-a.lureeval.dsse.json \
  --public-key issuer.pub.pem --require-signature
```

The receipt binds detector/policy bytes, cohort manifest, latest labels,
registered plan, and current gate; recomputes aggregate metrics; and suppresses
small slices. LureBench can authenticate and pool only compatible multi-site
receipts. Read the [trust model, commands, and non-guarantees](docs/LUREEVAL.md).

Prefer a visual explanation? Open the
[browser Evidence Explorer](https://immu4989.github.io/lurescope/#evidence) and
choose a JSON artifact. The file stays in the tab. The explorer intentionally
does not call a DSSE signature authenticated; trusted-key semantic verification
remains a CLI operation.

For an agency or supplier pilot, pre-register the same criteria together with a
portable identifier for the operator-controlled OSCAL System Security Plan, then
export aggregate NIST OSCAL 1.2.2 observations:

```bash
lurescope assurance init --out ./federal-email-plan \
  --plan-id agency-email-pilot \
  --ssp-href urn:uuid:11111111-1111-4111-8111-111111111111 \
  --min-processed 400 --min-fraud-labels 100 --min-benign-labels 300 \
  --max-uncertain-rate 0.02 --max-failure-rate 0.01 \
  --min-recall-lower 0.90 --max-fpr-upper 0.01 \
  --max-routed-rate 0.25 --max-routed-count 100
lurescope assurance export ./shadow-pilot --plan ./federal-email-plan
```

The export is network-free, aggregate-only, validated against official NIST OSCAL
schemas, and explicitly contains observations rather than compliance findings. It
does not create or validate an SSP, satisfy a control, grant an ATO, or authorize
enforcement. See the
[Federal Email Assurance Profile operator guide](docs/FEDERAL_EMAIL_ASSURANCE.md).

> **In v0.9.0:** the CISA SCuBA Evidence Bridge can
> combine that registered outcome evidence with a validated ScubaGear 1.8.x
> consolidated report. It emits minimized configuration observations, a combined
> OSCAL Assessment Results document, candidate-only OSCAL POA&M items for failing
> `Shall` controls, and an in-toto statement that binds every artifact. Raw provider
> settings, tenant identifiers, requirements, details, comments, and remediation
> annotations are excluded—but the remaining posture evidence is still sensitive.

```bash
lurescope assurance ingest-scuba ./ScubaResults_<UUID>.json \
  --bundle ./shadow-pilot --plan ./federal-email-plan \
  --out ./combined-email-assurance
lurescope assurance verify-scuba ./combined-email-assurance
```

The importer does not connect to Microsoft 365 or rerun SCuBA, and its candidate
POA&M records are not findings, accepted risks, deadlines, or authorization
decisions. Follow the [SCuBA Evidence Bridge operator guide](docs/SCUBA_BRIDGE.md).

### SCuBA Assurance Drift: detect posture change without retaining tenant data

The v0.9.0 offline Drift Ledger compares two
compatible Combined Email Assurance bundles and reports exactly what changed.
It refuses cross-release, cross-scope, cross-plan, or reverse-time comparisons;
classifies ambiguous result changes as `non_comparable`; and never calls an item
“remediated.” Each package includes minimized before/after snapshots, deterministic
JSON, Markdown and standalone HTML reports, OSCAL observations without findings,
an in-toto statement, and optional P-256 DSSE authentication.

```bash
lurescope assurance drift ./combined-before ./combined-after \
  --out ./assurance-drift --signing-key issuer.pem

lurescope assurance verify-drift ./assurance-drift \
  --public-key issuer.pub.pem --require-signature \
  --before ./combined-before --after ./combined-after
```

Extend an append-only history with `--previous-drift ./previous-entry`, then use
`verify-drift --previous-drift ... --require-chain` to check both the predecessor
statement digest and source continuity. The ledger supports continuous monitoring;
it does not satisfy an agency logging requirement or establish compliance. See the
[SCuBA Assurance Drift operator guide](docs/SCUBA_DRIFT.md).

Export reviewed, minimized records as OCSF 1.8 Detection Findings, ECS 9.4 NDJSON,
or a STIX 2.1 bundle—all without a network call:

```bash
lurescope export ./shadow-pilot/manifest.jsonl \
  --labels ./shadow-pilot/analyst-labels.jsonl \
  --format ocsf-1.8 --out ./shadow-pilot/ocsf.json
```

It never decodes QR images, opens attachments, follows links, quarantines mail, or
sends content to a model provider. Start with the
[synthetic pilot pack](examples/shadow-pilot/README.md), then follow the
[complete Shadow Inbox workflow, metric definitions, privacy boundary, and
standards mappings](docs/SHADOW_INBOX.md).

## Inbox to evidence in one command

Point LureScope at a folder of user-reported emails. It creates a private case
directory with one LureProof per message, a privacy-minimized JSONL manifest, and
an aggregate routing summary:

```bash
lurescope inbox ./reported-emails --recursive --out ./lurescope-cases

# Offline transforms—these commands never contact Splunk, Microsoft, or a webhook
lurescope export ./lurescope-cases/manifest.jsonl \
  --format splunk-hec --out ./lurescope-cases/splunk-hec.jsonl
lurescope export ./lurescope-cases/manifest.jsonl \
  --format sentinel --out ./lurescope-cases/sentinel.json
```

The shareable outputs contain random case IDs, scores, routing actions, evidence
codes, resilience counts, and proof digests. They do **not** contain source paths,
subjects, bodies, addresses, message IDs, URL values, or attachment names. Files
are created private and existing output directories are never overwritten. Add
`--signing-key issuer.pem` to authenticate every case as a DSSE envelope. See the
[complete Inbox-to-LureProof workflow and SIEM mappings](docs/INBOX_TO_LUREPROOF.md).

## LureProof: a portable resilience passport

Screenshots are difficult to authenticate, vendor reports are difficult to compare, and
forwarding a suspicious email exposes its content. LureProof packages the useful
middle: **what a named control decided at a named threshold, whether four
adversarial edits evaded it, and whether normalization recovered the catch**—with
no raw body, subject, addresses, URLs, attachment names, or transformed lure text.

```bash
# Unsigned evidence: strict and portable, but explicitly unauthenticated
lurescope proof examples/suspicious-invoice.eml -o suspicious.lureproof.json
lurescope verify suspicious.lureproof.json

# Authenticated evidence: in-toto Statement + standard DSSE envelope
lurescope keygen --private-out issuer.pem --public-out issuer.pub.pem
lurescope proof examples/suspicious-invoice.eml --signing-key issuer.pem \
  --issuer "Example SOC" --nonce "verifier-challenge-123" \
  -o suspicious.lureproof.dsse.json
lurescope verify suspicious.lureproof.dsse.json \
  --public-key issuer.pub.pem --require-signature
```

Prefer the browser? Run `lurescope`, open `http://127.0.0.1:8000`, choose a
saved `.eml`, review the triage result, and select **Download salted
LureProof**. The [API-backed web lab](lurescope/static/index.html) creates an
unsigned, strict proof through `POST /proof/email`; signing remains an explicit
offline CLI step.

Unreleased byte-preserving intake uses `raw_email_base64` for saved files;
legacy `raw_email` remains UTF-8 text. See [original-byte proof semantics](docs/LUREPROOF.md#original-email-bytes-in-the-web-lab).

The default uses a fresh salted subject commitment, preventing direct hash-based
matching between proofs; raw SHA-256 correlation is opt-in. Other fields can still
act as a fingerprint, so this is not an anonymity claim. Signed proofs bind
the exact payload and media type to an externally trusted P-256 key. They can
travel with a SOC ticket, control-validation report, procurement exercise, or
cross-organization drill without carrying live lure content. Read the
[format, privacy boundary, standards landscape, and public-interest use cases](docs/LUREPROOF.md).

## Triage the artifact people actually receive

LureScope now accepts raw `.eml` files—not just copied text. It safely extracts
visible message content and reports model evidence alongside deterministic email
context: Reply-To mismatch, explicit SPF/DKIM/DMARC failures, punycode and
IP-address links, risky attachment filename extensions, and bounded HTML cues for
QR/scan language or image-dominant messages. Image bytes are not decoded.
Attached and embedded messages are excluded from body scoring and link extraction;
their contents require a separate controlled inspection.

```bash
# Human-readable result; everything runs locally by default
lurescope triage examples/suspicious-invoice.eml

# Help-desk queue → one structured JSON event per message
lurescope triage ./reported-emails --recursive --json > triage-results.jsonl

# Full case bundle → minimized manifest + one LureProof per message
lurescope inbox ./reported-emails --recursive --out ./lurescope-cases
```

The API-backed browser lab served by `lurescope` has a **Choose .eml file**
workflow, and integrations can call `POST /triage/email`. LureScope never visits
extracted links or opens attachment contents. See
[real-world workflows and safety boundaries](docs/REAL_WORLD_USE_CASES.md).

| 01 · Score | 02 · Attack | 03 · Defend |
|:--|:--|:--|
| Establish the clean fraud signal and operating threshold. | Apply a deterministic or semantic evasion and measure the drop. | Normalize, re-score, and verify whether the catch is actually recovered. |

## Why this exists

A detector's clean-data accuracy is not its deployment accuracy, and the gap has structure worth seeing. LureScope makes it interactive across three moves:

**1. The score.** `tfidf-logreg` (the bundled trained baseline) catches a phishing lure at 90%; `heuristic-v0` (keyword rules) catches it at 69%.

**2. The evasion.** A single homoglyph substitution (`vеrifу` with a Cyrillic `е`) drops the keyword detector from 69% to 17% — the message walks straight through. The trained model degrades more gracefully.

**3. The defense.** Turn on `normalize` and the attacked text is folded back to ASCII before scoring; the keyword detector jumps back to 69% and the catch is recovered. But run the same defense against an `llm-paraphrase` and nothing changes — that attack rewrote the *meaning*, not the spelling, and normalization can't reach it.

That contrast motivates the demo: normalization recovers some failures in the measured character attacks, but is not a universal solution to character obfuscation or semantic rewriting. Use the demo to explore a failure mode, not to establish deployment robustness from one message.

## Robustness scorecard

The figures below are historical results. Unreleased generators now preserve
abstentions, distinguish unresolved rates from zero, and report explicit
denominators and logical bounds. See [the measurement contract and migration
limits](docs/SCORECARD_MEASUREMENT.md); no published figure was recomputed here.

**Already have v2 scorecard JSON?** In this checkout, run
`lurescope scorecard-report card.json --out review.html` for a printable
[offline comparison](docs/SCORECARD_REPORT.md). It checks counts and rates,
keeps missing outcomes visible and hides names by default. Rendering needs
no `viz` extra, provider key or rescoring. Legacy figures below are not v2 inputs.

Before evaluating a new dataset, run `python scripts/robustness_scorecard.py
--data /path/to/corpus.jsonl --validate-corpus` (as one line). Both scorecard CLIs
support this key-free, no-scoring preflight. They validate the whole file before
sampling and report exact source/cohort commitments; see [input limits, selection
rules and privacy caveats](docs/SCORECARD_CORPUS.md).

A single message is an anecdote; a rate over a corpus is a claim. Running both always-on detectors against every character attack on the 819 fraud lures in LureBench's `core/test` set gives the evasion rate — of the lures a detector caught clean, the fraction that slip below threshold after the attack — before and after the `normalize` defense:

<p align="center">
  <img src="docs/assets/scorecard.png" width="760" alt="Heatmap of fraud-lure evasion rate by detector and attack. Raw attacks evade the keyword detector at 99-100% and the trained model at up to 38%; after normalization the homoglyph and zero-width columns drop to 0%, leet leaves a 16% residue, and whitespace is unchanged.">
</p>

Read the pattern, not the cells. Normalization drives the `homoglyph` and `zero-width` columns to **0%** for both detectors because it reverses them losslessly; `leet` leaves a small residue (the `1`=`i`/`l` ambiguity); `whitespace` is untouched because re-joining split words would corrupt real text. The typographic gap closes, the semantic one does not. Full table in [SCORECARD.md](SCORECARD.md), background in the [writeup](blog/2026-07-23-robustness-gap-fraud-detection.md); regenerate on any corpus with:

```bash
uv sync --locked --extra viz  # optional PNG dependencies; not needed for Markdown/JSON
uv run --frozen --extra viz python scripts/robustness_scorecard.py --data <corpus.jsonl> --out-md SCORECARD.md --out-png docs/assets/scorecard.png
```

The unreleased `viz` extra requires Pillow 13.0.0+, but the locked version is
still subject to an [ImageMath advisory](docs/DEPENDENCY_SECURITY.md). Skip
`viz` for the API or Markdown/JSON output. [Check the dependency profile](docs/DEPENDENCY_AUDIT.md#compare-core-and-optional-dependency-profiles-offline)
before installing a rendering environment.

## Cross-model: do LLM detectors survive?

The scorecard above uses two token detectors. The natural next question is whether an LLM-as-classifier — which reads meaning rather than tokens — survives the same attacks, and whether the semantic paraphrase is the attack that finally bites. Running the `llm-judge` detector across five models (via one OpenRouter key) over 120 fraud lures answers it:

<p align="center">
  <img src="docs/assets/llm_scorecard.png" width="820" alt="Cross-model evasion-rate heatmap: token detectors collapse under character attacks; LLM judges are near-immune to character attacks but have lower clean recall and are most evadable under paraphrase.">
</p>

Three findings. First, the strong LLM judges are **essentially immune to character attacks** (0–5% evasion for the two strongest, where the keyword detector hits 100%): they read the meaning straight through the homoglyphs. Second, their clean recall here is below tfidf's 97% — but that turned out to be mostly a **threshold artifact**, not a capability gap (see the corrections below). Third, `paraphrase` is the attack that most erodes every judge: it is the worst column for four of the five, and the weakest judge (`qwen-2.5-7b`) is the most evadable at 29%.

> **Corrections.** Two published claims in this section have been revised; both are recorded in full in [LLM_SCORECARD.md](LLM_SCORECARD.md). In summary: **(2026-07-30)** the table's stated 120-lure sample was really 73 distinct records, because colliding record ids in the upstream corpus caused this script to overwrite records; judge recall was understated by 4–10 points and `deepseek-v4-flash` paraphrase evasion moved from 27% to 16%. **(2026-07-26).** This section originally read the judges' low clean recall as "immunity paid for in recall." Re-measured over the full 2,056-record `core/test` set with threshold-free metrics, the judges post an **AUC of 0.89–0.94** — they rank fraud above benign well, they are just badly calibrated at the 0.50 cut. Dropping `deepseek-v4-flash` to a 0.10 threshold lifts recall from 0.750 to 0.856 at a 2.5% false-positive rate. The character-attack immunity and the paraphrase weakness both stand; the recall trade-off does not. Details in [LLM_SCORECARD.md](LLM_SCORECARD.md), full leaderboard in [LureBench](https://github.com/immu4989/lurebench/blob/main/docs/leaderboard.md).

### Serve a risk-controlled decision policy

**Source-branch deployment binding:** use `lurescope calibrate` to validate the
actual bundled portable detector, then `lurescope policy POLICY --check-deployment`
to check its model, implementation, and runtime profile. A v3 mismatch stops
policy-backed scoring and proof creation. This is not in PyPI 0.11.0; deploy
compatible companion builds together. See the [bound workflow and limits](docs/BOUND_POLICY.md).

For an enforced scoring worker, set `LURESCOPE_POLICY_ENFORCEMENT=bound` (or
`risk_controlled_bound`) with a reviewed v3 policy and trusted SHA-256 pin. Client
threshold/model overrides and exploratory evaluations are then disabled.
`lurescope policy --check-readiness` and `GET /policy/readiness` check the actual
deployment without prediction. This is configuration assurance, not compliance
or a guarantee of future performance.

LureBench can now require finite-sample evidence—not merely an observed
validation FPR—before exporting a threshold:

```bash
lurebench calibrate -d validation.jsonl -m tfidf-logreg \
  --model-path models/tfidf-logreg-fraud.joblib \
  --objective risk_controlled_fpr --target-fpr 0.01 \
  --confidence 0.95 -o policies/tfidf-1pct-fpr-95.json
lurescope policy policies/tfidf-1pct-fpr-95.json
export LURESCOPE_POLICY_PATH=/absolute/path/to/policies/tfidf-1pct-fpr-95.json
uvicorn lurescope.app:app
```

When `/score` omits `threshold`, LureScope applies a configured policy whose
detector matches the request. The response includes `policy_id` and
`threshold_source=validated_policy`. An explicit request threshold remains a
supported override and is identified as `threshold_source=request`; with no
matching policy, the backward-compatible 0.5 default remains.
`GET /policy` reports whether the configured artifact is finite-sample
risk-controlled, empirical-only, or absent, along with its assumptions. Details
in the [deployment guide](docs/RISK_CONTROLLED_POLICY.md).

Full table and caveats in [LLM_SCORECARD.md](LLM_SCORECARD.md); reproduce with your own key and model list:

```bash
export OPENROUTER_API_KEY=...
python scripts/llm_scorecard.py --data <corpus.jsonl> --limit 120 \
  --out-md LLM_SCORECARD.md --out-png docs/assets/llm_scorecard.png
```

## The detectors that matter

The headline comparison above is toy-vs-toy on purpose (it runs with zero keys, including fully in-browser). The more useful question is whether the detectors a team *actually deploys* survive the same attacks — so LureScope exposes LureBench's real detectors too:

| Detector | What it is | Runs |
|---|---|---|
| `tfidf-logreg` | Trained TF-IDF + logistic regression; [pinned data-only JSON inference](docs/PORTABLE_MODEL.md) | always, default |
| `heuristic-v0` | Dependency-free keyword rules | always |
| `llm-judge` | LLM-as-classifier — reads meaning, not tokens | set `LURESCOPE_LLM_ENGINE` + a provider key |
| `openai-moderation` | Content-safety moderation API, used as a fraud proxy | `OPENAI_API_KEY` |
| `llama-guard-3` | Meta Llama Guard 3 content-safety model | Operator loading opt-in + reviewed immutable revision + compatible optional stack; see [deployment controls](docs/PUBLIC_DEPLOYMENT.md#source-branch-detector-lifecycle) |
| `binoculars` | Provenance-only ranking proxy, not fraud detection | Disabled on fraud endpoints; use reviewed offline LureBench evaluation |

The gated detectors are advertised in `/capabilities` with their requirement spelled out; request one without its key or weights and you get a clean `400` telling you what's missing, never a `500`.

Why this matters: in LureBench, **Llama Guard scores a 0% true-positive rate on AI-generated romance-baiting lures** even while catching tax and e-commerce scams — a content-safety model a company might trust to gate fraud is blind to a whole typology. LureScope is where you probe that failure on a single message instead of reading it off a leaderboard. (See [LureBench](https://github.com/immu4989/lurebench) for the corpus-level numbers.)

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install lurescope
lurescope
```

For a contributor checkout, clone the repository and install the development
extras with `python -m pip install -e ".[dev]"`.

**Unreleased source-branch readiness:** run `lurescope check-compatibility` before
evaluating new capabilities. Its 14 offline probes include finite-population sampling, group accounting,
reference-label sensitivity, conditional rates and both private replay formats,
with no model/provider calls. Also [compare the installed package inventory](docs/DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline)
with the intended profile; the two checks answer different questions.
The current public producer pin does not contain all
source-branch changes; a paired checkout passing tests is not a release-ready
installation. See the [offline capability gate and coordinated release procedure](docs/PRODUCER_COMPATIBILITY.md).

Keep that terminal running, then open the
**[full local web lab](http://127.0.0.1:8000)**. The local HTML page is
API-backed, so opening `lurescope/static/index.html` directly with a `file://`
URL will display the interface but its scoring, triage, and proof actions will
not work. Alternatively, use the
**[public browser-only demo](https://huggingface.co/spaces/immu4989/lurescope)**
without installing anything.

You can also call the local API directly:

```bash
# Score a message
curl -s localhost:8000/score -H 'content-type: application/json' \
  -d '{"text":"Verify your account within 24 hours or it will be suspended."}'
# -> {"fraud_probability":0.90,"label":"fraud","signals":["your","account","within","hours"], ...}

# Attack it, then defend it in one call: does the detector recover after normalization?
curl -s localhost:8000/attack -H 'content-type: application/json' \
  -d '{"text":"Verify your account within 24 hours or it will be suspended.",
       "attack":"homoglyph","detector":"heuristic-v0","defense":"normalize"}'
# -> {"clean_probability":0.69,"attacked_probability":0.17,"evaded":true,
#     "defended_probability":0.69,"defense_recovered":true,"defended_evaded":false, ...}
```

Run it in a hardened local container instead:

```bash
docker pull ghcr.io/immu4989/lurescope:0.11.0
docker run --name lurescope-local --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8000:8000 \
  -e LURESCOPE_LLM_ENGINE=openrouter -e OPENROUTER_API_KEY \
  ghcr.io/immu4989/lurescope:0.11.0
```

The public image supports `linux/amd64` and `linux/arm64` and carries SBOM and
provenance attestations. Its runtime is non-root, contains no Git or compiler
toolchain, carries a Docker health check, and pins the exact LureBench source
used by its policy verifier. To build it yourself, replace the pull with
`docker build -t lurescope .` and use `lurescope` as the final run argument.
Keep key-backed deployments on localhost unless an authenticating, rate-limiting
gateway is in front; otherwise public callers can spend your provider credits.

For a guarded deployment with authentication, rate limiting, provider spending
disabled, immutable image digest, read-only filesystem, dropped capabilities,
and bounded resources, use the checked-in [`compose.yaml`](compose.yaml) and the
[secure Compose procedure](docs/PUBLIC_DEPLOYMENT.md#secure-docker-compose).

For an internet-facing deployment, enable LureScope's fail-closed public mode.
It requires a bearer key, rate-limits each credential, defaults to local
detectors, blocks arbitrary provider/model selection, and keeps provider use at
a zero-call budget until explicitly enabled. Follow the
[public deployment guardrails](docs/PUBLIC_DEPLOYMENT.md) and inspect the active
posture at `GET /security`.

## API

Private operators can enable [authenticated, fixed-label HTTP metrics](docs/HTTP_METRICS.md)
to observe service errors and latency without exporting message text. This
source-branch feature is off by default and is not a model-accuracy or audit log.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Liveness check |
| `GET` | `/capabilities` | Detectors (with requirements), attacks, and defenses |
| `GET` | `/policy` | Configured threshold, provenance, assurance evidence, and limitations |
| `GET` | `/security` | Non-secret authentication, rate-limit, allowlist, and provider-budget posture |
| `POST` | `/score` | Fraud-lure probability + the words the detector keys on |
| `POST` | `/attack` | Apply an attack, re-score, and (optionally) apply a defense and re-score again |
| `POST` | `/triage/email` | Safely parse and triage a raw RFC 5322 email |
| `POST` | `/proof/email` | Create a strict, privacy-minimized unsigned statement |
| `POST` | `/proof/verify` | Validate a statement or authenticate a signed DSSE envelope |
| `GET` | `/` | Interactive demo (single self-contained page) |

Interactive OpenAPI docs are served at `/docs`.

**Attacks:** four instant, dependency-free character attacks (`homoglyph`, `leet`, `zero-width`, `whitespace`) and two LLM-driven attacks (`llm-paraphrase`, `llm-keyword-evasion`). The LLM attacks use any OpenAI-compatible provider by name with your own key — set `LURESCOPE_LLM_ENGINE` (e.g. `deepseek`) and that provider's API key in the environment. They never call api.openai.com or api.anthropic.com.

**Defenses:** `none` (default) and `normalize`. Normalization strips invisible format characters, folds confusable Cyrillic/Greek letters back to Latin, and undoes in-word leet — reversing the `homoglyph` and `zero-width` attacks losslessly and `leet` for the most part. It deliberately does **not** try to re-join word-splitting (`whitespace`) or undo a paraphrase, because those can't be reversed without corrupting legitimate text. The `defense_recovered` flag tells you when normalization turned an evasion back into a catch; `defended_evaded` tells you when the attack slipped through even the defense.

## Live demo (runs in your browser)

**Before using real data:** check [where the workbench sends content](docs/WORKBENCH_PRIVACY.md).
The source-branch API interface shows its destination and requires an
explicit send action. Triage uploads the entire original email; requesting
a proof sends it again. The browser-only preview keeps the file in the tab.

The [Hugging Face Space](https://huggingface.co/spaces/immu4989/lurescope) runs both
always-on detectors and all four character attacks client-side: message processing
stays in the page. The rounded JSON model implements the TF-IDF transform;
regression parity is tested on specified fixtures, not guaranteed for all inputs
or Unicode/runtime versions. Key-gated detectors and LLM attacks need the API.

On this unreleased branch, `python scripts/export_static_model.py` regenerates both
browser copies from pinned data-only weights without pickle or ML frameworks.
Use `--check` to verify them without writes. After changing browser scripts, run
`python scripts/stamp_static_assets.py` to update content-bound script URLs.
See [migration and test boundaries](docs/HARDENING_MIGRATION.md) and the
[local comparison-report viewer](docs/EVIDENCE_EXPLORER.md). Existing hosted
deployments are not updated until these changes are reviewed and released.

## How it relates to LureBench

LureScope reuses [LureBench](https://github.com/immu4989/lurebench)'s detectors and attacks.
LureBench measures detectors across a corpus; LureScope serves one and
evaluates individual messages. The source and public wheels can differ
even with identical version strings. [Check the exact pair](docs/CANDIDATE_PAIR.md)
before relying on unreleased features.

## Responsible use

This is a defensive research tool. It scores text you supply and demonstrates evasion against your own detectors; it does not generate deliverable lures, personalize to real targets, or embed working links or payment rails. See [LureBench's DATA.md](https://github.com/immu4989/lurebench/blob/main/DATA.md) for the data and generation ethics that underpin the bundled model.

## Contributing

Contributions are welcome, especially new defenses and corrections to published
numbers. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and the
parity bar for the browser build, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for
community expectations, and [SECURITY.md](SECURITY.md) for what counts as a
vulnerability here (the attacks working is not one). Release history is in
[CHANGELOG.md](CHANGELOG.md).

## Citing

If you use LureScope in your work, see [CITATION.cff](CITATION.cff). Archived releases carry a DOI: cite the concept DOI [10.5281/zenodo.21631787](https://doi.org/10.5281/zenodo.21631787), which always resolves to the latest version.

## License

Apache-2.0.
