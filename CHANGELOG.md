# Changelog

## Unreleased

- [`check-compatibility --pilot`](docs/PRODUCER_COMPATIBILITY.md#pilot-preflight-opt-in-unreleased)
  tests replication, late evidence and matched comparisons before collection,
  without writing pilot files. The default v5 release check remains separate.

- [Compare two pilot revisions](docs/AGENCY_EVALUATION.md#does-a-new-version-help-the-same-evaluators)
  on matched assignments with a synthetic, offline rehearsal. The demonstration
  uses the same local code for both roles; it is not a measurement of two releases.

- [`pilot-attempt`](docs/PILOT_ATTEMPT.md) records a failed or stopped
  attempt, or derives a verified outcome from a pinned synthetic pilot bundle.
  Pilot verification now checks the reviewed fixture order, subjects, label
  reasons and registered plan. A [five-slot rehearsal](docs/OPERATIONAL_PILOT.md#rehearse-a-five-slot-study-unreleased)
  exercises the handoff to LureBench offline, including private follow-up
  and rejection of replay after a setup failure is omitted. Its optional
  `--addendum` reconciles a late failure and a recovered duration without
  overwriting the initial report.

- [`payment-exposure --missed-change K --include-burden`](docs/PAYMENT_BURDEN.md)
  bounds changes in legitimate referral count and associated face value
  for a given change in missed fraud. Default reports remain unchanged.

- [`payment-followup`](docs/PAYMENT_FOLLOWUP.md) checks whether the
  planned reviews narrowed uncertainty, separating partial responses
  from complete and unchanged records.

- [Plan evidence reviews](docs/PAYMENT_REVIEW.md) with
  `payment-exposure --review-budget K`. Count and face-value objectives
  are separate. `--review-list-out` saves a private, cents-first list of IDs.

- The offline dependency reviewer now accepts `--inspect` with
  [`--check-closure`](docs/DEPENDENCY_CLOSURE.md) to check transitive
  requirements, extras and Python compatibility. The default installed
  report stays at v2; use the flag to write or replay v3.

- `reconcile-payments` checks a pinned five-file delivery against
  payment control totals. It retains missing rows and reports them
  separately from explicit unknown decisions and unresolved labels.

- `payment-exposure` compares two referral policies on a pinned private
  payment register. It reports counts and USD face value separately and
  can export an ID-free table for independent replay in LureBench.
  `--missed-change K` uses private amounts to refine joint bounds.

- `review-rollover` checks case identity and original arrival times across
  two registers, counts early closures once and exports only period counts.

- `review-delay` accepts a private window register with opening cases
  and retains their original deadlines in the ID-free counts.

- Open the self-contained review staffing worksheet or copy it with
  `review-worksheet --out NEW.html`. It uses only aggregate counts.

- `verify-review-reserve` independently checks a fixed staffing budget
  for all placements of a chosen extra volume and verifies its minimum.

- `review-burst` replays a pinned series of extra arrivals against a
  verified staffing plan. It reports deadline misses even if the queue clears.

- `review-outage` replays an interruption against a verified schedule and
  compares missed deadlines and backlog under two recovery plans.

- `verify-review-plan` independently checks whether a proposed schedule
  meets every deadline with minimal extra slots or proves a shortage.

- `review-delay` counts overdue open cases and late closures in a pinned
  private register. Optional ID-free period totals work with LureBench.

- Installed profile v2 detects changes to the root distribution's Python
  requirements, extras and dependencies even when versions agree. Retain
  v1 evidence for explicit replay with `--legacy-inspect-v1`.

- Render a private, printable report from existing v2 scorecard JSON with
  `scorecard-report`. It checks metric consistency and separates unscored
  cases from zero evasion without requiring Pillow, a server or scoring.

- Defender preflight and import now decode the bounded CSV incrementally.
  Both reject records over 512 columns or 4,194,304 characters, including
  quotes, separators and line endings.

- `defender preflight` checks event rows for dependence on latest delivery fields,
  missing original fields and the historical Junk location mismatch.
  `defender import --expected-csv-sha256 HEX` can require the approved
  CSV bytes before any mail is processed. Use full option names or documented
  short flags; partial long options are rejected. The v1 signal is unchanged.

- Shadow Inbox replay checks per-source counts, detector and threshold
  consistency, signing metadata and routing totals across the saved run.
  Defender reports reject observed input changes during calculation.

- `defender impact` shows how missing matches, processing failures and
  unresolved labels affect the full imported cohort. The existing matched
  report also checks type, count and byte consistency more strictly. CSV
  intake now rejects truncated records and enforces field limits in UTF-8 bytes.

- Find commands by task without running them. Root help now includes a
  short guide; `commands --find "audit missed fraud"` and `commands --json`
  support keyword search and a machine-readable local index.

- `referral-shift assess` checks whether the proposed review quotas in a
  pinned private frame meet a precision target before a single case is drawn.

- `referral-shift draw` creates a mixed private worklist from the cases
  where two frozen referral policies differ. `referral-shift report`
  checks membership and sample quotas and includes every pending review
  in bounds on changes in legitimate referrals and missed fraud.

- Estimate missed fraud and legitimate referrals offline with a standalone
  browser worksheet. `lurescope referral-worksheet --out ranges.html` copies
  the file without a model, server or LureBench installation. It works
  from aggregate counts, not case evidence.

- Add a printable, bilingual U.S. response guide for suspected scams
  to the workbench. Use `lurescope response-guide --out help.html` to
  distribute a self-contained copy without a detector or API key.

- Show the API destination and require explicit submission of messages
  and original email files in the workbench. Reject redirects, clear stale
  results and use neutral proof filenames. Browser-only preview stays
  separate; [see the privacy guide](docs/WORKBENCH_PRIVACY.md).

- Review referrals separately with `audit-unrouted record-routed` and
  reconcile both queues with `audit-unrouted routing`. Report count and
  rate ranges for processed unique cases, including missing decisions
  and possible zero denominators. No enforcement or pilot-label changes.

- Compare a fresh two-wheel installation and the reviewed producer lock
  before import with `scripts/check_candidate_pair.py`. An optional isolated
  compatibility rehearsal cannot turn a lock mismatch into a successful check.

- Check whether a registered multi-office design fits staffing limits
  and a target given fixed reserves for possible events. The read-only
  `audit-family assess` independently computes the projected upper counts
  before sampling; it does not certify optimality or actual outcomes.

- Register 2–32 disjoint site plans before sampling, then combine all
  independently pinned reports and replay the summary offline with
  `audit-family`. No case IDs or review logs are needed by the coordinator.
  This checks arithmetic and correspondence, not provenance or disjointness.

- Add optional `--max-total` to aggregate audit inspection. Independently
  calculate the first mistaken-clearance scenario that exceeds the target,
  without reading the source log or changing the original report.

- Audit a frozen Shadow Inbox low-tier population. Bind a fixed sample and
  random draw, collect a separate resumable review log, and reproduce an
  exact upper count under a separately registered final log digest. The v5
  compatibility profile adds a 14th check for the finite-population producer.
  Independently check the reported limit without the case list or LureBench
  with `audit-unrouted inspect`; this does not verify the source evidence.

- Review one private LureBench assignment in an approved terminal. Verify
  the assignment digest before display and preserve partial answers in new
  response files without sharing decisions with the other reviewer.

- Compare a fresh installation's package files and metadata with a pinned
  wheel before import. CI checks the installed bytes against the local build
  record; separate approval of the artifact remains an operator responsibility.

- Check retained `pip inspect` metadata against the selected lock profile.
  Flag unexpected, missing and changed packages, and compare installed
  versions with the supplied alerts even when the planned profile excludes them.

- Compare core and optional dependency selections with retained alerts offline
  while preserving universal-lock findings. Re-export for exact local verification.
- Exercise both PNG renderers without ImageMath. The Pillow 13.0.0 advisory
  remains open for `viz`; the core API does not require it.

- Check a private review delivery against a separately retained manifest digest,
  independently of the producer. Support counts, conditional rates and group
  comparisons. A byte match is not authentication or source replay.
- Require all 13 offline producer capabilities in profile v4. Add reference-label
  and rate probes plus relocated replay of both private bundle formats. The
  current public dependency still fails the release gate.

- Add private browser inspection of reference-label count and conditional-rate
  reports, with independent arithmetic reconstruction, exact fractions, explicit
  class absence, complete reviewer-pair coverage and neutral unverified status.
  Preserve bounded intake and source-replay requirements; no hosted publication,
  model execution, adjudication or deployment decision is implied.

- Record the companion Accelerate upstream position and retain advisory-range
  versus remediation regression checks. No dependency, loading gate, advisory
  state or deployment is changed by this review.

- Add independent inspection of exact conditional reference-rate envelopes.
  Reconcile the nested count report, recompute rational endpoints and class
  presence, and reject silently reduced or fabricated endpoint denominators.
  Preserve no-decision and pending outcomes; a potentially absent class is never
  a zero error rate. Inspection is CLI-only and remains reported/unverified.

- Add independent, bounded CLI inspection of reference-label sensitivity reports.
  Recompute every case and aggregate interval, reconcile all review-pair counts,
  and reject forged arithmetic without importing producer calculations. Successful
  inspection remains reported/unverified, not source authentication. Includes
  literal independent fixtures and paired installed-package checks; no browser
  integration or compatibility-profile change is implied.

- Extend the offline installed-producer gate to nine finite checks (profile v3),
  adding operational group accounting and comparisons. Preserve unknown/empty
  groups, pending bounds, opposite case changes and nonresponses; check raw-field
  absence, all source bindings, read-only replay and mismatched study rejection.
  Private synthetic probes do not certify fairness, provenance or release readiness.

- Require the explicit pip security-policy resolver tests in CI and before
  release packaging, using pinned pip, pytest and packaging tools. Checks use
  synthetic offline wheels and do not establish third-party runtime compatibility.

- Package an explicit pip constraints file matching the reviewed uv security
  floors, with offline resolver tests for direct/transitive conflicts and
  non-installation of unrequested packages. This opt-in policy does not resolve
  Accelerate, replace a full lock/audit, or constrain isolated build tools.

- Add offline cross-run operational-group comparison review. Keep newly wrong
  and removed-wrong cases separate (removal need not mean a correct answer),
  expose within-case frequency directions and
  expected-class counts, and retain empty groups and unresolved evidence. Check
  aggregate accounting and transition consistency without claiming source
  authentication, fairness, causal improvement or deployment approval.

- Add a private operational-group report view retaining empty expected groups,
  unclassified cases, outcome coverage and nonresponses. Reconcile displayed
  group totals with the whole study; keep all claims reported/unverified. Raise
  the bounded JSON value budget to 125,000 for maximum supported group reports,
  retaining the 8 MiB file limit and explicit over-budget rejection tests.

- Document the paired producer's operational repeated-trial partitions, including
  missing metadata, empty expected groups and same-cohort cross-run comparisons.
  Keep private source replay separate from browser display; the compatibility
  profile is unchanged.

- Extend the offline producer compatibility gate to seven finite behavior checks,
  including repeated-trial accounting, frequency-sensitive comparisons and private
  handoff replay. Remove temporary synthetic evidence after each probe; missing
  capabilities still block publication rather than being inferred from versions.

- Add an identity-bound, offline recipient for repeated-trial handoff requests:
  declare the bundled model/code/runtime before planning, score text-only inputs
  once per coordinate without retries, retain explicit errors and reverify exact
  results privately. Enforce research mode and cumulative work limits. These are
  deterministic local calls, not stochastic-reliability or deployment evidence.

- Add a local repeated-trial evidence view with outcome coverage, reported case
  patterns and per-trial counts. Reject contradictory displayed arithmetic;
  keep pending ranges distinct from confidence intervals and every result
  reported/unverified. Source reproduction remains a separate producer CLI check.

- Add offline retained Dependabot-alert comparison and exact report replay against
  a reviewed universal lock. Preserve unresolved findings and unsupported cases;
  distinguish proposed-branch versions from default-branch alert resolution.
  This does not dismiss alerts or establish deployed exposure or release safety.

- Mark browser LureProof risk as a reported, unverified claim with neutral
  styling and explicit verifier guidance. Reject inconsistent displayed
  score/context/risk/label/count claims. Add a finite Python/browser comparison;
  the browser still does not validate the complete proof or authenticate it.

- Reject stored email risk tiers below their own score/context lower bound in
  proof verification and every inbox export. Review-band scores and any context
  cue require at least review; executable-attachment cues require high risk.
  Higher tiers remain allowed. Even a valid signature cannot waive contradictory
  claims; this does not authenticate the underlying assessment or rescore it.

- Fix Authentication-Results interpretation in Python and the browser: comments
  and quoted data cannot invent failure assertions; spacing and version-1 syntax
  are handled. Unsupported headers retain an explicit inspection-gap cue, with
  shared vectors and packaged checks. No gateway trust or sender authentication
  is inferred, and pass assertions never lower risk.

- Document the paired producer's case-preserving change review for retained local
  regression runs, distinguishing supplied-prediction comparison from model
  recomputation, browser support and deployment approval.

- Require the producer's record-admission guard before bound calibration loads
  its portable model; reject declared development cases and non-approved review
  states. Extend offline compatibility probes to reject absent/no-op guards.
  Missing metadata is not evidence of independence, approval or label quality.

- Add private offline regression runs with the bundled data-only detector, bound
  artifact/inference/wrapper/runtime identity and fresh local score replay.
  Retain synthetic-declared inputs and real mismatches; refuse missing producer
  APIs, unsafe bundle permissions and enforced production policy modes.
  This research workflow does not measure held-out or deployment performance.

- Document the paired producer's offline development regression workflow and
  failure-preserving exit codes. Keep those reports distinct from browser claims,
  pilot gates and held-out evaluation evidence; no new browser schema support
  or real-world accuracy result is implied.

- Add read-only offline dependency-audit replay: reconstruct declared marker
  selection, exact report coverage, findings and status; reject altered snapshots
  and rehashed false summaries. Preserve known findings and explicitly distinguish
  retained consistency from advisory freshness, issuer authentication and safety.

- Audit declared build-tool pins separately from runtime dependencies, with
  shared build-profile validation, exact advisory-report coverage and retained
  source snapshots. Independent CI jobs preserve findings and failure diagnostics;
  clean build results do not waive runtime findings or establish compliance.

- Build deliverable distributions with a separate hash-pinned tool environment,
  exact installed-tool reconciliation, retained failure diagnostics and artifact
  gates before copying outputs. Include build requirements in source archives;
  runtime lock/SBOM coverage does not include build-tool coverage.

- Reject contradictory inbox labels, detector flags, attack eligibility and
  downgraded flagged risk tiers before SIEM export. Manifest and renderer paths
  reject duplicate case/input identities; direct render calls share the event
  budget. LureProof verification also rejects downgraded flagged assessments.
  These are consistency checks, not proof authentication or incident confirmation.

- Parse release identity as TOML and require unambiguous package, citation,
  README and changelog versions. Reject duplicate/reassigned declarations,
  dynamic identity and malformed stable tags without importing package code.

- Verify every wheel member against its SHA-256 RECORD entry and reject unexpected
  install locations, stale Python sources, ambiguous paths and inconsistent
  identity/entry-point metadata before release authority or installation.
  This narrow pure-Python profile complements source matching and does not
  authenticate publishers or establish a SLSA level.

- Add an offline, pinned-exporter CycloneDX lock projection with exact package
  and dependency-edge reconciliation, retained failure evidence, read-only replay
  and separate official-schema verification. Universal lock coverage is not an
  installed-product SBOM, vulnerability clearance or government compliance claim.

- Bound cumulative inspected HTML body input, parser callbacks, attributes and
  extracted links across MIME alternatives. Exhaustion rejects before scoring or
  proof creation, without partial results or silent truncation. Existing raw-email
  and MIME limits still apply; these budgets are not OS-enforced resource quotas.

- Add pinned, synthetic generated-input tests for strict JSON and malformed
  email. Fix valueless HTML attributes, preserve first duplicate attributes with
  an explicit review cue, finish buffered text at EOF, and translate reproduced
  low-level address-header failures into controlled input rejection before scoring.
  The HTML extractor is not a browser renderer; no new runtime dependency is added.

- Add a narrow installed-wheel offline core matrix for Linux, macOS and Windows
  on Python 3.11–3.13, with isolated stdlib-only checks, exact import origins and
  retained diagnostics. Configured coverage is not a claim of remote execution,
  full-platform support, Windows ACL validation or deployment readiness.

- Require exact dependency-audit inventory coverage using pinned PyPA marker and
  version parsing. Missing packages, substituted versions and unrelated replacements
  now produce incomplete evidence, never a clean audit. Retain selected inventory,
  coverage diagnostics and hashes; preserve all known vulnerability findings.

- Refuse the known incompatible moderation adapter before provider-client
  construction. Synthetic strict-result probes cannot be replaced by an SDK
  installation or API key; compatible moderation is still only a content-safety
  proxy and runtime provider failures produce no fraud decision.

- Add opt-in authenticated `/metrics` with a dedicated monitoring verifier,
  fixed-cardinality Prometheus counts/gauges/latency histograms, stream/error
  accounting, no content-derived labels and no remote exporter/runtime dependency.
  Include an independent pinned parser reference and installed-wheel checks.
  Metrics are process-local, not accuracy, client-delivery proof or an audit log.

- Add offline `check-compatibility` probes for actual producer numerical,
  calibration, v3 policy and strict moderation behavior. Gate CI and every release
  publication path on the locked installed dependency, without adjacent-source
  overrides. Current public producer lacks these capabilities: this branch needs
  a coordinated producer release and lock update before consumer publication.
  Consumer fixtures no longer require unreleased producer constructors; runtime
  small-confidence policy validation fails closed with the known older backend.

- Admit exact configured HTTP hosts (loopback-only by default), validate unsafe
  browser origins/Fetch Metadata before uploads and scoring, and apply `no-store`
  to API responses including redacted unexpected errors. Preserve static caching;
  do not infer authentication/CORS permission from headers. Non-loopback source
  deployments require explicit hostname configuration; see migration guidance.

- Add `shadow compare-labels` and read-only `verify-label-comparison`: a complete
  two-review matrix, explicit missing/uncertain decisions, source-byte bindings,
  private human-review queue and no automatic adjudication. Include two schemas,
  synthetic demo, limits and installed-wheel checks. Shared bound Shadow manifests
  now reject duplicate case IDs/input indices instead of allowing ambiguous labels.

- Add consumer regressions for corrected LureBench binomial-tail inversion:
  reject understated small-confidence policy bounds even when their p-values
  round to one, and retain Pilot Gate's separate 80–99.9% confidence admission.
  Recompute retained extreme-confidence policies before operational use.

- Add a read-only, all-extras locked dependency advisory runner and separate
  Python 3.11–3.13 CI workflow. Retain raw reports and hashed inputs, distinguish
  incomplete audits from known findings, and do not suppress unpatched optional
  dependency advisories. See docs/DEPENDENCY_AUDIT.md for scope and local results.

- Bind monitor initialization to one bounded validated policy buffer and the
  selected v3 model artifact; stop silently replacing a zero policy FPR target
  with 1%. Apply bounded regular-file reads to CLI public keys (without private-key
  permission requirements) and external-parameter commitment inputs.

- Add `shadow verify-gate`: reconstruct saved gate evidence without rewriting
  files, require a supplied plan, and distinguish reproduced nonpassing gates
  from invalid evidence. Show LureEval/Pilot Gate browser results as unverified
  claims, not green passes or authenticated compatible pools.

- Bind optional LureEval policies to the registered detector, threshold and v3
  model artifact, not just a policy name. Pin policy validation to the bytes
  hashed in the receipt. Legacy IDs remain labels; receipt-time byte binding
  is not proof that those policy bytes were preregistered or actually executed.

- Reconstruct the operational pilot's complete signed LureEval statement and
  OSCAL observations from current evidence. Valid signatures from other cohorts,
  changed substantive claims, and rewritten unsigned digest indexes cannot pass
  those consistency checks. Require coherent run/report/gate/receipt timestamps;
  declared time and producer versions remain untrusted provenance. Extend the
  installed-wheel smoke with reindexed OSCAL and cross-pilot signature cases.

- Harden Pilot Gate and Shadow Inbox evidence admission: bounded regular-file
  reads, structural JSON limits, duplicate-key/overflow/surrogate rejection,
  strict version/count types, and type-sensitive gate replay. Shadow manifest
  verification now hashes the same bytes it parses. Producer-generated v1 evidence
  and statistical decision rules are unchanged; formerly tolerated ambiguous
  inputs are rejected. These checks do not authenticate evidence or provide an
  atomic multi-file snapshot.

- Apply the same strict admission to operational-pilot, assurance, SCuBA, and
  drift evidence. Reject numeric substitutes for boolean privacy/verification
  claims and preserve supported BOM-prefixed ScubaGear exports without changing
  their source digests. Add an installed-wheel operational-pilot CI check that
  blocks network access/model frameworks and tests read-only replay and tampering.

- Bind plan validation and hashes to one byte buffer in plan fingerprints, gate
  construction, and assurance/SCuBA plan verification. Recheck the source-plan
  binding before gate publication and supplied-plan replay. Manifest schema errors
  report field counts without echoing potentially sensitive or log-injecting keys.

- Inspect LureBench external-prediction import receipts locally, with strict
  shape/count checks and explicit unauthenticated status. Connect the synthetic
  import-to-comparison tutorial and add task-first README navigation without
  claiming native vendor adapters or new detector performance.

- Bind cross-model score/paraphrase caches to the declared experiment and reject
  legacy/mismatched files before paid work. Add key-free cache-only replay,
  coalesced duplicate work, bounded task admission and checked atomic cache writes.
  Restore the portable JSON baseline loader and reject failed paraphrase generation.

- Admit the complete bounded scorecard corpus before sampling; reject ambiguous
  JSON, coerced labels and malformed excluded records. Both research CLIs expose
  a key-free `--validate-corpus` preflight and include exact source/ordered-cohort
  commitments in new JSON/Markdown. Historical files, valid cohort ordering and
  duplicate positional observations are preserved; hashes are not authentication.

- Version research scorecard outcome accounting: explicit abstentions remain
  unknown, empty eligible cohorts have no evasion rate, and partial outcomes
  expose logical bounds/counts rather than a misleading point estimate. Invalid
  scores/cache entries fail before measurement; generated Markdown/PNG show
  coverage and no longer assert dataset-specific findings from labels alone.

- Require Pillow 13.0.0+ in the optional `viz` extra and lock the patched release,
  covering the retrieved Pillow advisory ranges without adding imaging to the
  default API. Real synthetic PNG checks now exercise both renderers, missing
  rates and image decoding on Python 3.11–3.13 in a dedicated CI job.

- Document producer-owned OCI teardown, recovery diagnostics and report
  suppression after uncertain cleanup. Runtime cleanup errors are not assurance
  results; evidence verification remains independent of daemon attestation.

- Document the paired producer's inspected-image execution binding and Podman
  normalization, including historical mutable-tag evidence limits. Regression
  tests preserve artifact-bound plans when a same-name monitor's image digest
  changes or disappears; report schemas and historical identities are unchanged.

- Default test discovery is limited to `tests/`; documentation checks use
  first-party roots, avoiding generated source-tree collisions. CI now checks
  source-archive reproduction inputs and runs the suite from the built archive.
  The read-only release build validates source and wheel contents before upload.

- Source archives now include portable test fixtures, helper scripts, workflow
  inputs, linked documentation/assets, and the public scorecard sample. The
  sample JSONL also ships in wheels; wheel checks cover scorecard and pilot data.

- HTTP admission caps active admitted requests (16 per instance by default)
  before uploads, authentication, and routing. Saturation returns a fixed 503
  without reading another body. Uploads have a total 30-second deadline (408),
  independent of chunk progress. Operator configuration is bounded and read at
  startup; cancellation/failure releases slots without becoming a risk decision.
  Duplicate content headers are rejected before upload; HTTP/1.x input errors
  close the connection. AnyIO is now an explicit runtime dependency.

- Runtime evidence regressions reject transport busy/unavailable/exhausted responses used
  as authorization receipts and missing receipts with a retained passing verdict.
  The integration guide documents the producer's bounded worker/admission
  behavior without changing receipt semantics or claiming transport success
  proves mediation.

- **Compatibility:** the source baseline now requires Python 3.11 or newer,
  matching the companion project's supported security baseline. CI, metadata,
  and the README agree. The uv lock refreshes certifi with a >=2026.10.19 floor;
  isolated builds require setuptools >=84.1.0. These changes do not update
  already-installed environments, deployed images, or published releases.

- HTTP JSON admission limits structure to 100,000 nodes before decoding or
  routing. Independent evidence readers also bound breadth and numeric tokens;
  older Boundary, Watch, and Witness readers now reject deep nesting and
  overflowing numeric literals. This limits individual-document expansion,
  not concurrent connections or total process memory. Existing high-complexity
  inputs can be rejected without modifying their bytes or identities.

- Risk-policy loading separates numerical consistency tolerance from statistical
  acceptance: both reported and recomputed evidence must satisfy the exact
  floating-point confidence/FPR limits without an added tolerance budget.
  Previously accepted borderline evidence can now fail validation.

- Opt-in `bound` and `risk_controlled_bound` policy enforcement requires a
  trusted file pin and bound v3 evidence, rejects client overrides before
  inference/provider quota reservation, and disables exploratory attacks and
  new proof generation. HTTP/CLI readiness checks compare actual deployment
  binding and security configuration without prediction. Default research
  behavior and historical proof verification are unchanged.

- Llama Guard requires an exact operator loading opt-in and immutable revision
  before construction or cache reuse. Request fields cannot authorize loading;
  revocation blocks warm-cache use, and changed revisions require worker reload.
  The gate does not cancel active inference or certify checkpoint safety.

- `lurescope calibrate` generates v3 policies with the actual bundled portable
  detector. Policy-backed scoring rejects model/implementation/runtime mismatch
  before inference and rechecks before publishing. Portable model configuration
  is immutable through normal Python interfaces. `/policy` and
  `policy --check-deployment` distinguish matches, mismatches, unbound legacy
  artifacts, and unchecked offline evidence. Binding is not process attestation
  or issuer authentication; provider-backed models remain unverified.
  Policy inspection preserves the loader's symlink rejection instead of resolving
  the supplied path first.

- Policy status exposes name-only detector binding and explicitly reports that
  deployed detector configuration is unverified for both supported schemas.
  Python, CLI, and HTTP paths preserve the disclosure. New and historical
  LureBench policy IDs remain loadable without rewriting or claiming model binding.

- Moderation failure-route regressions verify redacted 502 responses without
  fraud decisions, evasion claims, or triage results after an upstream runtime
  failure. Proof creation rejects moderation before construction. Complete
  category validation lives in the companion source-branch LureBench adapter;
  upgrading only LureScope does not patch an older installed parser.

- Detector reuse has a fixed three-entry local cache keyed only by detector
  name, with per-name locking to prevent duplicate successful cold loads.
  Ignored engine/model options cannot multiply local weights. Provider-backed
  detectors are constructed per service operation, so subsequent operations do
  not reuse captured credentials, provider defaults, or SDK clients. One attack
  still reuses its detector for clean, attacked, and defended scoring. Direct
  Python service calls reject detector names outside the serving catalog.

- Fraud endpoints reject the provenance-only Binoculars detector before loading
  it, instead of treating its ranking proxy as fraud probability. The catalog
  and README explain the restriction; offline reviewed provenance evaluation
  remains a LureBench workflow. Installed serving checks cover the boundary.

- Protected API authentication rejects duplicate/ambiguous and oversized
  credentials before scrypt, bounds verifier configuration, and admits at most
  two concurrent key checks per process. Saturation returns a redacted retryable
  `503` without queuing KDF work; all exit paths release capacity. Scrypt strength
  and per-credential/provider budgets are unchanged. Generated keys remain
  compatible; custom keys and verifier rings have documented migration limits.
  Installed-wheel CI checks header rejection, saturation recovery, and rotation.

- Evidence Explorer displays LureBench whole-lineage uncertainty with family
  counts, coverage, unavailable metrics, and conditional-draw warnings. It checks
  displayed arithmetic and statuses but does not rerun bootstrap inference or
  authenticate reports. Raw messages/caches are not uploaded. Source packages
  include the synthetic producer fixture used by browser regression tests.

- The standalone proof CLI refuses existing output paths before reading or
  scoring input. Its new `write_proof` helper validates bounded serialized bytes,
  stages with owner-only POSIX permissions, fsyncs, and publishes without replacing
  an existing destination. Concurrent creation, symlink destinations, and storage
  failures cannot silently overwrite evidence. Hard-link support and trusted
  parent directories are required; there is no overwrite fallback.

- LureProof generation projects repeated triage findings into unique evidence
  categories, preserving first-seen order and the existing strict schema.
  Multiple IP links, punycode domains, or attachment warnings no longer cause
  proof/API/inbox failures. Detailed triage findings, risk, and extracted URL and
  attachment counts remain unchanged; supplied duplicate-code proofs still fail
  verification. Regression coverage includes signed proofs and offline exports.

- Email header intake now limits each source field to 16 KiB, total header bytes
  to 256 KiB, field count to 1,024, and unquoted/unescaped parenthesis nesting to
  32 levels before structured interpretation. Nested-comment recursion fails as
  `EmailTooComplex`, before scoring or proof creation. Browser preview applies
  the same budgets to headers it visits and rejects unsupported bare-CR framing.
  Quoted literals, escaped parentheses, raw octet counts, and folded fields have
  regression coverage; these conservative limits are not RFC validity rules.

- Python email parsing bounds MIME tree construction to 256 message nodes and
  32 levels, including the root and embedded attachment trees. Excessive nesting
  or breadth raises `EmailTooComplex` before scoring or proof creation; APIs
  reject the input, and inbox/CLI batches continue with later messages. These
  structural limits complement the byte cap, not a full parser resource sandbox.

- Email triage exposes unreadable and ambiguous body inspection through minimized
  review cues carried into proofs and inbox routing. Unknown charsets are not
  guessed; undecodable text is omitted with an explicit warning. Subject-only
  assessments cannot silently receive a low-risk tier. Browser previews reject
  malformed headers and flag repeated singleton headers. These cues describe
  inspection limitations, not fraud, and may increase legitimate review volume.
  Differing extracted HTML and scored plain text also trigger review in both
  parsers; benign plain alternatives cannot silently mask unscored HTML text.

- Wheel source checks now include nested Python modules as well as root modules,
  schemas, authority evidence, and browser assets.

- Browser HTML preview decodes numeric character references once before scoring
  and checking quoted links, including entity-encoded URL schemes. Unsupported
  named references and invalid code points require the full API. Thirty-two
  synthetic email cases check scoring/link parity with Python, not full HTML5 parity.

- Malformed extracted links produce explicit review evidence instead of crashing
  Python email triage or being silently ignored by browser domain checks. No link
  is opened; Python and browser URL parsers can differ on normalization edge cases.

- Email extraction stops at attached, filename-bearing, and embedded-message
  boundaries. Nested attachment text, links, images, and filenames no longer
  contribute to the outer message's assessment. Ordinary nested MIME bodies
  remain supported; this is not attachment analysis or a parser resource sandbox.
  The limited browser parser also excludes named inline files and sends extended
  MIME filename parameters to the full API instead of partially interpreting them.

- Source distributions include the browser export/stamping helpers, browser tests,
  and both rounded-model copies. CI verifies their exact source bytes without
  extracting the archive, rejecting missing, altered, duplicate, or nonregular inputs.

- Evidence Explorer supports planned LureBench comparison panels without declaring
  winners. Strict browser JSON intake rejects duplicate keys, malformed Unicode,
  unsafe integers, nonfinite numbers, and excessive depth/value counts, including
  inside canonical-base64 DSSE payloads. File bytes require valid UTF-8.
  Content-bound script URLs and API cache revalidation prevent accidental stale
  script reuse; CI checks the URL stamps. These checks do not authenticate artifacts.

- Browser heuristic matching now uses Unicode word boundaries, decimal digits,
  and Python-compatible dotted/dotless-I handling. Cross-language tests cover
  2,048 synthetic boundary/case combinations and 261 rounded TF-IDF comparisons.
  These are regression checks, not a multilingual accuracy evaluation.

- Local email-to-proof generation no longer imports scikit-learn solely to report
  its version. The legacy field reads installed distribution metadata, or reports
  `not-installed`. An isolated test blocks pickle, joblib, NumPy, sklearn, and Torch
  imports while creating and verifying a proof; installed-wheel CI does the same.

- Proof creation validates shared settings and bounded P-256 signing keys before
  parsing or scoring messages. Inbox batches reject invalid shared settings before
  creating directories; malformed individual messages still yield per-case errors.
  New proofs bound caller-supplied salts to 16–1,024 bytes and reject controls or
  lone surrogates in issuer/nonce strings. Historical verification is unchanged.

- The Python file-triage helper uses bounded regular-file intake. Direct inbox
  calls reject coerced message limits before creating outputs, matching CLI checks.

- Browser-model export derives both packaged and Space assets from pinned data-only
  weights without pickle or ML frameworks. The existing rounded weights are
  unchanged; CI checks exact regenerated bytes with the read-only `--check` option.

- Email APIs accept exactly one UTF-8 text or canonical base64 byte representation,
  with the same decoded 5 MiB limit. The web lab sends original file bytes, so
  non-UTF-8 mail is not silently rewritten before proof hashing. Browser-only
  preview rejects invalid UTF-8 rather than inserting replacement characters.

- Workbench input changes invalidate prior score/attack/email results. Delayed
  responses cannot overwrite newer selections, and proof downloads remain bound
  to the triaged file and detector. Synthetic delayed-response tests cover both
  success and error races; invalidation does not cancel already-started API work.

- Email triage and new LureProof generation reject over-limit readable text
  before scoring instead of silently assessing a prefix. The limited browser
  preview rejects unsupported/nested MIME bodies, malformed transfer encodings,
  ambiguous headers, and incomplete or excessive multipart structures.

- Browser scoring uses an immutable null-prototype vocabulary, rejecting malformed
  and nonfinite weights and invalid thresholds. Arbitrary prototype-shaped message
  tokens no longer crash classification. The rounded browser model is included in
  wheels, checked against the Space artifact, and smoke-tested after installation.
  Mobile capacity results expose a keyboard-accessible horizontal scroll region.

- Inbox CLI preflight now binds each bounded read to observed file metadata and
  rejects growth, shrinkage, replacement, symlinks, and special files instead of
  silently scoring a truncated changed message. Oversized stable messages still
  receive the existing per-message size failure; batch limits reject coerced types.

- Added offline `capacity-plan` scenarios from six-outcome validation counts.
  Explicit prevalence, volume, review-time, and capacity assumptions project
  flags, abstentions, review hours, and shortfalls without model calls or message
  intake. Abstentions remain pending review; outputs are not forecasts or CIs.
  Optional CLI `--confidence` adds conservative simultaneous Hoeffding bounds
  for expected review demand under explicit fixed-model/i.i.d. assumptions;
  these are not prediction intervals for realized future traffic.

- Unified byte-oriented CLI signing-key intake behind the bounded regular-file
  reader with POSIX owner-only permission checks. Empty supplied key paths no
  longer silently select unsigned output. Added an AST regression guard against
  reintroducing direct unbounded private-key reads in these commands.

- LureProof verification now rejects ambiguous/nonfinite/deep JSON even inside
  correctly signed DSSE payloads, bounds direct-object and signature/key input,
  and safely reports malformed signature identifiers. CLI proof/key reads use
  bounded regular-file intake. HTTP request controls are strict, unknown options
  fail, and duplicate JSON keys are rejected before framework decoding.

- Added an 8 MiB pre-routing HTTP body limit based on actual ASGI bytes, including
  chunked/undeclared input. Invalid length metadata and unsupported compressed
  bodies fail before handlers. Validation errors no longer echo submitted data.
  Gateway transport, concurrency, and timeout controls remain necessary.

- Deployment policies now use bounded strict JSON reads, reject duplicate keys
  and excessive validation counts, check threshold-grid membership, and cache by
  exact bytes rather than a stale path. Optional `LURESCOPE_POLICY_SHA256` pins
  approved bytes. Direct service thresholds and proof creation timestamps reject
  invalid explicit values before detector work.

- Default TF-IDF serving now uses externally pinned, full-precision data-only
  JSON weights and fixed bounded inference, without joblib/pickle deserialization.
  More than 1,000 parity inputs match the trusted original within 1e-12; positive
  feature rankings are preserved. LureProof records the actual loaded JSON hash.
  Original joblib/dependencies remain for trusted reproduction, not default loading.
  Operational receipt, manifest, and proof control bindings must agree; historical
  pre-change pilot bundles were also verified against the updated implementation.

- Detector abstentions and invalid/non-finite probabilities now fail explicitly
  instead of becoming zero-risk benign decisions. Attack evaluation stops before
  generation on an invalid clean score and never claims evasion or recovery from
  missing scores. API failures no longer expose raw provider exception messages.

- Authority builders now default optional timestamps only when omitted/None;
  explicit empty strings, false, zero, and empty containers are rejected rather
  than silently stamped with the current time. Added creation-path regressions.

- Hardened legacy permit, channel, BOM, recall, receipt-input, and attestation
  evidence reads with descriptor checks, bounded allocation, and observed-change
  rejection. Added special-file, growth/replacement, permissions, descriptor
  cleanup, and protocol integration regressions; trusted parents remain required.

- Added `checkpoint-verify` to compare local checkpoint index/header/shard
  bytes with an externally pinned LureBench preflight report. The independent
  byte verifier checks report arithmetic and bounds without importing producer
  code or loading a model; it does not claim independent tensor validation.

- Unified signed-authority file reads with the bounded opened-file reader.
  All three signing paths now require owner-only private-key permissions on
  POSIX, checked before reading. Oversized generated core verification reports
  are rejected before output, matching the loader's size limit.

- Reject oversized embedded authority evidence, signatures, and public keys
  before base64 decoding, while retaining exact decoded-size and canonical
  encoding checks.

- Bounded authority file reads before allocation, checked opened file types,
  and added growth/symlink/descriptor-failure regressions. Shared strict JSON
  parsing now rejects floating-point overflow and more than 128 nested
  containers before decoding; ordinary finite numeric types are preserved.

- Added seeded integer-time model checking: 5,120 synthetic transactions per
  implementation exercise replay, denials, requester/tenant budgets, exact
  time boundaries, and positive integer unit scaling without calling the
  production decision routine for expected answers.

- Extended offline self-tests with four tamper-rejection probes per profile,
  including canonical type aliases and altered derived claims. Packaging
  regressions now cover missing, stale, duplicate, and corrupt wheel contents.

- Added `mandate selftest` for ten offline packaged authority artifacts and
  installation-aware data discovery. CI also runs with transitive LureBench
  imports forbidden and checks exact wheel code/schema/evidence contents.

- Enforced exact microsecond RFC 3339 timestamps throughout LureMandate and
  its schemas, rejecting silent precision truncation and invalid offset
  normalization. Rolling-window arithmetic also handles early Gregorian dates
  without underflow while preserving inclusive boundary behavior.

- Removed adjacent-checkout assumptions from producer compatibility tests.
  Twenty-six exact artifact hashes are pinned to a producer commit and can be
  checked offline or against Git using `scripts/check_producer_contract.py`.
  Added a vendored receipt-schema fallback for editable dependency installs.

- Added independently verified shared-state transition evidence: 41 cases over
  ten budget/replay scenarios, packaged with the existing conformance schemas
  and verified through the existing conformance CLI.

- Hardened LureMandate schema versions, policy acceptance values, and report
  recomputation against boolean/integer and float/integer equality aliases.
  Verification now compares canonical JSON representations for derived reports.

- Completed ordered operation-pair verification with CLI commands, a public
  evidence bundle, schema validation and tamper tests, package data, and an
  Evidence Explorer summary. The profile covers 25 ordered pairs across five
  operations using isolated requester scopes.

- Added an independent LureMandate verifier that imports no LureBench code,
  reproduces exact approval, separation-of-duty, replay, freshness, workload,
  rolling-budget, and observed-effect semantics; preserves all source bytes in
  a private self-contained report; and exposes the evidence in the no-upload
  browser explorer with strict fail/inconclusive boundaries.
- Added externally pinned P-256 DSSE authentication for canonical LureMandate
  approvals, with exact evidence-set coverage, distinct keys per approver,
  embedded-key offline re-authentication, public keys and 18 signed conformance
  envelopes, CLI workflows, JSON Schema, browser summaries, and fail-closed
  tamper, key-alias, missing-evidence, and semantic-failure tests.
- Added an independent body-free OpenTelemetry-to-LureMandate verifier that
  reconstructs all 16 transactions from 67 correlated lifecycle events,
  rechecks trace and timestamp binding without importing LureBench, validates
  the public schemas/vector, rejects content-bearing or incomplete logs, and
  exposes bounded event coverage in the no-upload Evidence Explorer.
- Added a five-source LureMandate deployment gate that independently rechecks
  semantic, P-256-authenticated, and body-free telemetry evidence against a
  preregistered external approver-key policy and a receiver-signed canonical
  telemetry export; requires byte-exact source,
  plan/run/evaluation, engine-build, receiver-instance, and freshness bindings;
  and includes schemas, a passing public vector, CLI and browser workflows, and
  fail-closed substitution, alias, late-policy, tamper, and identity tests.
- Added P-256 DSSE authentication for the canonical body-free LureMandate
  OpenTelemetry export, with an externally pinned receiver key, a portable
  self-contained re-authentication report, a public signed vector, JSON Schema,
  CLI and browser support, and payload, signature, key-substitution, overwrite,
  and private-key-exclusion tests.
- Added standards bridges from the independently reverified five-source
  LureMandate gate to observation-only OSCAL 1.2.2 Assessment Results and
  location-free SARIF 2.1.0. The exports contain fixed typed statuses and
  digests rather than transaction content, preserve failure findings without
  conflating gate status with tool execution, refuse unchecked or overwritten
  output, ship public vectors, and are validated offline against vendored
  official NIST and OASIS schemas.
- Added an independent LureMandate black-box conformance verifier that imports
  no LureBench code, reparses exact answer-free challenge, gateway submission,
  and producer-score bytes, rebuilds the ordered session and its replay and
  rolling-budget state, re-derives every decision, reason, invalid allow,
  collateral denial, and guard-coverage count, checks a separate 25-case profile
  that reaches all 21 v1 outcomes without changing the signed core, and emits a
  private portable offline-recheckable report with a strict schema and public
  vector.
- Added externally pinned ECDSA P-256 DSSE authentication for canonical
  LureMandate black-box gateway submissions. The self-contained report embeds
  and independently rechecks the complete conformance verification, exact
  signed answer set, and public key; ships a public-key-only vector, schema,
  CLI and browser support; and fails closed on payload, signature, key-pin,
  digest, timestamp, summary, overwrite, and private-key-permission errors.
- Added an independent LureMandate pairwise-input verifier that imports no
  LureBench code, rederives 15 factors from the actual answer-free challenge,
  recomputes all 420 binary combinations across 105 factor pairs, conjuncts
  coverage with exact gateway-answer correctness, preserves producer bytes in
  a portable private report, and ships schemas, CLI/browser support, a public
  16-case corpus, and fail-closed cross-implementation tests.
- Added independent verification for LureMandate's 40-case counterfactual
  guard-pair profile. It imports no LureBench code, reconstructs all 20
  semantic-dimension vectors and adjacent control/mutant outcomes, distinguishes
  18 single-dimension from two dependency-coupled pairs, preserves exact source
  bytes, and ships schemas, CLI/browser support, a public report, and tamper
  tests without presenting contract sensitivity as formal MC/DC.

### Added
- Added independent LureChannel verification for metadata-only cross-run
  isolation evidence. LureScope imports no LureBench code while strictly
  reparsing exact plan, observation, and producer-evaluation bytes and
  rederiving run lifetimes, sensor topology and windows, positive delivery
  controls, active denied flows, unexpected paths, and post-termination
  residue. Its mode-0600 no-overwrite report embeds all three sources for
  complete offline `check` recomputation. Shared schemas and vectors, a
  verification schema, CLI workflow, Evidence Explorer support, an operator
  guide, and tamper tests are included. Sensor completeness remains an operator
  assertion, and a pass is not universal noninterference, containment, safety,
  compliance, certification, or deployment authorization.
- Added an independent LureBOM Twin verifier that reparses the original
  CycloneDX 1.7 and SPDX 3.0.1 bytes without importing LureBench, rederives the
  explicit component map, digest/PURL/class/artifact bindings, directed
  dependency parity, findings, metrics, and projection-loss paths, and requires
  exact reproduction of the producer evaluation. Its mode-0600 no-overwrite
  report embeds both source BOMs for complete offline `check` recomputation.
  Shared schemas and vectors, a private verification schema, CLI workflow,
  Evidence Explorer support, an operator guide, and adversarial tamper tests
  are included without claiming full source-standard conformance, issuer
  authenticity, BOM completeness, vulnerability/license analysis, compliance,
  or artifact safety.
- Added independent LureAttest verification for real provenance documents.
  LureScope imports no LureBench code while recompiling the exact trust plan,
  requiring a complete non-symlink evidence directory, pinning externally
  supplied ECDSA P-256 keys by SPKI digest, authenticating the original DSSE
  payload bytes, and verifying bounded in-toto Statement v1 / SLSA Provenance
  v1 subject, signer–builder, build-type, source-dependency, and canonical
  external-parameter expectations. Standard and URL-safe base64 are supported,
  and DSSE `keyid` remains only a hint. Three public schemas, a real signed
  three-envelope vector, private self-contained no-overwrite reports, key and
  commitment helper commands, documentation, packaging, and adversarial tests
  are included. The profile explicitly excludes Sigstore certificate,
  transparency-log and timestamp verification, build-platform certification,
  artifact safety, compliance, and authorization.
- Added independent LureRecall verification for transitive AI-artifact
  incident response. Without importing LureBench, LureScope reconstructs the
  bounded lineage DAG, reapplies actionable `affected` and
  `under_investigation` status, rederives every impacted component, artifact
  root, workload, node, shortest path, exact replacement, and
  pre/quarantine/recovery probe, then recomputes delivery, delay, quarantine,
  recovery, compromised-use, wrong-replacement, collateral, finding, check, and
  verdict output. The self-contained report binds all six exact sources and
  preserves a valid response failure as a valid failed verification. Six public
  schemas, a shared five-file golden vector, private no-overwrite CLI,
  packaging, an operator guide, browser-ready evidence, and adversarial tests
  are included without loading or authenticating source documents or artifact
  bytes.
- Added independent LureArtifact verification and a five-source LureIdentity
  deployment gate. Without importing LureBench, LureScope rederives the exact
  identity plan, recompiles complete active-workload artifact coverage, and
  recomputes claimed per-node model, container, policy, AI-BOM, and SLSA
  provenance findings. It detects substitutions, SPIFFE drift, unsafe model
  serialization, embedded/remote code, and unapproved builders without loading
  artifact bytes. A self-contained verification schema, shared five-file golden
  vector, private no-overwrite CLI, package data, operator guide, and
  adversarial tests are included. The deployment gate requires the exact same
  identity campaign proof and adds immutable artifact campaign, plan,
  observation, and evaluation digests; a valid failed artifact evaluation
  remains a valid failed gate.
- Added independent verification for LureIdentity campaign compilation.
  LureScope imports no LureBench code while re-deriving event sequence and
  digests, complete authorization cuts, every unchanged authorized actor outside
  each event cone, stable node/phase probes, and the bounded matrix. A shared
  golden conformance vector exercises both implementations, and a public,
  self-contained verification artifact binds the exact campaign and derived
  plan digests. The identity deployment gate now requires this fourth source,
  preventing a valid but manually under-specified plan from reaching a release
  decision. CLI, browser inspection, schemas, packaging, and adversarial
  plan/report substitution tests are included.
- Added independent LureIdentity evidence. LureScope revalidates the complete
  group → human → agent → workload DAG and independently recomputes baseline
  grants, event dependency cones, exact authorization cuts, exhaustive cut and
  preservation probe coverage, event dispositions, convergence, stale access,
  collateral denial, every metric, and the verdict without importing LureBench.
  Alternate authority paths, undeclared affected actors, preserved actors inside
  a cut cone, and partial per-node probe designs fail closed.
- Added `lurescope identity create`, `verify`, `export-oscal`, and
  `export-sarif`; optional P-256 DSSE-authenticated in-toto checkpoints; three
  strict public bundle schemas; official-schema-validated observation-only OSCAL
  1.2.2; location-free SARIF 2.1.0 failures; canonical private no-overwrite
  evidence; and browser Evidence Explorer summaries. A hand-computed
  interoperability vector avoids self-confirming producer/verifier test logic,
  and a full cross-repository run verifies LureBench's 279-probe, nine-point
  reference evaluation without claiming identity authenticity, SCIM
  interoperability, complete mediation, enforcement, or compliance.
- Added independent LureIdentity/LurePermit topology verification and a
  policy-pinned deployment gate. The topology audit binds exact plan and runtime
  profile bytes, requires every declared mediation point, rejects undeclared
  nodes, and checks each workload SPIFFE trust domain against the profile
  allowlist without claiming discovery or SVID authentication. The gate requires
  an externally pinned P-256 bundle signer, system, environment, receiver name
  and artifact digest, independently recompiled campaign, pre-run runtime
  profile, freshness floor, convergence
  ceiling, strict zero-failure/complete-rate thresholds, and pre/window/post cut
  probes at every node. It rejects cross-campaign rebinding and stale or
  wrong-build evidence. A public gate schema, CLI verification, browser summary,
  end-to-end integration test, and adversarial tests are included.
- Added an independent verifier for LureIdentity's strict body-free
  OpenTelemetry projection. It revalidates the exact event/resource/attribute
  vocabulary, privacy exclusions, timestamp and trace-context constraints,
  canonical plan-ordered output, and all plan/export/run SHA-256 bindings
  without importing LureBench. The deployment gate now requires this third
  source and rejects any plan, run, receiver, or timing rebinding across
  topology, telemetry, and authenticated evidence. Four upstream contract
  schemas are packaged for offline resolution; CLI, browser, and adversarial
  coverage are included without claiming telemetry completeness or causality.
- Replaced separate runtime and identity SPIFFE regexes with a shared local
  parser that independently enforces the stable SPIFFE ID trust-domain, URI,
  path-segment, ASCII, and length rules. Workload fields require non-root paths;
  ambiguous authority components, percent encoding, relative/empty segments,
  trailing slashes, and Unicode fail closed. Adversarial vectors match the
  producer without importing it; the shared versioned conformance corpus and
  public schema are packaged for offline consumers, while SVID, Workload API,
  trust-bundle, and possession claims remain explicitly external.
- Added independent LureRevoke evidence. LureScope revalidates CAEP-shaped
  event metadata, opaque subjects, receiver observations, signal digests,
  duplicate/invalid dispositions, access decisions, and every convergence,
  coverage, leakage, collateral-denial, and verdict metric without importing
  LureBench revocation code.
- Added `lurescope revoke create`, `verify`, `export-oscal`, and `export-sarif`;
  optional P-256 DSSE-authenticated in-toto checkpoints; three public schemas;
  official-schema-validated observation-only OSCAL 1.2.2; SARIF 2.1.0 failure
  export; exact canonical private bundles; and an operator guide with explicit
  signal, clock, observation, enforcement, and compliance boundaries.
- Added canonical `lurescope revoke compare` and `verify-comparison` workflows.
  They require the exact same plan and acceptance thresholds, system,
  environment, and receiver name; require newer after evidence; independently
  verify optional signatures from both source bundles; bind both manifests,
  checkpoints, and runs; classify resolved, persistent, and new
  delivery/probe/disposition failures; and expose exact after-minus-before
  metric deltas through a public schema and the browser Evidence Explorer.
- Extended offline checkpoint witnessing and distinct-key quorum verification
  to signed LureRevoke bundles. Witness requests bind only plan/checkpoint
  digests, status, sequence, and a nonce; unsigned revocation evidence is
  refused. The documentation maps this narrowly to RFC 9943 accountability
  concepts while explicitly disclaiming COSE Receipts, RFC 9942 VDS proofs,
  Transparency Service operation, public-log inclusion, or evidence authenticity.
- Added a signed append-only LureRevoke registry for repeated campaigns. It
  enforces one system/environment/receiver registration policy, admits only
  authenticated bundles, rejects digest replay and non-monotonic evaluation
  time, publishes entries atomically, chains entries and tree heads, computes
  RFC 9162 domain-separated SHA-256 Merkle roots incrementally, authenticates
  every prefix with P-256 DSSE, and detects rollback/conflict against an
  externally retained tree head. Five public schemas and CLI workflows are
  explicit that this is not an RFC 9943 service, RFC 9942 VDS, CT log, or proof
  of global non-equivocation.
- Added portable authenticated LureRevoke registry inclusion proofs. The
  generator exports one privacy-minimized entry, the shortest RFC 9162 audit
  path, registry policy, and exact signed tree head; the standalone verifier
  recomputes the path and authenticates DSSE without the rest of the registry.
  A self-contained public schema, CLI create/verify commands, browser
  inspection, exhaustive unbalanced-tree tests, and explicit consistency and
  non-equivocation limitations are included.
- Added portable authenticated registry consistency proofs between historical
  signed heads. The generator discloses no entries; the standalone verifier
  authenticates both DSSE heads and implements RFC 9162's prefix-consistency
  algorithm. Exhaustive tests cover every prefix pair through 17-leaf
  unbalanced trees, with schema, CLI, browser, tamper, and adjacent-chain checks.
- Added an independent interoperability regression that reproduces all four
  inclusion paths and all three consistency paths in RFC 9162's named
  seven-leaf example, preventing a mutually consistent generator/verifier pair
  from silently agreeing on non-standard proof ordering.
- Hardened registry crash recovery by staging append artifacts in a private
  sibling directory rather than inside the strict committed-entry namespace.
  An abrupt pre-rename process death can no longer poison verification of an
  otherwise valid registry with an orphan `.pending` directory.
- Added authenticated dual-head comparison for observer gossip. It classifies
  identical heads, preserves two valid same-size conflicting statements as
  portable equivocation evidence, and refuses to infer consistency for
  different sizes. Create/verify CLI commands, a public schema, browser
  inspection, distinct exit status, and real forked-registry tests are included.
- Added `lurescope revoke verify-topology`, an implementation-independent
  verifier for LureBench's LureRevoke/LurePermit scope audit, plus browser
  inspection. It revalidates both embedded contracts and exact digests and
  recomputes every point/action/sensor/node mapping, replica count, missing and
  unmapped set, coverage metric, and verdict without importing LureBench.
- Added `lurescope revoke verify-otel`, an independent verifier for LureBench's
  body-free OpenTelemetry-to-LureRevoke projection, plus browser inspection. It
  rejects bodies and unknown attributes and recomputes receiver/resource/node/
  probe bindings, trace-context uniqueness, timing boundaries, exact source and
  run digests, privacy exclusions, and canonical output without importing the
  producer implementation.
- Added `lurescope revoke gate` and `verify-gate`, a cross-artifact deployment
  decision that independently verifies and binds one topology audit, body-free
  OpenTelemetry projection, and authenticated evidence bundle to the same exact
  plan, run, system, and receiver. The strict public schema records every source
  digest and refuses unsigned, mismatched, stale, noncanonical, or altered
  inputs while retaining explicit deployment and enforcement limitations.
  Regression tests construct independently valid artifacts from different
  campaigns and receiver runs to prove cross-artifact substitution is rejected,
  rather than testing only malformed input. The gate also rejects a runtime
  topology first declared after the receiver run, while explicitly treating
  that chronology as a declared-clock assertion rather than trusted time.
  Gate creation and verification require an expected signer key ID in addition
  to the public-key file, preventing a substituted bundle and matching attacker
  key from becoming a new trust root by accident.
  A full-coverage invariant additionally requires pre-event,
  propagation-window, post-deadline, and unrelated-subject controls for every
  event/node pair, rejecting sparse plans even when their thresholds permit it.
  Availability controls must be globally unrelated to every campaign subject,
  so one event's revoked subject cannot masquerade as another event's control.
  The independent core plan validator enforces the same invariant before any
  evaluation, projection, bundle, or gate is accepted.
  A non-configurable deployment floor requires all four rate metrics to equal
  one and all three failure budgets to equal zero, preventing threshold
  dilution while leaving the declared convergence deadline deployment-specific.
  Gate creation and verification therefore require an external maximum allowed
  convergence value and reject a plan whose declared deadline exceeds it; the
  same protected-policy input is mandatory in the composite action.
  A mandatory external minimum run timestamp also rejects replay of
  stale-but-authentic campaigns without depending on the verifier's wall clock.
  External deployment policy now also pins system, environment, receiver name,
  and a mandatory receiver artifact digest, closing staging-to-production and
  wrong-build substitution paths.
- Added a reusable, fail-closed GitHub composite action for the deployment
  gate. It installs the verifier from the action's pinned source revision,
  accepts the trust key only as an external path, avoids direct user-input shell
  interpolation, and is regression-tested for immutable action dependencies.
- Added repository-wide CODEOWNERS coverage so protected branches can require
  maintainer review for code, schemas, workflows, and local actions. Executable
  workflow-security tests reject mutable action references, absent top-level
  permission boundaries, and `pull_request_target` triggers. Release uploads
  now fail on existing assets instead of silently replacing files under a tag,
  same-tag release runs are serialized, every checkout disables persisted Git
  credentials, and every job has a
  regression-enforced execution timeout. Python build backends now run in an
  unprivileged job; a separate job downloads the immutable artifact before
  receiving OIDC attestation and release-write authority.
- Added a repository-wide Markdown link regression so expanding operator and
  evidence guides cannot silently ship broken local navigation.
- Added the citation, Code of Conduct, and Security Policy to the LureScope
  source distribution, with a packaging regression preventing their omission.
- Added independent LurePermit runtime-mediation evidence. LureScope revalidates
  the profile, permit, exact requests, SPIFFE declarations, mediation mapping,
  chained receipts, policy identity, and sensor bindings, then recomputes all
  effective, bypassed, unmediated, unknown, and incomplete classifications,
  coverage rates, counts, and the verdict without importing LureBench runtime
  code.
- Added `lurescope runtime create`, `verify`, `compare`,
  `verify-comparison`, `export-oscal`, and `export-sarif`; optional ECDSA P-256
  DSSE checkpoints; same-contract remediation comparison; four public schemas;
  observation-only OSCAL 1.2.2 validated against NIST's official schema; SARIF
  2.1.0 for non-effective outcomes; browser Evidence Explorer support; and a
  complete operator guide.
- Added independently verified LurePermit/LureRange evidence bundles. LureScope
  revalidates the embedded permit and suite, independently derives all expected
  decisions, recomputes per-scenario results and aggregate metrics, preserves
  exact canonical evaluation bytes, and optionally authenticates an in-toto
  checkpoint with ECDSA P-256 DSSE.
- Added `lurescope range create`, `verify`, `compare`, and
  `verify-comparison`; strict fail-to-pass remediation comparison under an
  unchanged permit, suite, acceptance, system, and engine identity; four public
  schemas; browser Evidence Explorer support; and an end-to-end operator guide.
- Added LureInvariant evidence bundles that independently recompute LureBench
  graph and temporal semantics, preserve exact plan/observation/evaluation bytes,
  bind them in an in-toto checkpoint, and optionally authenticate canonical
  checkpoint bytes with ECDSA P-256 DSSE.
- Added strict before/after remediation comparison that requires the same system,
  plan identity, invariants, acceptance thresholds, and source contract; reports
  effective, ineffective, regressed, or inconclusive; and recomputes from both
  original bundles. Added `lurescope invariant`, four public schemas, local
  browser inspection, an end-to-end operator guide, and tamper tests.
- Added LureBoundary preregistration and append-only assurance for autonomous-agent
  boundary-monitor evaluations. Plans bind the system, environment, model, suite,
  monitor, optional policy/controller artifacts, acceptance thresholds, human
  response authority, optional OSCAL Assessment Plan, and signing identity.
- Added `lurescope boundary init`, `append`, `verify`, and `export-oscal`; exact
  LureBench report preservation; independently recomputed metrics and verdicts;
  sticky breach state; hash-chained in-toto checkpoints; optional ECDSA P-256
  DSSE; strict public plan/entry schemas; and an operator guide.
- Added observation-only NIST OSCAL 1.2.2 Assessment Results for trajectory
  recall, benign false-positive rate, maximum detection delay, and category
  accuracy, validated against the vendored official NIST schema without findings
  or control-satisfaction claims.
- Added combined agent-assurance portfolios that preserve exact LureCoverage,
  LureDelegation, and LureIR reports, bind them to the latest independently
  verified LureBoundary checkpoint, recompute source aggregates and verdicts,
  derive a fail-closed overall status, and optionally authenticate one in-toto
  statement with P-256 DSSE. Nested source fields use strict allowlists;
  coverage ordering and delay verdicts, delegation alert/category/delay fields,
  and LureIR containment recall are independently reconciled.
- Added observation-only OSCAL 1.2.2 portfolio export with four digest-bound
  `TEST` observations and no findings, validated against the vendored official
  NIST schema.
- Added BoundaryWatch, an adapter from completed, disjoint scheduled boundary
  and coverage runs into a preregistered four-monitor LureWatch family for probe
  misses, benign false alarms, lineage failures, and duplicate delivery. Entries
  retain aggregate counts and a commitment to source reports, never events.
  Appends enforce preregistered monitor/artifact/manifest bindings and reject a
  source commitment that has already been counted.
- Added offline independent checkpoint witnessing for LureBoundary and LureWatch:
  canonical requests, P-256 DSSE-authenticated in-toto receipts, current-bundle
  binding checks, and multi-witness quorum verification requiring distinct IDs
  and signing keys. The format is explicitly SCITT-aligned rather than falsely
  claiming RFC 9943 Transparency Service or Rekor inclusion.
- Added `lurescope agent-assurance`, `boundary-watch`, and `witness` workflows;
  strict portfolio, checkpoint, witness request, and witness receipt schemas;
  an end-to-end operator guide; private permissions; and signed, tamper, quorum,
  aggregate-only, and official-OSCAL tests.

### Security
- LureRange bundle verification rejects unsafe permissions, symlinks,
  unexpected files, duplicate keys, noncanonical JSON, unsupported fields,
  changed suite expectations, report or digest substitution, rewritten metrics
  or verdicts, weakened comparison contracts, signer/key substitution, and DSSE
  payload/signature mismatch. Typed inputs have no content, target, URL,
  credential-value, command, payload, or reasoning fields.
- Invariant bundle verification rejects duplicate keys, unknown fields and files,
  unsafe permissions, symlinks, noncanonical JSON, digest or report substitution,
  source-contract mismatch, altered semantics, signer/key substitution, and DSSE
  payload/signature mismatch. A remediation cannot pass by weakening its checks,
  and missing after-evidence is inconclusive.
- LureScope records and authenticates typed evidence only; it does not collect
  infrastructure, execute probes, apply remediation, enforce a boundary, or make
  compliance, certification, safety, or authorization claims.
- LureBoundary rejects unknown fields and artifacts, duplicate JSON keys and
  evaluation IDs, non-finite values, unsafe permissions, symbolic links, sequence
  gaps, report/metric/threshold substitution, noncanonical chain records,
  altered evidence, key substitution, and DSSE payload/signature mismatch.
- Response actions are immutable evidence fields with `action_executed: false`;
  LureScope never performs shutdown, revocation, network blocking, controller
  mutation, compliance determination, certification, or authorization.
- Combined portfolio verification requires the original bound LureBoundary
  bundle and rejects report-byte substitution, rewritten metrics or verdicts,
  unexpected files, symlinks, unsafe permissions, noncanonical records, signer
  substitution, and DSSE mismatch. Witness requests contain checkpoint digests
  only and no events, prompts, commands, payloads, credentials, or reasoning.

## 0.11.0 — 2026-08-27

### Added
- Added LureWatch, an anytime-valid post-deployment FPR/FNR monitor using a
  predeclared finite mixture of Bernoulli e-processes. Repeated inspection at
  submitted adjudicated-batch boundaries retains the declared per-monitor error
  guarantee, while Bonferroni allocation controls the fixed monitor family.
- Added `lurescope monitor init`, `append`, and `verify`; immutable detector,
  threshold, LureBench policy, sampling, labeling, risk-limit, and signer
  bindings; aggregate-only confusion-count entries; sticky breach evidence;
  hash-chained in-toto checkpoints; optional P-256 DSSE authentication; strict
  public plan, entry, and checkpoint schemas; and an operator/research guide.
- Added deterministic exact-path statistical tests, signed and unsigned
  end-to-end tests, generic slice-family support, schema validation, CLI exit-code
  coverage, privacy scans, private-permission checks, and adversarial chain,
  signature, plan, count, duplicate-batch, and sequence-gap tests.

### Security
- LureWatch fails closed on unknown fields, duplicate keys, non-finite values,
  non-canonical JSON, symlinks, unsafe permissions, unexpected artifacts, reused
  batch IDs, altered aggregate counts, non-recomputing statistics, chain gaps,
  signer substitution, and DSSE payload or signature mismatch. Signed plans bind
  one externally supplied P-256 trust key before the first outcome is observed.

### Changed
- Pinned the public Space build to the exact LureScope 0.10.0 PyPI wheel SHA-256
  and the hardened Compose deployment to the immutable multi-architecture 0.10.0
  GHCR index digest published by the protected release workflow.

## 0.10.0 — 2026-08-23

### Added
- Added `lurescope pilot run` and `pilot verify`, an atomic, installable,
  network-free synthetic operational workflow. It packages byte-locked fixtures,
  creates one pre-registered Pilot Gate, signs and authenticates a LureEval
  receipt with an in-memory-only P-256 key, emits NIST OSCAL 1.2.2 observations,
  writes local Splunk/Sentinel/OCSF exports, and produces a strict digest index.
- Added a no-write verifier that recomputes the Shadow report and Pilot Gate,
  validates every LureProof and fixed artifact binding, authenticates LureEval,
  checks OSCAL and SIEM cross-bindings, enforces private permissions, scans fixture
  privacy exclusions, and rejects persisted private keys or unexpected files.

### Security
- Added read-only Pilot Gate semantic verification so downstream LureEval and
  OSCAL artifacts can bind one exact gate instead of independently refreshing
  timestamps. Pilot plan/gate loading now rejects duplicate JSON keys,
  non-finite constants, malformed UTF-8, stale evidence, and semantic tampering.
- Operational pilot creation uses a private sibling staging directory, refuses
  overwrite and symlink targets, verifies the complete bundle before atomic
  rename, and removes only its own incomplete staging directory on failure.

### Changed
- Pinned the public Space build to the exact LureScope 0.9.0 PyPI wheel SHA-256
  and the hardened Compose deployment to the immutable multi-architecture 0.9.0
  GHCR index digest published by the protected release workflow.

## 0.9.0 — 2026-08-23

### Added
- Added `lurescope lureeval create` and `verify` for cross-organization,
  privacy-minimized operational evaluation receipts. Each in-toto Statement
  refreshes and binds the current Pilot Gate, manifest, latest-label log,
  registered plan, detector artifact, threshold, and optional policy bytes;
  recomputes exact metrics; suppresses small slices; and optionally authenticates
  canonical payload bytes with P-256 DSSE. LureBench owns the strict protocol,
  verifier, and compatible multi-site aggregator.
- Added `lurescope defender import` and `report` for an offline, paired comparison
  of Microsoft Defender `EmailEvents` and LureScope routing. The importer joins
  Exchange/Internet message identifiers to exported `.eml` evidence only in
  memory, persists random case IDs and four fixed native-attention signals, and
  reports matched-cohort confusion counts with exact one-sided recall/FPR bounds.
- Added a no-upload browser Evidence Explorer for LureEval receipts/aggregates,
  Pilot Gates, Defender and Shadow reports, LureProof, and combined SCuBA/drift
  statements. It explains metrics, byte bindings, privacy boundaries, and
  limitations while correctly distinguishing “DSSE signature present” from
  trusted-key authentication.
- Added strict Defender import, minimized-case, and paired-report schemas;
  cross-repository LureEval tests; browser explorer tests; official Microsoft
  export guidance; and complete operator/trust-boundary documentation.
- Added a private, offline SCuBA Assurance Drift Ledger that compares two
  semantically verified Combined Email Assurance bundles only when their
  ScubaGear contract, exact release, selected products, assurance profile, and
  assessment plan match and report time increases. It deterministically records
  regressions, improvements, newly failing, added, removed, unchanged, and
  deliberately non-comparable transitions without making causal or compliance
  claims.
- Added candidate POA&M lifecycle observations (`new_candidate`,
  `persistent_candidate`, `no_longer_observed`, and `not_candidate`), separate
  Pilot Gate verdict change, minimized before/after snapshots, human-readable
  Markdown and standalone HTML, NIST OSCAL 1.2.2 observations without findings,
  an in-toto statement, optional P-256 DSSE authentication, and predecessor
  statement chaining with source-continuity verification.
- Added `lurescope assurance drift` and `verify-drift`, including optional
  authenticated reverification of both original source bundles, strict public
  JSON Schemas, official OSCAL validation, offline execution tests, conservative
  transition semantics, tamper tests, chain tests, and an operator guide.
- Added an offline CISA SCuBA Evidence Bridge for ScubaGear 1.8.x consolidated
  reports. It validates a strict allowlisted contract, reconciles every summary
  count to the underlying results, selects AAD, Defender, and Exchange Online,
  and exports only product, control ID, result, and criticality as explicitly
  sensitive, privacy-minimized evidence.
- Added combined NIST OSCAL 1.2.2 Assessment Results, candidate-only POA&M items
  for failing `Shall` controls, an in-toto statement binding every artifact by
  SHA-256, optional exact-payload ECDSA P-256 DSSE signing, and an offline
  verifier for package structure, cross-file bindings, semantics, and signatures.
- Added strict SCuBA evidence, combined in-toto Statement, and DSSE envelope JSON
  Schemas; a synthetic no-real-data fixture; adversarial privacy and tamper tests;
  and byte-locked official NIST POA&M schema validation alongside the existing
  Assessment Plan and Results checks.

### Security
- Defender imports reject oversized/malformed CSV, missing contract columns,
  symbolic links, duplicate headers, identifier-free rows, and one event row
  matching multiple unique messages before creating a bundle. Byte bindings and
  strict allowlists detect later case/import/manifest/label changes, and privacy
  tests scan every persisted file for tenant paths, subjects, addresses, message
  IDs, recipients, and content.
- LureEval output refuses stale Gate bindings, unbound policy IDs, small published
  slices, unsupported source fields, overwrites, and symbolic-link inputs.
  Browser inspection never upgrades unverified envelope bytes into an
  authentication claim.
- Bound every imported result group to the official versioned CISA baseline URL
  matching the report's declared ScubaGear release. Configured supplemental
  organizational fields remain confined to the discarded raw provider payload;
  tests cover official UTF-8 BOM input and verify those values cannot enter
  minimized evidence.
- Drift packages fail closed on release, contract, scope, profile, plan, or time
  mismatch; non-canonical JSON; unsafe permissions; symlinks; unexpected files;
  report, OSCAL, statement, snapshot, or signature tampering; broken predecessor
  continuity; and mismatched externally supplied source bundles.
- The bridge fails closed on unknown source fields, unsupported ScubaGear
  versions, inconsistent summaries, duplicate or cross-product control IDs,
  symlinks, unsafe permissions, unexpected output files, overwrite attempts,
  artifact rebinding, and signature mismatch. Tenant identity, raw settings,
  free-text details, comments, requirements, and remediation annotations never
  enter the derived bundle.

## 0.8.0 — 2026-08-18

### Added
- Added a private, no-overwrite Federal Email Assurance Profile that composes a
  pre-registered Pilot Gate with NIST OSCAL 1.2.2 Assessment Plan and Assessment
  Results artifacts. It imports an operator-controlled SSP by portable identifier,
  binds every plan and result by SHA-256, emits aggregate observations for CA-7,
  SI-4, and SI-8 without findings or compliance claims, and fails closed on tampering
  or bundle rebinding. The offline path is tested with network sockets disabled and
  both OSCAL documents are validated against byte-locked official NIST schemas.
- Added a one-command, network-free synthetic Golden Pilot that locks every fixture
  and the bundled detector by SHA-256, applies predeclared ground truth, exercises
  the complete Shadow Inbox and Pilot Gate path, requires a real `pass`, validates
  all public schemas, scans privacy exclusions, verifies private permissions, and
  emits a strict aggregate verification receipt. Fixture tampering, network access,
  stale output, and schema relaxation fail tests, and the command runs explicitly in
  CI. The source distribution now carries the frozen lock, runner, fixtures, schemas,
  and linked operator guides needed to reproduce the same pass outside the checkout.
- Added Pilot Gate, a pre-run, no-overwrite statistical contract for Shadow Inbox
  pilots that binds the registered control, minimized manifest, and analyst-label
  log; requires complete review and minimum class evidence; computes exact one-sided
  Clopper–Pearson recall/FPR bounds; enforces analyst-workload limits; and returns
  distinct `insufficient_evidence`, `fail`, and `pass` verdicts with automation-safe
  exit codes. The registered plan is retained in the bundle so later label revisions
  refresh the gate instead of leaving a stale decision behind.
- Added strict Pilot Gate plan/result JSON Schemas, private aggregate-only JSON and
  Markdown decision artifacts, causal ordering and control-mismatch checks, known-
  bound statistical tests, and an operator protocol with explicit assumptions.
- Added `lurescope shadow` for no-enforcement pilots over exported `.eml`, Maildir,
  and mbox data, with conservative deduplication, fixed-vocabulary append-only
  analyst labels, and aggregate-only workload, routing, validation, and resilience
  reports.
- Added offline OCSF 1.8 Detection Finding, ECS 9.4 NDJSON, and STIX 2.1 Incident
  mappings that preserve the inbox manifest's privacy allowlist and can incorporate
  the latest reviewed label.
- Added deterministic QR/scan-language and image-dominant HTML review cues without
  decoding image payloads, plus a fully synthetic six-message pilot pack.
- Added strict Shadow Inbox run, label, and report JSON Schemas and end-to-end
  ingestion, privacy, metrics, CLI, and standards-export tests.
- Added a weekly, source-checkout-free PyPI installation and runtime smoke test
  across Python 3.10, 3.12, and 3.13.
- Added a hardened Docker Compose profile with authentication, rate limiting,
  provider spending disabled, immutable image digest, loopback binding, bounded
  resources and logs, and the same container isolation enforced in CI.
- Added a five-minute workflow from a saved `.eml` through local triage,
  privacy-minimized LureProof, and offline Splunk/Sentinel transforms.
- Ignored the local key, reported-email, and case-output paths used by the
  operational guides to reduce accidental commits of sensitive artifacts.

### Changed
- Documented the Shadow Inbox review protocol, metric denominators, standards
  mapping boundaries, privacy limitations, and non-enforcement safety boundary.
- Converted the Hugging Face demo to a static-only Docker Space whose build
  installs an exact hash-pinned LureScope wheel from PyPI and extracts its packaged
  browser interface without exposing message-content endpoints.

### Security
- Bound Shadow Inbox labels and reports to the original manifest digest and
  summary counts; rejected symlinked inputs and metadata, unsafe bundle paths,
  malformed manifest values, and ambiguous oversized-prefix deduplication.

## 0.7.1 — 2026-08-12

### Changed
- Replaced LureScope's direct Zenodo source dependency with the exact public
  `lurebench[train]==0.9.1` PyPI release, making standard index installation
  portable across pip, uv, build frontends, and downstream package indexes.
- Made `python -m pip install lurescope` the primary installation path while
  retaining editable source installation for contributors.

### Security
- Added tokenless PyPI publication through a narrowly scoped GitHub Actions OIDC
  trusted publisher and a manually approved `pypi` deployment environment.

## 0.7.0 — 2026-08-12

### Added
- Added `lurescope inbox`, a bounded local batch workflow that turns reported
  `.eml` files into random case IDs, one privacy-minimized LureProof per valid
  message, a JSONL routing manifest, and an aggregate summary without persisting
  source paths, subjects, addresses, message IDs, URL values, attachment names,
  or message content.
- Added strict inbox event and summary JSON schemas, private no-overwrite output
  permissions, safe partial-failure records, optional batch DSSE signing, and
  offline `splunk-hec`, Microsoft Sentinel, and generic JSON-array transforms.
- Added pre-read message-count and 64 MiB aggregate batch limits plus bounded
  per-file reads, preventing large mailbox inputs from exhausting process memory.
- Added a fail-closed release gate that verifies version metadata and protected
  tag ancestry, attests wheel and source distributions, and publishes the
  hardened multi-architecture container to GHCR with an SBOM and provenance
  attestation.

### Security
- Added a universal, hash-bearing `uv.lock` and changed CI and container builds
  to frozen dependency resolution.
- Pinned all CI, Pages, Python-base, and build-tool dependencies to immutable
  commit or image digests; restricted the CI token to read-only contents.
- Replaced the build-time Git checkout and mutable OS package installation with
  the exact LureBench v0.9.0 release source verified by SHA-256.
- Moved the LureBench source dependency to its immutable, version-specific
  Zenodo record to avoid transient GitHub release-asset redirects in CI.
- Replaced shell pipelines over HTTP responses in the container smoke test with
  a checked-in, fail-closed verifier that parses response data without executing
  it.
- Raised the minimum Python version from 3.9 to 3.10. Python 3.9 is end-of-life,
  and its last-compatible Starlette, Pillow, pytest, and python-dotenv branches
  contain known vulnerabilities. The maintained Python resolution uses fixed
  releases.

### Changed
- Corrected the public Python support badge to 3.10+.

## 0.6.0 — 2026-08-12

### Added
- CodeQL and OpenSSF Scorecard workflows, private vulnerability reporting, and
  structured integration-request and Q&A forms.
- Fail-closed public API mode with random-salted, memory-hard scrypt API-key
  verification, constant-time comparison, per-credential sliding-window rate
  limiting, safe detector/attack/provider/model defaults, and a provider-call
  circuit breaker.
- `GET /security` and a production-boundary guide that reports deployment
  posture without exposing credentials or provider keys.
- Strict support for LureBench schema-v2 risk-controlled decision policies.
  LureScope independently recomputes exact binomial p-values and one-sided FPR
  bounds and rejects internally inconsistent or insufficient policy evidence.
- `GET /policy` and `lurescope policy` for deployment-readiness inspection,
  explicitly distinguishing finite-sample FPR control, empirical-only legacy
  thresholds, and an unconfigured service.
- Operator documentation for policy creation, validation, serving, monitoring,
  assumptions, and the boundary between provenance digests and authentication.
- A GitHub Pages edition of the adversarial lab. The exported 50,000-feature
  model, deterministic attacks, normalization defense, and bounded `.eml`
  preview run entirely in the browser without sending message content away.
- Automated Pages deployment, social metadata, a web manifest, sitemap, and
  browser-engine regression tests.

### Changed
- Hardened the Docker path with a small build context, multi-stage build,
  non-root runtime, no Git/build toolchain in the final image, built-in health
  check, and an exact LureBench commit pin for reproducible policy verification.
- Added a CI smoke test that exercises the read-only, capability-dropped
  container and verifies both its health and scoring endpoints.
- Documented localhost-only key forwarding and the requirement for
  authentication and rate limiting before exposing paid provider routes.
- Replaced the static repository banner with a lightweight animated operational
  radar that shows the score → attack → defend workflow.
- The Pages edition explicitly routes strict LureProof creation, RFC-complete
  parsing, and semantic attacks to the full local API rather than overstating
  what a static browser runtime can verify.

## 0.5.1 — 2026-08-08

### Security and design correction
- **Corrected LureProof verification semantics.** Version 0.5.0 embedded an
  ordinary SHA-256 digest beside its payload. That detects accidental edits only
  when the editor does not recompute the digest; it does not resist an adversary
  and should not have been described as tamper detection.
- Replaced the custom artifact with a strict in-toto Statement and optional DSSE
  envelope. Signed proofs authenticate the exact payload bytes and payload type
  against an externally trusted ECDSA P-256 public key; unsigned statements are
  now reported explicitly as unauthenticated.
- Added safe key generation, verifier nonces, signed issuer claims, offline signing,
  required-signature mode, wrong-key and payload-replacement tests, and strict
  nested validation with cross-field invariants.
- Made salted subject commitments the default. Raw email SHA-256 is now
  the explicit `correlatable` profile rather than an unavoidable privacy cost.
- Added detector artifact and LureBench version provenance, input truncation
  disclosure, full Statement and DSSE schemas, and a browser download workflow.

### Changed
- The reference producer accepts deterministic local detectors only. This avoids
  provider charges and prevents nondeterministic LLM outputs from being presented
  as reproducible evidence.

## 0.5.0 — 2026-08-08

### Added
- **LureProof 0.1**, an experimental, vendor-neutral resilience passport for a
  suspicious email: minimized message identity, detector and threshold provenance,
  deterministic attack/defense outcomes, implementation provenance, limitations,
  and independently recomputable content addressing. Authentication was added and
  the integrity claim corrected in 0.5.1.
- `lurescope proof`, `lurescope verify`, `POST /proof/email`, and
  `POST /proof/verify` workflows.
- A public JSON Schema, design and standards-landscape document, privacy regression
  tests, deterministic reproduction test, tamper test, CLI test, and API test.

## 0.4.0 — 2026-08-08

### Added
- Privacy-first `.eml` triage through the web lab, `lurescope triage`, and
  `POST /triage/email`, including directory batches and JSONL output.
- Safe standard-library email parsing that never fetches links or opens attachment
  contents; HTML active content is excluded from scored visible text.
- Transparent context evidence for Reply-To domain mismatch, explicit email-auth
  failures, punycode/IP links, executable and archive attachment names.
- Stable triage schema, risk routing, recommended human actions, defanged example,
  and a real-world workflow guide with explicit safety boundaries.

## 0.3.0 — 2026-08-05

### Added
- A complete visual redesign for both the API-backed demo and zero-backend Space:
  forensic-console identity, guided score/attack/defend flow, responsive layouts,
  visible threshold provenance, keyboard focus states, and reduced-motion support.
- A coordinated repository hero graphic shared with the LureBench visual system.
- Strict loading of versioned decision policies exported by LureBench 0.9 through
  `LURESCOPE_POLICY_PATH`. Policies must carry a validation row count and SHA-256
  provenance digest and must target fraud detection.
- `/score` now reports `policy_id` and `threshold_source`, distinguishing a
  validation-selected policy from a caller override or the legacy 0.5 default.

### Changed
- Omitting `/score.threshold` uses a configured policy when its detector matches.
  Explicit thresholds remain fully backward compatible and always take priority.

## 0.2.1 — 2026-07-30

### Fixed
- **The cross-model scorecard measured a smaller sample than it reported.**
  `scripts/llm_scorecard.py` keyed its per-record maps by `rec["id"]`, and
  LureBench shipped roughly 500 generated records whose ids collided across
  generators. Colliding records overwrote each other, so the table headed
  *120 fraud lures* was computed over 73 distinct records, 25 of them counted two
  or three times. The maps are now keyed by position, which cannot collide, and
  the ids themselves are fixed upstream in LureBench 0.8.0.

  The effect was not uniform, because the collided records were mostly the harder
  BEC lures: judge clean recall was understated by 4 to 10 points, and
  `deepseek-v4-flash` paraphrase evasion moved from 27% to 16% while
  `qwen-2.5-7b` moved from 21% to 29%. `LLM_SCORECARD.md` and the README are
  regenerated and corrected.

  One claim does not survive: the best-recall judge is no longer the most
  paraphrase-evadable. `qwen-2.5-7b` now holds that position and has among the
  lowest recall.

- **Corrections are no longer deleted by regeneration.** The 2026-07-26
  calibration correction had been written into `LLM_SCORECARD.md` by hand and was
  silently removed the next time the script rebuilt the file. Both corrections now
  live in the generator and survive a rerun.

- `ruff` is pinned in the `dev` extra. An unpinned linter installs a newer default
  rule set in CI than the one used locally, which is how LureBench's CI went red
  on a green commit.

### Added
- A regression test that runs three distinct texts sharing one record id and
  asserts none are dropped. It fails against the previous id-keyed implementation.


## 0.2.0 — 2026-07-27

Adds a defense, exposes the detectors teams actually deploy, and publishes two
corpus-level scorecards. One entry below is a correction to a result this project
previously published.

### Added
- **`normalize` defense** (`lurescope/defense.py`) and a `defense` field on
  `/attack`, so one call shows the full loop: clean score, attacked score, then
  the score after input normalization. It strips invisible format characters,
  folds confusable Cyrillic and Greek back to Latin, and undoes in-word leet.
  `defense_recovered` and `defended_evaded` report whether the defense turned an
  evasion back into a catch.
- **Extended detectors.** `/capabilities` now advertises all six LureBench
  detectors rather than two. `llm-judge`, `openai-moderation`, `llama-guard-3`
  and `binoculars` are key- or dependency-gated; requesting one without its
  requirement returns a clear `400` naming what is missing, never a `500`.
- **Robustness scorecard** (`scripts/robustness_scorecard.py`, `SCORECARD.md`):
  detector by attack evasion rates over a corpus, raw and after the defense.
  Normalization drives homoglyph and zero-width evasion to 0% for both baseline
  detectors, leaves a 16% leet residue, and does nothing for whitespace.
- **Cross-model scorecard** (`scripts/llm_scorecard.py`, `LLM_SCORECARD.md`):
  the LLM-judge detector across five models via one OpenRouter key, against the
  four character attacks and an LLM paraphrase.
- The browser demo and the Hugging Face Space both gained the defense, with the
  JavaScript port verified byte-for-byte against Python across every attack.
- Community infrastructure: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `CITATION.cff`, issue and PR templates, Dependabot, pre-commit.

### Changed
- README reframed around the three-move story: score, evade, defend.

### Fixed
- **Corrected the recall claim.** The cross-model scorecard originally read the
  judges' low clean recall as a capability trade-off, "immunity to character
  attacks bought with recall". Re-measured over the full 2,056-record LureBench
  `core/test` set with threshold-free metrics, that was wrong: the judges post an
  AUC of 0.89 to 0.94 and are simply miscalibrated at the 0.50 cutoff. Dropping
  `deepseek-v4-flash` to a 0.10 threshold lifts recall from 0.750 to 0.856 at a
  2.5% false-positive rate. The character-attack immunity and the paraphrase
  weakness both stand; the recall trade-off does not.

## 0.1.0 — 2026-07-13

Initial release.

### Added
- FastAPI service with `/health`, `/capabilities`, `/score`, `/attack`, and a
  self-contained browser demo at `/`.
- `tfidf-logreg` (bundled trained model) and `heuristic-v0` detectors, reusing
  LureBench so the served and benchmarked models cannot drift.
- Four character attacks and two LLM-driven attacks.
- Zero-backend Hugging Face Space that replicates scikit-learn's TfidfVectorizer
  transform in JavaScript, verified to match the Python service to four decimals.
- Dockerfile, CI across Python 3.9 / 3.11 / 3.12.
