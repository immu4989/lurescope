# Pilot evidence admission — local verification, 19 November 2026

Unreleased local source-branch work. This strengthens evaluation reliability;
it does not establish government adoption, compliance, or real-world detection
effectiveness. See the [agency evaluation assessment](AGENCY_EVALUATION.md).

## Reproduced defects and changes

Two sets of 20 new regressions failed against their previous implementations:
ambiguous/unsafe JSON and coerced Pilot/Shadow values; then assurance/operational
privacy, version, workflow and serialization claims. Shared strict decoding now
bounds structure before allocation, rejects duplicate keys, numeric overflow and
unpaired Unicode surrogates, and leaves domain validation to each reader.
Regular-file reads use bounded descriptors and observed-change checks. Gate
replay preserves JSON types; Shadow summary digests bind the exact parsed bytes.

Tests also cover valid Unicode and maximum-depth inputs, limits before decoder or
file allocation, empty/missing label logs, supported BOM-prefixed ScubaGear input,
summary count types, hash/read consistency, and downstream signed evidence.
A compatibility failure on the ScubaGear BOM was corrected without weakening the
test or normalizing source digests. Existing valid artifact formats and decision
rules were not replaced. Multi-file atomicity and authentication are not implied.

Five further regressions reproduced separate-read plan fingerprint/binding errors
and sensitive-key error disclosure. Plan fingerprinting, gate construction, and
assurance/SCuBA plan checks now validate and hash one buffer. Gate publication and
supplied-plan replay check the evaluated plan digest. Manifest schema errors
report unexpected/missing counts without echoing untrusted field names.

## Cohort-bound signed and OSCAL evidence

A later milestone reproduced **17** further failures: a valid signed receipt from
another pilot, changed but validly signed producer/protocol/control/cohort claims,
reindexed OSCAL changes, and invalid/inconsistent saved timestamps. The operational
verifier now reconstructs the whole supported LureEval statement and OSCAL result
from current evidence instead of checking signature validity and selected hashes
alone. A new unsigned statement builder is read-only by default; the existing
publication API retains its explicit gate-refresh behavior.

Three additional cases cover read-only reconstruction/publication equivalence,
supported historical version declarations, and rejecting aggregate artifacts in
the single-cohort slot. Producer versions and timestamps remain declarations;
the bundle's key is not an independently trusted issuer. The installed pilot
check now also exercises reindexed OSCAL tampering and cross-pilot signature swaps.

## Control-policy binding and read-only review

Four regressions reproduced matching policy names with inconsistent detector,
threshold, artifact or validated file bytes. Policy loading now pins the bytes
committed in the receipt and checks the registered control; two positive cases
preserve valid legacy and artifact-bound policies. The six cases pass alongside
existing policy/receipt tests. This does not prove historical policy execution or
preregistration of legacy policy bytes.

Six CLI cases verify that `shadow verify-gate` reproduces passing, failing and
insufficient gates, rejects altered/missing evidence and mismatched retained plans,
and never rewrites files. Three new browser tests and an updated receipt test
require explicitly unverified claim displays for receipts, aggregates and gates.
The paired producer now checks population/routing/slice consistency and provides
33 portable semantic conformance vectors, including feasible partial-label cases.

## Verification by milestone

### Cumulative HTML work-budget follow-up

Nine failing regressions demonstrated absent per-message HTML work limits.
Twenty-three new ordinary cases cover decoded-character admission before parser
feed, exact real limits, multipart accumulation, duplicate attributes, links
before deduplication, non-text callbacks, attachment exclusion, concurrent recovery
and API rejection before scoring. Exhaustion returns no partial score or proof.

Paired checkout/source: **2,305 passed / 2 skipped / 16 warnings**; public-locked
path: **2,245 / 62 / 16**. Eight separately enabled generated properties pass in
both source forms. Package gates pass **183/556/20** wheel/source/browser inputs.
Fresh paired installed auth/HTML/telemetry and pilot checks pass, including a real
over-limit synthetic link case. The unchanged producer artifact remains at the
prior generated-input checkpoint. These are implementation budgets, not measured
OS resource quotas or full HTML/client equivalence; see
[precise scope](HTML_PARSING_LIMITS.md). This record follows the local build.

### Generated JSON and email intake follow-up

Generated properties found a valueless HTML href crash and two low-level
standard-library address-header failures. Seven initial fixed-regression failures
also exposed invented alt text, last-duplicate attribute selection and buffered
EOF text loss. Sixteen added ordinary cases cover these fixes, real malformed
fixtures, API rejection before scoring, redacted errors and minimized proof cues.

Full paired checkout/archive: **2,282 passed / 2 skipped / 16 warnings**;
public-locked path: **2,222 / 62 / 16**. Eight optional Hypothesis 6.170.15
properties pass separately in checkout/archive; the two ordinary skips reflect
those optional modules. Producer ordinary checkout: **3,128 / 51 / 15**;
archive: **3,122 / 57 / 15**, plus six separately enabled properties in each.
Package gates: **183/554/20** consumer wheel/source/browser, **211/627** producer
wheel/source. Installed producer, pilot and auth/HTML/telemetry checks pass.
No real mail or model calls are involved; generated examples are not counted as
independent tests or a guarantee of exhaustive coverage. See
[method and limits](GENERATED_INPUT_TESTS.md). Record edits follow local builds.

### Portable installed core and Unicode follow-up

Twenty-four new contract cases cover the narrow portable driver's isolation,
origin checking, failure retention and configured Linux/macOS/Windows matrix.
The producer's isolated probe caught unpaired-surrogate admission; eight failing
regressions were fixed, and three positive cases preserve valid Unicode. Scope's
own strict reader already rejected those inputs.

Paired checkout/source: **2,266 passed / 16 warnings**; public-locked path:
**2,206 passed / 60 skipped / 16 warnings**. Producer checkout: **3,128 / 49 / 15**;
source: **3,122 / 55 / 15**. Exact-input gates: **183/551/20** consumer
wheel/source/browser and **211/624** producer wheel/source. Fresh isolated
portable drivers pass on macOS arm64, Scope Python 3.12.13 and Bench 3.13.15.
Installed producer, paired pilot and auth/telemetry checks pass. Remote jobs have
not run here; configured coverage does not establish Windows ACLs, full API or
container support. [Portable scope](PORTABLE_CORE.md) documents the boundaries.
These record edits follow the local builds; release blockers remain unchanged.

### Exact dependency-audit coverage follow-up

The audit now reconciles every PyPA-marker-selected name/version from the locked
export against the advisory report. Missing, replaced and skipped dependencies
cannot produce a clean result; the retained inventory and coverage artifacts bind
their source bytes. Sixty additional offline cases per repo supplement real
macOS checks: **53/53** consumer and **89/89** producer dependencies, no skips or
mismatches. Scope had no known findings; Bench still fails on the unpatched
optional Accelerate advisory. This is environment-specific coverage, not a
complete SBOM or assurance of vulnerability absence.

Paired checkout/archive: **2,242 passed / 16 warnings**. Public-locked dependency
path: **2,182 passed / 60 skipped / 16 warnings**; the independent capability gate
still blocks that old producer. Producer checkout: **3,093 / 49 / 15**
passes/skips/warnings; archive: **3,087 / 55 / 15**. Package gates pass
**183/546/20** consumer wheel/source/browser and **211/619** producer wheel/source
inputs. Installed auth/telemetry, paired pilot and producer stdlib checks pass.
These are local unreleased artifacts; no remote CI is claimed. This record was
updated after builds. See [audit scope](DEPENDENCY_AUDIT.md).

### Moderation admission follow-up

The service now probes the required strict-result adapter before constructing a
moderation provider client. Six added cases cover the three HTTP entry routes and
redacted dependency failures. Consumer lifecycle/error tests explicitly substitute
an admitted synthetic adapter; real paired parser/recovery tests remain separate.
The older public dependency is refused before a provider client can be created.
No moderation API or paid model was called.

Full paired checkout and extracted source: **2,182 passed / 16 warnings**. Full
locked dependency path: **2,122 passed / 60 skipped / 16 warnings**. Package gates
remain **183/544/20** wheel/source/browser inputs. Installed auth/telemetry and
offline pilot/capability checks pass against the reviewed paired wheels; browser
suite remains **113 passed**. The full capability release gate still rejects the
old public producer. This runtime guard does not remove the coordinated-release
requirement or prove arbitrary dependency code trustworthy.

### Private operational telemetry follow-up

Opt-in [HTTP metrics](HTTP_METRICS.md) adds 46 regression cases: dedicated bounded
credentials, disabled export, private fixed labels, complete/incomplete/error
accounting, cancellation/send failures, cumulative seconds buckets, concurrent
updates, admission rejection visibility, no-store and explicit scrape exclusion.
The official `prometheus-client` 0.26.0 parser independently validates all **420**
series without adding a runtime dependency or contacting a metrics backend.

Full paired checkout and extracted source each: **2,176 passed / 16 warnings**.
Full locked-public-dependency suite: **2,116 passed / 60 skipped / 16 warnings**;
the separate producer capability gate still deliberately rejects that combination.
Exact packaging inputs: **183 wheel / 544 source / 20 browser**. Installed auth
smoke now checks telemetry privacy, accounting and duplicate-key rejection;
installed offline pilot/capability checks pass with the paired wheels. Static
asset hashes remain current. These measurements precede the moderation-admission
follow-up and are not production load, end-to-end delivery or availability tests.

### Installed producer compatibility follow-up

The release gap below now has an explicit finite capability gate. Both source CI
and the low-privilege release build check the installed locked producer without
`PYTHONPATH`; all publication jobs depend on that build. The current lock fails
the gate as expected. No new producer version or release was fabricated.
Consumer-only policy fixtures no longer import unreleased producer constructors,
and small-confidence policy validation rejects the known older numerical backend.

Full default-lock suite: **2,070 passed / 60 skipped / 16 warnings**. The 60
producer-integration skips remain visible; they are not support evidence. Full
paired-source suite and extracted source each: **2,130 passed / 16 warnings**.
The 23 new cases cover capability failures/redaction, numerical guards, independent
fixture identity, no-network/no-constructor behavior and release dependency order.
All four finite probes pass against paired source and installed paired wheels;
the old locked dependency is rejected outside the checkout in isolated mode.

Wheel/source/browser exact-input gates: **182/540/20**. Installed offline pilot
(now including the capability probes) and authentication/HTTP checks pass.
The full verification record is updated after these build snapshots. See
[PRODUCER_COMPATIBILITY.md](PRODUCER_COMPATIBILITY.md) for scope and the still-required
coordinated release. No files were published or pushed.

### HTTP deployment-boundary follow-up

The configured HTTP boundary adds 80 tests for exact hosts/ports/IPv6, malformed
and duplicate headers, pre-body rejection, origin and Fetch Metadata semantics,
cache/header replacement, redacted 500 responses, bounded decoding and fail-closed
startup. Existing real-server asyncio/uvloop fixtures now use the explicitly
allowed `localhost` authority; the middleware configuration assertion selects
the intended class rather than relying on list position.

Paired-source checkout and extracted source each pass **2,107 tests**, with 16
existing warnings; browser suite **113**. Packaging checks pass **181/536/20**
wheel/source/browser exact inputs. Installed authentication/HTTP and pilot checks
pass with paired local wheels. Updated security-documentation bytes were rebuilt
before the final exact-source gate. These are local, unpublished results.

A separate check **without the adjacent producer override** exposed a release
integration gap: **12 failed / 2,035 passed / 60 skipped** against the currently
locked released LureBench. Eleven failures were new test fixtures depending on
unreleased `DetectorBinding`; one exposed the old small-confidence numerical
behavior. Existing optional paired tests also skip without new producer APIs.
Do not interpret the paired-source pass as ordinary locked-install compatibility
or release readiness. This gap is the next follow-up; no release was attempted.

### Two-reviewer comparison follow-up

The [review comparison](LABEL_REVIEW.md) adds 50 cases covering all 16 label/missing
combinations, full-matrix denominators, uncertain/empty populations, revisions,
strict bounded inputs, every source/artifact binding, private outputs, read-only
CLI replay, duplicate cohort identities, and the synthetic demonstration. Two
additional wheel-contract cases check missing/stale report and queue schemas.
The shared Shadow reader also rejects duplicate case IDs and input indices;
updates to an unsigned summary hash cannot turn them into distinct observations.

Latest full checkout and extracted source each pass **2,027 tests**, with 16
existing warnings. Packaging checks pass **180** exact wheel inputs, **534** source
inputs and **20** browser inputs. The installed pilot smoke now exercises review
comparison with missing/uncertain decisions, exact replay, queue tampering and
unchanged source evidence, with network/model-framework imports blocked. The
standalone synthetic demo retains three intended review gaps and verifies the
original pilot afterwards. Browser code is unchanged from its 113-test checkpoint.
Paired producer remains at its **2,960 / 49** checkout checkpoint below.
These are local, unpublished results; verification-record updates follow builds.

### Numerical reference checkpoint

The paired numerical-reference follow-up corrects a producer small-confidence
tail inversion bug. Two consumer cases reject understated policy bounds even
when their p-values round to one; a third preserves Pilot Gate's 80–99.9%
confidence admission. Latest consumer checkout and extracted source each pass
**1,975** tests. Producer checkout: **2,960 / 49** passes/skips; extracted source:
**2,954 / 55**. Exact-input checks: **177/528/20** consumer wheel/source/browser,
**207/610** producer wheel/source. Installed pilot and dependency-free producer
checks pass. See the producer's numerical-method documentation before relying
on retained extreme-confidence policy evidence. These local builds are not a
release; verification-record edits after builds are documentation-only.

- Fresh offline locked Python 3.12 dev/viz environment: **1,930 passed**, with
  16 existing warnings: 124 new parameterized cases over the prior 1,806-test
  suite. Repeated focused runs are not added to the total.
- Paired LureBench checkout after receipt/conformance hardening: **2,721 passed,
  46 skipped**, with 15 existing warnings.
- Browser suite: **113 passed**. Installed pilot, model, authentication/upload,
  and browser checks passed outside the checkout. Pilot smoke blocks network
  entry points and executable-model frameworks, checks read-only replay, and
  rejects altered receipt types and exports.
- Combined artifacts passed byte-content gates: **177/201** consumer/producer
  wheel inputs, **524/590** source inputs, and **20** browser reproduction inputs.
  Extracted source suites passed **1,930** consumer tests and **2,715 / 52**
  producer passes/skips (six extra producer skips concern unbundled data).
  Imports were checked against the extracted directories. Installed checks passed
  for pilot/gate replay, model/proof, upload/authentication, browser claims and
  standard-library producer replay including all 33 conformance vectors.
  Verification-record edits after that archive run are documentation-only.

Distinct checkout/browser passes at this checkpoint: **4,764**. These counts do
not include repeated runs, archive repetitions or the conformance vectors again.

## Monitoring policy and CLI trust-input follow-up

Four reproduced monitor defects were corrected: separate-read policy/hash
binding, a v3 policy for another model artifact, unbounded preliminary policy
reads, and silently replacing a zero policy FPR target with 1%. Six cases include
valid legacy/artifact-bound setups. A shared policy loader returns the validated
object and exact captured-byte digest without a second read.

Four public-key regressions exposed unbounded CLI reads; all direct CLI public-key
reads now use regular-file admission capped at 64 KiB. Six additional helper cases
cover public permissions, exact limits, empty files, symlinks, directories and
FIFOs. Three regressions also cover bounded external-parameter commitment intake.
The full dev/viz checkout passes **1,949 tests**, with 16 existing warnings, after
these 19 cases. New installed smoke coverage includes policy-bound monitoring and
public-key admission. The follow-up wheel/source archives passed their 177/524
exact-input contracts; the extracted source also passed **1,949 tests**, and the
new installed offline pilot check passed outside the checkout. Distinct current
checkout/browser passes are **4,783**, not counting archive repetitions.

Local logs/artifacts: `/private/tmp/lure-agency-20261119.yjEY19`.
The dependency-audit follow-up adds 23 offline contract cases to each repository:
full checkout results are **1,972 Scope / 2,744 Bench / 113 browser** passes
(4,829 distinct passes), with unchanged warnings/skips. Live advisory checks
returned one unpatched optional dependency finding for Bench and no known
findings for Scope in the checked macOS environments; see
[scope and retained evidence](DEPENDENCY_AUDIT.md). CI workflow execution and
packaging of this follow-up have not yet been verified remotely.
Local follow-up package checks now pass **177/528/20** wheel/source/browser inputs,
and the extracted source passes **1,972** tests. The paired producer's narrow
Inspect bridge passes **2,841 / 49** full-suite passes/skips, plus three separately
enabled SDK-reference cases; its extracted source passes **2,835 / 55** plus those
reference cases. Fresh installed producer/pilot checks pass outside both checkouts.
The bridge feeds existing prediction imports; LureScope does not directly parse
or authenticate Inspect logs. Verification-record edits following package checks
are documentation-only.
No paid provider requests, private data uploads, remote writes, package releases,
or agency contacts were made. Existing earlier local changes were preserved.

## Repeated-trial producer follow-up

The paired producer now preserves explicit case/trial outcomes, including errors,
abstentions and pending work, in a separate finite-grid analysis. LureScope does
not directly validate these new reports. Latest producer full checkout:
**2,913 passes / 49 skips**, plus three separately enabled Inspect reference cases.
Nine no-assertion, non-applicable package-test combinations were removed. Producer
source archive: **2,907 / 55**, plus the reference cases. Its wheel/source byte
checks cover **207/610** inputs, and installed stdlib-only trial replay passes.
Scope checkout/source remain **1,972** passes, its artifact gates **177/528/20**,
and the fresh installed paired pilot passes. No future-reliability, certification
or remote publication claim is made. Follow-up verification-record edits are
documentation-only after the archive checks.
