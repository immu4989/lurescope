# Source-branch hardening: deployment migration

These changes are **unreleased**, not part of published PyPI 0.11.0. No production
deployment or paid-provider experiment is implied by the offline verification.

## HTTP hostname and browser-origin migration

Source builds now reject unconfigured Host headers before consuming uploads.
Defaults are `localhost`, `127.0.0.1` and `[::1]`. Set
`LURESCOPE_HTTP_ALLOWED_HOSTS` to exact approved deployment/health-check hostnames
before restarting a non-loopback service. No wildcard bypass is supported.
The listen address is separate; `--host 0.0.0.0` does not admit arbitrary Host names.
Review proxy Host/scheme handling and any explicit additional
`LURESCOPE_HTTP_TRUSTED_ORIGINS`. These controls neither add CORS permissions nor
replace public-mode authentication. API responses now require `no-store`;
static asset cache behavior is retained. See the
[deployment boundary and limitations](PUBLIC_DEPLOYMENT.md#host-browser-origin-and-response-cache-boundary).
Existing published/digest-pinned images are unchanged until rebuilt and deployed.

## Pilot and shared evaluation evidence

Pilot/Shadow and assurance intake now rejects ambiguous JSON, coerced booleans or
counts, invalid Unicode/numbers and oversized structures. Policy attachments must
match the plan's detector, threshold and bound model artifact, not just its ID.
Operational replay reconstructs complete LureEval/OSCAL claims and rejects
cross-pilot substitutions even when their own signatures and file hashes are
valid. Preserve rejected historical inputs for review; do not silently normalize
or re-sign them to make them pass.

Use `lurescope shadow verify-gate BUNDLE --plan RETAINED_PLAN` for **read-only**
gate reconstruction. The existing `shadow gate` command still refreshes artifacts.
Exit `1` means a reproduced failing/insufficient gate; exit `2` means missing,
stale, invalid or inaccessible evidence. Browser summaries are explicitly
unverified claims. See [agency evaluation boundaries](AGENCY_EVALUATION.md),
[Pilot Gate](PILOT_GATE.md), [LureEval](LUREEVAL.md), and the
[local verification record](VERIFICATION_2026_11_19.md).

## Cross-model cache migration

The research script rejects legacy flat caches rather than silently reusing them
under changed models, prompts or parsers. Preserve old files and select fresh paths
for an intentionally budgeted new run. Matching new envelopes support `--cache-only`
without keys, model construction or cache writes. See [cache identity and replay
limits](SCORECARD_CACHE.md); no historical observations are automatically upgraded.

## Research scorecard corpus admission

Both research CLIs now admit the entire bounded regular-file corpus before
selection. Ambiguous JSON, coerced labels, malformed excluded records and negative
limits/caps fail instead of silently changing the cohort. Symlink inputs require
an explicit trusted regular-file copy. Use `--validate-corpus` without keys/calls
to preview selection and source commitments. New JSON/Markdown include
`scorecard-cohort-v1`; this does not authenticate source labels or old caches.
See [limits, compatibility and exact digest framing](SCORECARD_CORPUS.md).

## Research scorecard outcome semantics

Generated scorecards now identify `scorecard-outcomes-v2`. Primary evasion rates
can be null when attacked outcomes abstain or there are no clean catches. Consume
counts, coverage, status and logical lower/upper bounds; do not coerce null to zero
or substitute `evasion_observed`, which describes only the scored subset.
Historical aggregates/caches are preserved and are not upgraded by changing a
version label. See [the formulas, compatibility limits and reproduction guidance](SCORECARD_MEASUREMENT.md).

## Container-backed evaluation identity

Use the paired fixed producer branch when evaluating OCI detectors or boundary
monitors. It now launches the full inspected local image ID instead of looking
up the original reference again; mutable development tags cannot silently
change an admitted execution. Podman inspection IDs normalize to the unchanged
evidence format. Python callers must use a boolean for the development override
and bounded non-boolean numbers for CPU/timeout options.

LureScope still verifies declared evidence, not the daemon's execution. Historical
mutable-tag reports with uncertain execution identity require re-evaluation, not
receipt rewriting. A changed monitor artifact requires a new plan; same-name
replacement and missing artifact identity fail against an artifact-bound plan.
See [container identity and assurance](AGENT_BOUNDARY_ASSURANCE.md#1-produce-a-safe-evaluation).

OCI startup now uses separate create/verify/attach operations. Closing an adapter
force-removes its ownership-checked container ID and confirms absence before a
report is emitted, rather than merely stopping the local CLI. Anonymous volumes
associated with that container are removed; images/named volumes are not targets.
Allow a separate ten-second daemon-control budget plus local CLI/pipe cleanup
waits. Keep the runtime connection stable. Failed/uncertain cleanup requires
operator inspection of the reported unique container name and may be retried
with `close()`; it cannot be retried as a scoring operation or treated as a result.
Crash/host failure still needs external supervision. No historical receipt is
rewritten and no remote cleanup attestation is added.

## Default scoring model

The default detector name remains `tfidf-logreg`, but serving now uses pinned,
full-precision JSON weights with a fixed inference profile. It does not unpickle
the bundled model. Over 1,000 test inputs must match the trusted original within
1e-12 absolute probability; feature rankings are also checked.

See [portable model](PORTABLE_MODEL.md) for the exact artifact pins, conversion
procedure, numerical limitations, and trusted-source requirements. Original
joblib/training dependencies remain available for reproducibility. The rounded
browser model is unchanged. This is not a claim of improved fraud accuracy.

New LureProofs and pilot plans bind the JSON bytes actually loaded. New operational
pilots require the new pin; historical receipt validation recognizes both reviewed
model pins. Old preregistered plans are not silently rewritten to match a new
artifact. Review and register a new plan before evaluating the changed deployment.

## API clients

Detector reuse is now limited to one instance of each of the three local
detectors per worker; irrelevant engine/model options no longer allocate extra
local instances. Provider detectors are constructed for each service operation,
so later operations use newly visible credentials and defaults. Expect provider
constructor overhead and loss of cross-operation SDK connection reuse. This is
not atomic live reconfiguration: restart workers for deployment configuration or
local-model updates, and allow already-running requests to finish under their
existing configuration. See [detector lifecycle](PUBLIC_DEPLOYMENT.md#source-branch-detector-lifecycle).

Binoculars is now rejected before construction on fraud endpoints. A provenance
ranking score cannot be represented as fraud probability, evasion evidence, or a
fraud proof. The catalog explains the boundary; move intentional provenance
research to LureBench's reviewed-backend workflow. Existing fraud baselines are
unchanged, and old artifacts are not retroactively reclassified.

Protected deployments now reject repeated credential headers and require
32–512 visible ASCII key characters without commas or whitespace. Generated keys
remain valid. Review custom keys and verifier rings before upgrading: at most
eight entries and exactly 16-byte salts are supported. Concurrent scrypt checks
are limited to two per process; retryable `503` means no authentication decision
or protected operation was completed for that request. Apply bounded backoff
under your own retry policy, and retain unauthenticated gateway limits. See
[authentication work limits](PUBLIC_DEPLOYMENT.md#source-branch-authentication-work-limits).

The standalone `lurescope proof --out` command now refuses an existing output
instead of overwriting it. Use a new filename, an existing trusted directory,
and a filesystem supporting hard links. Publication validates the exact serialized
snapshot, uses private staging, and preserves concurrent destinations. Review
[output publication and recovery](LUREPROOF.md#private-output-publication) before
adapting scripts that reused one filename. Historical files are not chmodded,
deleted, or rewritten by this change.

Proof generation now emits each evidence category once, in first-seen order.
Emails with repeated link or attachment findings can produce valid proofs and
processed inbox events instead of failing the unique-code check. Direct triage
keeps its detailed findings, and scores, risk tiers, and URL/attachment counts
are unchanged. The schema is unchanged; verifiers still reject duplicate codes
in supplied artifacts. Existing failed inbox events are not automatically rerun
or rewritten. See [manifest semantics](INBOX_TO_LUREPROOF.md#what-the-manifest-carries).

Requests now reject unknown fields, coerced thresholds/signature options,
duplicate JSON keys, nonfinite values, and excessive nesting. Validation failures
return a fixed redacted `422` response. All HTTP bodies are capped at 8 MiB before
routing; see [deployment boundaries](PUBLIC_DEPLOYMENT.md). LureProof verification
uses strict bounded payload decoding even for cryptographically signed bytes;
CLI proof/key intake now uses bounded non-symlink regular-file reads.

HTTP admission now defaults to 16 active admitted requests per middleware
instance and a 30-second total upload deadline. Saturation returns `503` with
`Retry-After: 1`; incomplete/slow uploads return `408` before routing. Neither
is a model decision or proof. Clients must handle these outcomes explicitly.
Review `LURESCOPE_HTTP_MAX_IN_FLIGHT` and `LURESCOPE_HTTP_BODY_TIMEOUT_SECONDS`
before starting workers; invalid values fail startup. Body progress does not
extend the deadline, and health has no reserved slot. See [admission limits](PUBLIC_DEPLOYMENT.md#http-admission-and-upload-deadline)
for ranges, cancellation behavior, and gateway requirements.

Operators using the source-branch LureBench Unix decision service must provision
a dedicated mode-0700 socket directory owned by its effective UID. Shared parent
directories and pre-existing entries now fail startup. Cleanup preserves observed
replacements and cannot establish that daemon workers or a previous process have
stopped. Inspect a leftover path before any manual recovery; do not auto-unlink
it. These are companion transport requirements, not changes to historical
receipts or to the pinned released dependency. See [runtime integration](RUNTIME_MEDIATION_EVIDENCE.md).

CLI signing-key inputs across legacy commands now require regular, non-symlink
files of at most 64 KiB and owner-only permissions on POSIX. Review ownership
and use `chmod 600` on the intended private file if appropriate; do not change
permissions on unrelated files or publish keys. Only an omitted key option means
unsigned output; an explicitly empty path is an error. Direct Python byte-input
signing APIs cannot inspect the permissions of a file they were not given.

CLI public-key inputs now share bounded regular-file admission (64 KiB), including
key fingerprinting, monitor/boundary setup, receipt verification, registry keys
and multi-key witness commands. Public keys may remain mode `0644`; owner-only
permissions are required for **private** keys, not public verification material.
Symlinks, immediate symlink parents, empty files, devices/FIFOs, observed changes
and oversized files are refused. Provision a trusted regular-file copy explicitly;
do not weaken the check or assume a nearby key is a trusted issuer. The
`attest commit-external-parameters` JSON file uses the existing 4 MiB evidence
reader before parsing instead of an unbounded read. Trusted ancestors and
quiescent local inputs are still assumed.

Monitoring setup now validates and hashes one captured policy buffer and rejects
v3 policies bound to another local model artifact. It no longer silently turns
a zero policy FPR target into 1%; review the supported monitoring range and
explicitly declare a new plan if a different positive target is intended. Existing
plans and checkpoints are not rewritten. See [monitor setup](ANYTIME_MONITORING.md).

Detector abstentions and invalid/non-finite scores no longer become zero-risk
benign results. Score/triage/proof calls fail without issuing a decision or proof.
Provider exception content is redacted from HTTP error responses. Clients should
route unavailable decisions to explicit handling/review, not turn an error into
an allow decision. See [public deployment](PUBLIC_DEPLOYMENT.md).

Direct Python service calls validate thresholds before detector work. Explicit
invalid creation timestamps are rejected instead of being replaced with now.

## Policies and evidence files

Policy loading uses bounded strict JSON and content-based validation caching.
Optional `LURESCOPE_POLICY_SHA256` binds an operator-approved artifact; a changed
file fails before scoring. Without a pin, changed bytes are revalidated. Review
the [policy configuration guide](RISK_CONTROLLED_POLICY.md) before deployment.

Legacy local-evidence readers now reject nonregular/symlink files, oversized reads,
and observed changes during reading. Parent directories must remain trusted.
The new [checkpoint byte verifier](CHECKPOINT_VERIFICATION.md) independently checks
a pinned preflight report's byte bindings without loading a model; it is not an
independent tensor parser or publisher-authentication service.

## Offline verification

```sh
python -m pytest -q
ruff check lurescope tests scripts
node --test tests/browser_engine.test.cjs tests/evidence_explorer.test.cjs
python scripts/check_producer_contract.py
python scripts/verify_mandate_independence.py
python -m build --no-isolation
```

CI also installs the wheel outside the checkout, verifies ten authority profiles,
and runs `scripts/check_installed_model.py --installed-root PATH` in a fresh
interpreter with pickle/joblib/sklearn/NumPy/Torch imports blocked. This verifies
the packaged default model path, not every optional detector or deployment.

Local wheels still named 0.11.0 are test artifacts: do not upload them over an
existing release. Versioning, protected-branch review, live CI, and publishing are
separate release steps. No government certification, procurement approval, model
safety guarantee, or production-readiness claim follows from passing these tests.
# Inbox input consistency (unreleased)

Inbox CLI message files must now be regular non-symlink files. Copy mail exports
into a trusted directory before processing; symbolic-link aliases are rejected.
Count and total-prefix-byte limits are checked before content reads, and each
read must match its preflight device, inode, size, and modification/change times.
Observed mutations fail the batch rather than silently scoring a partial message.
This is not an atomic filesystem snapshot: trust ancestor directories and avoid
concurrent writers. Stable oversized messages still use a bounded size-rejection
prefix, never a successful assessment of the truncated content. Standard input
has a byte bound but no filesystem identity guarantee.

## Email scoring coverage

### Authentication header assertions (unreleased)

Python triage and the local browser preview no longer substring-search joined
`Authentication-Results` headers. That search incorrectly treated `spf=fail`
inside comments or quoted reason/property values as a result, and missed valid
spacing, comments around `=`, and version-1 method syntax. Each header is now
interpreted separately with bounded comment/quote-aware clause splitting. A
later pass assertion cannot erase a failure assertion from another header.

The conservative subset accepts an authentication-service token/quoted value,
implicit or explicit version 1, `none`, method/result keywords, optional method
version 1, one leading reason and property assignments. Comments, folded
whitespace, quoted escapes and quoted local parts are supported. Only literal
`fail` results for `spf`, `dkim` and `dmarc` emit the existing medium-severity
`email_authentication_failed` cue. Other methods/results are not reclassified as
failures or interpreted as proof of success; result registries are not validated.

Malformed or unsupported syntax, unsupported versions and helper work-budget
excesses produce `authentication_results_uninterpreted`, a medium inspection-gap
cue. A partially interpretable header contributes no method-failure assertions,
while independently valid headers can still contribute theirs. Existing whole
email/header safety limits may reject an input earlier. A benign content score
does not erase the cue. No raw header/service identifier enters the new cue or
minimized proof; existing historical proofs are not rescored.

This is **not a full RFC validator, SPF/DKIM/DMARC verifier, or trust configuration**.
There are no DNS queries, signature checks, gateway allowlists or sender-verification
claims. An attacker can forge these headers. Even a correctly parsed pass assertion
never lowers model/context risk. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
defines comments/quoted values separately from result clauses and requires a
trust relationship for a consumer to rely on assertions. That relationship cannot
be established from an uploaded email file or an `authserv-id` string alone.

The helper bounds are 1,024 headers, 16,384 Unicode characters per header,
262,144 total characters and 32 comment levels, additional to existing raw byte
bounds. Python and browser share 43 finite conformance vectors; this does not
prove complete parser equivalence. Unsupported but legitimate formats may add
review workload. Review such cases in a controlled pilot before operational use;
do not present syntax interpretation as an authentication failure finding.

### Body and structural coverage

Stored proofs and inbox manifests now reject a risk tier below their own score
and context claims. At/above threshold or with `executable_attachment`, the tier
must be `high`. Any other evidence code, including an unknown future cue, or a
score at/above `0.6 * threshold` requires at least `review`. Higher tiers are
allowed; this is a lower-bound check, not a reconstruction of a complete triage
decision. The existing 0.6 review-band heuristic is not a calibrated probability
of operational harm. Floating-point equality follows the scorer without rounding.

Previously accepted contradictory artifacts can now fail verification or any of
the six inbox exports, even when correctly signed. Retain the original evidence
and investigate its producer; verification does not silently rewrite, repair or
rescore it. No format version changes, new sender authentication, proof of model
execution, incident confirmation or production-readiness claim is implied.

Python triage now reports incomplete inspection separately from its content label.
Unsupported inline body formats, embedded bodies, undecodable text, parser
defects, repeated singleton headers, and subject-only assessments produce medium
review cues. A benign content label cannot override these cues into a low-risk
decision. Valid declared legacy charsets remain supported; unknown charsets are
not guessed, and undecodable parts are omitted instead of replaced with guessed
characters. A message with neither subject nor readable body still fails without
a decision.

The codes are `uninspected_body_part`, `body_decoding_uncertain`,
`mime_parse_defect`, `ambiguous_email_headers`, `no_readable_body`, and
`html_body_differs`. The last cue reports extracted HTML text that differs from
the plain text selected for scoring after whitespace is collapsed. It does not
assert malicious intent or visual equivalence; ordinary alternative renderings
can legitimately differ. Neither a second model call nor a second content score
is added. Existing
triage evidence fields and minimized proof evidence-code lists carry them, so
API and inbox consumers should route by `risk_tier`, not the content label alone.
The score still concerns only extracted subject/body text, not opaque content.
These conservative cues may increase review volume for ordinary encrypted,
signed, malformed, or subject-only mail; they are not fraud findings. Inventory
their frequency in a controlled pilot before changing operational routing.

Python's default [text content handler](https://docs.python.org/3/library/email.contentmanager.html#email.contentmanager.get_content)
replaces decoding errors unless strict decoding is requested. The
[parser defect mechanism](https://docs.python.org/3/library/email.errors.html)
also records recoverable MIME problems rather than necessarily raising them.
LureScope surfaces these uncertainties but does not audit attachment descendants
or implement a complete mail-client renderer. The browser rejects unsupported
structures, rejects malformed header lines, and adds review cues for subject-only
or repeated-singleton-header input. Historical proofs are not re-scored.

New Python triage and LureProof generation reject subject-plus-readable-body text
over 20,000 characters **before any detector call**. Earlier versions scored only
the prefix; historical proofs with a disclosed `truncated` flag remain readable,
but are not reinterpreted as full-message assessments. Over-limit messages require
manual review rather than being labeled low risk. The original 5 MiB email-byte
limit still applies separately. Attachments and external resources are not scanned.

Body extraction now stops at attachment dispositions, filename-bearing parts
(including inline files), and `message/*` parts. Their children are not decoded
for scoring, link extraction, image cues, or nested attachment-name reporting.
Ordinary nested multipart bodies remain readable. This prevents attached mail
from being mistaken for the outer message, but it can reduce the reported text
and evidence compared with older versions. Inspect attachments separately in a
controlled workflow.

Python MIME tree construction is now limited to **256 message nodes** and
**32 levels**, counting the root as one node at level one. Embedded messages,
attachment subtrees, and delivery-status header blocks count even when their
contents are excluded from scoring. The parser checks the part budget before
creating another node and the depth budget before descending into a child,
using a per-input [message factory](https://docs.python.org/3/library/email.parser.html).
These are application limits, not email-format requirements.

Header parsing also enforces the following budgets:

| Dimension | Limit | What counts |
| --- | --- | --- |
| One header field | 16 KiB | Original name, separator, value, folded lines, and line endings |
| Total headers | 256 KiB | All parsed header fields across the MIME tree |
| Header count | 1,024 | Fields, not physical continuation lines; repeated fields count separately |
| Header nesting | 32 levels | Unquoted/unescaped parentheses in each unfolded header value |

Python applies those budgets to attachment and embedded-message headers as well,
without decoding their bodies for scoring. The nesting check is conservative,
including for unstructured fields: exceeding it does not establish invalid email
syntax or malicious intent. Quoted parentheses and quoted-pairs in strings/comments
do not increase the counter. These checks precede structured header interpretation
through Python's [email policy hooks](https://docs.python.org/3/library/email.policy.html).
Unexpected recursion during structured header fetch also becomes a controlled
`EmailTooComplex` rejection rather than a partial assessment.

Exceeding a structural or header limit raises `EmailTooComplex` (a `ValueError`)
without producing a score or proof. The triage and proof APIs return HTTP 400 with their existing
generic rejection message. Inbox bundles record only the error class and continue
with later messages; CLI triage reports the failure and returns a nonzero status.
Send such messages to a separately controlled review workflow rather than
removing parts to obtain an apparently complete assessment. Legitimate large
digests may also exceed these limits. No HTTP request can raise the limits.

The byte, tree, and header caps do not bound every header/HTML parsing operation,
process memory, or wall-clock time. Run untrusted-mail workflows with process isolation,
external resource limits, and maintained Python dependencies; these checks are
not a parser sandbox or attachment inspection.

Browser preview also rejects over-limit text (its counter uses JavaScript UTF-16
code units). Its deliberately limited MIME profile supports direct plain/HTML
text and one-level mixed/alternative/related multipart with at most 128 parts.
The same header budgets are shared across the root and the MIME parts the browser
visits; attachment descendants are not parsed or counted there. LF and CRLF header
framing are supported; bare CR requires the full local API, which supports it.
Twenty-six synthetic cases check browser/Python acceptance at supported header
boundaries, not general mail-client equivalence.
It rejects nested bodies, unsupported inline types/charsets, duplicate structural
headers, malformed transfer encodings, and missing closing boundaries. Delimiters
are recognized at line boundaries rather than inside arbitrary body text, following
the framing rule in [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046).
Named inline files are excluded from body scoring. Extended MIME filename
parameters require the full API. HTML preview decodes valid numeric character
references and a small semicolon-terminated named set (`amp`, `lt`, `gt`, `quot`,
`apos`, `nbsp`, plus HTML-defined uppercase aliases) exactly once in text and
quoted links. Other named references, ambiguous bare ampersand words, invalid
Unicode references, and legacy control-code mappings require the API. The full
Python parser uses the broader [HTML character-reference rules](https://docs.python.org/3/library/html.html#html.unescape).
Thirty-two synthetic numeric-reference email cases check browser/Python scoring
and link extraction; this is not complete HTML5 parsing or visual-rendering parity.
Use the full local parser for unsupported MIME, and manual review for over-limit
content; neither route supplies a guarantee against fraud. No output is a safety
or compliance certification.

The browser model now ships inside the Python package. CI verifies installed
browser scoring without fetching assets from the checkout. The static Space copy
must match exactly. `python scripts/export_static_model.py` derives both copies
from the SHA-256-pinned, data-only serving artifact without importing pickle,
joblib, or model frameworks. `--check` verifies both outputs without writing.
Export preserves the existing rounded weights, not full-precision Python parity.
Each output replacement is atomic, but the two-file update is not a transaction;
CI rejects mismatched copies. A schema/weight
check prevents malformed model arithmetic; it does not authenticate model origin.

Browser heuristic patterns now follow Unicode word boundaries and decimal-digit
matching instead of JavaScript's ASCII-oriented defaults, with explicit handling
for dotted/dotless I under Python's
[case-insensitive matching rules](https://docs.python.org/3/library/re.html#re.IGNORECASE).
Cross-language tests cover 2,048 synthetic cases against the Python heuristic,
and 261 TF-IDF cases with absolute probability tolerance `1e-5` for rounded
weights. This does not establish universal runtime/Unicode-version parity or
multilingual detection quality. Browser scoring still has a UTF-16 input bound.

The workbench invalidates displayed results when their inputs change. Request
versions suppress delayed responses and file reads from older selections; proof
downloads bind the triaged message, filename, and detector. This is a UI consistency
guarantee, not cancellation of an already-started server request or provider charge.

## Proof producer preflight

New proof creation rejects invalid detector, threshold, privacy profile, nonce,
issuer, salt, or signing-key settings before parsing or scoring the message.
Inbox batches run the same shared-settings check before creating the output
directory. Per-message failures still remain individual case errors; a successful
preflight does not promise all messages will parse, nor does it validate the
deployment policy or guarantee subsequent filesystem writes.

Private signing keys must be unencrypted P-256 PEM bytes, at most 16 KiB. New
caller-supplied salts must contain 16–1,024 bytes. Issuer and nonce retain their
existing length limits but reject controls and lone surrogates. These restrictions
apply to creation, not retroactively to the historical verification contract.

Local email-to-proof generation uses the data-only serving path without importing
pickle, joblib, NumPy, scikit-learn, or Torch. The legacy `sklearn_version` field
now reads installed package metadata; `not-installed` is explicit when absent.
It is not a statement that scikit-learn performed inference. Package dependencies
have not been removed, and trusted model reproduction may still use them. The
isolated installed-wheel smoke test exercises both scoring and proof verification
with those imports blocked; this is not a process sandbox or an authenticity claim.
