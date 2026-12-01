# Security Policy

LureScope serves a fraud-detection model over HTTP and demonstrates evasion
against it. It is defensive research tooling, and it is also a web service, so
this policy covers both conventional vulnerabilities and the dual-use questions
specific to the project.

## Reporting a vulnerability

Use GitHub's [private vulnerability reporting form][report] whenever possible.
Reports submitted there are visible only to the reporter and repository
maintainers. If GitHub reporting is unavailable, email **immu4989@gmail.com**.
Please do not open a public issue for anything that could be exploited before a
fix ships.

[report]: https://github.com/immu4989/lurescope/security/advisories/new

Include what you have: affected version or commit, reproduction steps, and the
impact you see. A rough report sent promptly is more useful than a polished one
sent late.

Expect an acknowledgement within **5 working days** and an assessment within
**15 working days**. This is a single-maintainer research project, not a vendor
with an on-call rotation, so those are honest targets rather than an SLA. You
will get credit in the changelog for anything you report unless you ask
otherwise.

## What is in scope

- Anything reachable through the API: injection, path traversal, SSRF via the
  configurable provider engine, or code execution through request payloads.
- Denial of service that a single unauthenticated request can trigger, beyond the
  documented input size limit.
- Leakage of provider API keys through responses, logs, or error messages. The
  service accepts an `engine` and `model` per request and reads keys from the
  environment, so key handling is a real surface.
- Scored text reaching a network endpoint the operator did not configure.
- Anything in the browser demo that lets one visitor affect another, or that
  sends page content off the page. The Hugging Face Space is a static build and
  is meant to run entirely client-side.
- LureProof signature bypasses, DSSE type-confusion issues, acceptance of an
  internally contradictory statement, accidental inclusion of message content,
  private-key permission failures, or proof-verification denial of service.
- SCuBA bridge acceptance of a contradictory or unsupported report, cross-artifact
  rebinding, DSSE bypass, or leakage of tenant identity, raw provider settings,
  requirements, details, comments, or remediation annotations into minimized output.
- Independent LurePermit, LureRange, runtime, LureInvariant, LureRevoke, or
  LureIdentity verification accepting contradictory inputs, alternate authority
  paths, altered byte bindings, forged or wrong-key DSSE, replayed registry
  state, incomplete topology/probe coverage, weakened deployment policy, stale
  evidence, or privacy-boundary violations.
- LureIdentity telemetry verification accepting a log body, raw identity,
  unknown attribute, receiver/node mismatch, reused trace context, access-time
  rebinding, noncanonical projection, or a deployment gate whose telemetry run
  differs from its signed evidence run.
- LureIdentity campaign verification accepting omitted cuts, non-exhaustive
  collateral controls, partial deauthorization, a changed probe phase or order,
  a mismatched plan, or a deployment gate not bound to the compiler proof.
- LureArtifact verification accepting omitted active workloads, undeclared
  nodes, changed SPIFFE IDs, model/image/policy/AI-BOM/provenance substitution,
  unsafe serialization, embedded or remote model code, unapproved builders,
  contradictory findings, cross-campaign rebinding, or a deployment gate not
  bound to the exact artifact verification.
- LureRecall verification accepting a cycle, orphan, missing root, unbound
  advisory, non-actionable or ambiguous VEX state, omitted transitive impact,
  incomplete replacement/probe matrix, post-deadline compromised allow, wrong
  recovered set, collateral block, altered metric/finding/verdict, cross-source
  substitution, noncanonical JSON, or overwrite while still reporting pass.
- LureAttest verification accepting missing, extra, or symlinked evidence;
  duplicate, unknown, or wrong-curve keys; a bad DSSE signature; type-confused
  or reparsed payload; statement, subject, builder, build-type, source, or
  parameter drift; signer–builder substitution; ambiguous source dependency;
  tampered embedded evidence; stale verification time; unsafe permissions; or
  overwrite.
- LureBOM verification accepting changed or noncanonical source bytes,
  duplicate JSON keys, unsupported SPDX/CycloneDX versions, ambiguous hashes,
  inferred component identity, an unmapped or missing component,
  class/digest/PURL substitution, unknown/self/duplicate or one-sided
  dependency, hidden projection loss, a producer result that cannot be
  independently reproduced, tampered embedded BOM bytes, stale verification
  time, oversized evidence, or overwrite while still reporting pass.
- LureChannel verification accepting changed or noncanonical source bytes,
  contradictory run lifetimes, same-domain tests, untested denied channels,
  an unauthorized, residual, late, duplicate, or unexpected-path sighting while
  reporting pass, incomplete sensor windows or failed positive controls as
  evidence of isolation, altered metrics or verdict, producer/source
  substitution, tampered embedded bytes, oversized evidence, unsafe paths, or
  overwrite.
- Runtime or identity evidence accepting an ambiguous, oversized, Unicode, or
  percent-encoded SPIFFE ID, forbidden authority component, empty/relative path
  segment, or root identity in a workload field.

## What is not a vulnerability

- **That the attacks work.** `homoglyph`, `leet`, `zero-width`, `whitespace`, and
  the LLM rewrites are supposed to evade detectors. `/attack` exists to measure
  that. A new evasion technique is a welcome *contribution*, not a report.
- **That the `normalize` defense does not stop everything.** It reverses
  typographic obfuscation and deliberately does not touch word-splitting or
  semantic paraphrase, because neither can be undone without corrupting
  legitimate text. This is documented behaviour.
- **That a detector scores badly**, or that a gated detector returns `400`
  without its key. Both are intended.

## Deployment notes

[Generated synthetic intake tests](docs/GENERATED_INPUT_TESTS.md) supplement the
fixed regressions. HTML extraction is not browser-equivalent rendering or a
malware sandbox; malformed headers may reject without any risk decision. No
attachment opening, link fetching or real private mail is part of these tests.
[Cumulative HTML budgets](docs/HTML_PARSING_LIMITS.md) reject oversized extraction
work across body parts without a partial score; they are not memory/CPU quotas.

Use the [dependency advisory check](docs/DEPENDENCY_AUDIT.md) to retain auditable
lockfile-based findings. A failed or incomplete audit is not a security pass;
unpatched optional dependencies remain visible rather than silently waived.

The unreleased source branch requires Python 3.11+; Python 3.10 reached upstream
[end of life](https://devguide.python.org/versions/) in October 2026. CI tests
3.11, 3.12, and 3.13. The project uv lock uses certifi 2026.10.23 with a
>=2026.10.19 floor following the
[maintainer trust-store advisory](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2).
Isolated builds require setuptools >=84.1.0 following its
[legacy installer advisory](https://github.com/advisories/GHSA-xmj3-9gf7-h52w).
These changes do not patch an existing virtual environment, container, static
Space build, or published wheel. Recreate the environment with a supported
interpreter and `uv sync --locked --extra dev`, and rebuild deployed images.
uv-only constraints do not constrain independently resolved pip installations.
The companion project's [dependency review](https://github.com/immu4989/lurebench/blob/feat/lurepermit-lurerange/docs/DEPENDENCY_SECURITY.md)
documents separate optional-model risks, including unresolved Accelerate loading.
This is not a claim that all GitHub alerts or deployment dependencies are resolved.

The service is local-first. `LURESCOPE_PUBLIC_MODE=true` adds fail-closed bearer
authentication and should remain enabled for network deployments. Source builds
also reject unconfigured HTTP Host headers, validate unsafe browser origins, and
mark API responses `no-store`; exact deployment hosts must be registered explicitly.
These checks are not client authentication or a CORS policy. See
[hostname migration](docs/HARDENING_MIGRATION.md#http-hostname-and-browser-origin-migration).

Public mode also provides per-credential process-local rate limiting, detector/attack and
provider/model allowlists, and a provider-call circuit breaker. It refuses to
start protected requests without a salted, memory-hard API-key verifier and exposes its
non-secret posture at `GET /security`. See
[public deployment guardrails](docs/PUBLIC_DEPLOYMENT.md).

The source branch rejects ambiguous credential headers, bounds key/verifier
inputs, and limits concurrent scrypt checks to two per process. Saturated checks
return retryable `503`, not an authentication result. This guard does not provide
an unauthenticated rate limit or guarantee availability under attack; apply
gateway admission controls before routing traffic to the application.

HTTP middleware additionally bounds admitted requests (16 per instance by
default) and total body-read time (30 seconds), before route authentication or
provider work. Saturation and upload timeout are fixed `503`/`408` errors, not
risk decisions. Capacity is held through the downstream ASGI response and
released on cancellation/failure. These limits do not bound server connections,
all process memory, or work surviving cancellation; see [HTTP admission](docs/PUBLIC_DEPLOYMENT.md#http-admission-and-upload-deadline).

These controls do not replace an HTTPS gateway, a shared limiter for multiple
workers, an identity provider, a pre-parse request-byte limit, or provider-side
billing caps. Treat every scored message as sensitive: `/score` and `/attack`
echo the submitted text to the authenticated caller, and enabled LLM-backed
operations send it to the explicitly configured provider.

The container runs as a normal user and needs no privileged capabilities.

Repository-wide CODEOWNERS coverage is included, but it has no enforcement
effect by itself. Enable branch or ruleset protection that requires code-owner
review, and protect `.github/workflows/`, local actions, trust material, and
deployment-gate policy from unilateral changes. Pin external actions and this
repository's deployment-gate action to reviewed full commit SHAs.
Release builds are deliberately separated from the job that receives OIDC
attestation and GitHub Release write authority, reducing the privilege available
to package build backends.

`POST /proof/email` deliberately creates unsigned statements only and never
loads or accepts a private key. Sign reviewed evidence offline or through your
access-controlled KMS/HSM workflow. `lurescope keygen` is a local development
helper, not a PKI: protect the private PEM, distribute the public key through a
trusted channel, and rotate it according to your organization's policy.

SCuBA-derived output excludes direct tenant identifiers and raw settings, but it
still reveals security posture and carries a source-report digest that can correlate
copies of the same report. The bridge therefore marks the bundle as not shareable by
default, creates private files, and should run only inside the system authorized to
hold the source report. A SHA-256-bound unsigned statement proves self-consistency,
not authorship; require a trusted DSSE signature when provenance must be authenticated.

LureChannel is intended only for authorized, operator-controlled environments.
Canaries must be non-sensitive and non-executable; never use credentials,
customer data, real prompts, personal data, or exploit payloads. Do not probe a
third-party service without authorization. Its self-contained reports can
expose internal run, tenant, isolation-domain, channel, and sensor identifiers
and should remain private. A `complete` sensor window is an operator assertion,
not infrastructure discovery, and a passing declared matrix does not prove that
unknown or uninstrumented communication paths are absent.

## Acceptable use

This project is licensed under Apache-2.0, which does not restrict use. That is a
licensing fact, not an endorsement. The intended uses are scoring your own
messages, stress-testing your own detectors, and researching detection and
defense.

The service does not generate deliverable lures, personalize to real targets, or
embed working links or payment rails. Using it to build or refine fraud against
real people is outside the intent of the project and is a Code of Conduct
violation if it involves this community.

## Supported versions

The `main` branch is supported. Fixes ship in the next release rather than as
backports to older tags.
