# One-command operational pilot

The operational pilot is an installable, offline proof that LureScope can carry
one reviewed synthetic cohort through ingestion, deduplication, fixed-vocabulary
adjudication, a pre-registered statistical gate, signed LureEval evidence, NIST
OSCAL observations, and three SIEM formats.

It is a workflow conformance exercise—not a detector benchmark, agency
authorization package, compliance result, or deployment recommendation.

For mission-scoped studies beyond the synthetic kit, use the
[agency evaluation path and evidence gates](AGENCY_EVALUATION.md).

## Run and reverify

The install example below selects the published package. The stricter admission
and reconstruction checks described later are **unreleased source-branch work**;
they do not become available in that release until explicitly published.

```bash
python -m pip install "lurescope==0.11.0"
lurescope pilot run --out ./lurescope-operational-pilot
lurescope pilot verify ./lurescope-operational-pilot
```

The run accepts no mailbox path, API key, provider credential, or destination
URL. It uses six byte-locked synthetic `.eml` files packaged in the wheel, removes
one exact duplicate, applies reviewed synthetic labels to five unique cases, and
requires all ten pre-registered Pilot Gate checks to pass.

Creation is atomic: work happens in a new private sibling directory, every
binding is reverified, and only then is the directory renamed to the requested
path. Existing outputs are never overwritten. On POSIX systems the directory is
mode `0700` and every artifact is mode `0600`. The source verifier requires
single-link regular files: use separate copies, not hard links. It checks
the inventory before reading artifact contents and again before returning.

## Rehearse a five-slot study (unreleased)

**Which slots need a report, and which need only a time?**
From the LureScope checkout, use a provisioned development environment and a
reviewed sibling LureBench checkout with `pilot-replication` and private
follow-up support:

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m scripts.run_replication_demo
```

The rehearsal accepts no inputs and sends nothing. It creates two separate
synthetic pilot bundles in temporary private storage, records four
[attempts](PILOT_ATTEMPT.md) against a five-slot plan and cleans up. A setup
failure and a stopped run are simulated; the fifth slot stays empty. The
120-second duration is an example at the deadline, not a measured runtime.

The demo uses `--followup-out` to save a coordinator-only file (single-link
`0600` in a trusted `0700` temporary directory). It checks the exact contents,
then replays the reports in reverse order with `--verify` and `--verify-followup`.
Only synthetic counts and check results appear on stdout, never slot lists,
paths or digests. No one is contacted.

| Question | Expected answer |
|---|---|
| How many reports came back? | 4 of 5; not 4 successful runs |
| What does the demo check privately? | `missing_slots`: `[5]`; `untimed_verified_slots`: `[2]`. The setup failure and stop belong on neither list. |
| How many verifications are possible? | 2–3 of 5; only the missing slot could add one |
| How many could have met the deadline? | 1–3 of 5; one verified run lacks a time and one slot is missing |
| What does replay catch? | Both files match byte-for-byte after reordering. A duplicate is rejected. Omitting the setup failure fails each check separately. |

These are bounds on the planned slots, not confidence intervals or a study
of five independent teams. Matching bytes and private permissions do not
prove who ran the pilot, whether the times are accurate or whether all
returns were supplied initially. The displayed counts are a teaching example,
not a replayable submission. For retained evidence and path requirements,
see the [attempt guide](PILOT_ATTEMPT.md#who-needs-follow-up).

This command selects paired source. To check the accounting APIs without
creating files, run the [pilot preflight](PRODUCER_COMPATIBILITY.md#pilot-preflight-opt-in-unreleased)
first. The demo exits **2** without results if
the follow-up API is missing, even if summary-only reporting is available.
Run the separate [locked check](PRODUCER_COMPATIBILITY.md) before relying on
a published dependency. Its v5 checks do not cover `pilot-replication`.

### What if evidence arrives later?

From the same checkout with addendum support, run:

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m scripts.run_replication_demo --addendum
```

The original report stays at 4 of 5 returns, **2–3 verified** and **1–3
within target**. The fifth slot now reports a run failure. A recovered
duration for the second verified bundle, 121 seconds, misses the 120-second
target. The new evidence narrows the ranges to **2 verified and 1 within
target** out of five. This is a change in what we know about the original
attempts, not a drop in performance or permission to retry. Use the
[retained-evidence example](PILOT_ATTEMPT.md#add-a-late-report) to reproduce
the checks with separate files.

## Evidence produced

| Artifact | Purpose | Important boundary |
|---|---|---|
| `pilot-plan.json` / `pilot-gate.json` | Pre-run criteria and exact statistical decision | A pass applies only to the synthetic cohort |
| `lureeval.dsse.json` / `lureeval-public.pem` | Signed, aggregate LureEval receipt | Ephemeral key authenticates this run, not an organization |
| `oscal-assessment-plan.json` | OSCAL 1.2.2 plan for CA-7, SI-4, and SI-8 evidence collection | Mapping is not a control assessment |
| `oscal-assessment-results.json` | Aggregate observations bound to the exact Pilot Gate | Contains no OSCAL findings and grants no ATO |
| `siem-splunk-hec.jsonl` | Local Splunk HEC-shaped events | File only; nothing is transmitted |
| `siem-sentinel.json` | Local Microsoft Sentinel-shaped records | File only; nothing is transmitted |
| `siem-ocsf-1.8.json` | Reviewed OCSF 1.8 Detection Findings | Contains opaque synthetic case IDs |
| `operational-pilot-receipt.json` | Digests, byte counts, statuses, privacy boundary, and limitations | Local integrity index, not a third-party attestation |

One Pilot Gate is created and then consumed read-only. Both the signed LureEval
receipt and OSCAL Assessment Results bind the SHA-256 digest of those exact gate
bytes. Reverification checks the plan, minimized manifest, append-only labels,
gate semantics, every fixed artifact digest, every LureProof, the LureEval
signature, OSCAL cross-bindings, SIEM renderings, permissions, fixture privacy
scan, and absence of persisted private-key material.

### Reconstruct the claim, not just its file hash

The strengthened source verifier reconstructs the entire supported OSCAL result
from the current gate and registered assurance profile. Missing observations,
changed statuses, duplicate properties, changed control selections, or removed
limitations are rejected even if someone updates the unsigned integrity index
to match the edited file. This checks the project's exact supported profile,
not arbitrary OSCAL authoring or control satisfaction.

After signature verification, it also reconstructs the complete LureEval
statement: cohort/source commitments, control, protocol, metrics, slices, privacy,
and limitations must describe this pilot. A valid receipt/public-key pair copied
from another run is not sufficient. `build_lureeval_statement(...,
refresh_gate=False)` supports unsigned, read-only reconstruction without creating
a receipt file; the normal publication API still signs/writes when requested.

The verifier matches the exact synthetic system reference and pilot criteria,
the summary's salted privacy profile, the ordered fixture commitments and
label reasons, and the rendered report and gate. It checks offset-bearing
timestamps in workflow order: run start, fixture proofs, label events, final
Shadow report, gate, signed evidence, then receipt. Equal instants are allowed.
These are internal ordering checks, **not trusted time**. Existing
receipt IDs/timestamps and syntactically valid historical producer-version
declarations are retained during reconstruction; version strings do not prove
which executable ran. Same-format historical evidence is accepted only if its
substantive fields still reconstruct.

The bundle remains an unsigned local index with a bundled ephemeral trust key.
An adversary who replaces an entire self-consistent bundle can replace that key.
These checks do not establish issuer identity, prove execution, authenticate
real-world labels, or replace out-of-band trust roots. Keep source bundles
quiescent in trusted directories; no atomic multi-file snapshot is claimed.

## Why the key is ephemeral

The synthetic workflow needs to prove that signing and trusted-key verification
work without asking a first-time user to manage secrets. The private P-256 key is
held in process memory and never written; only its public key is stored. This
shows byte-level authentication within the exercise. It does not establish an
agency, company, or person as the issuer.

For real evidence, use an organization-managed signing key, establish key
identity out of band, and follow the [LureEval operator guide](LUREEVAL.md).

## Move from synthetic proof to a real pilot

Do not reuse the synthetic thresholds or auto-apply its labels. For an authorized
real-world pilot:

1. obtain approval for a bounded mailbox export and retention plan;
2. pre-register organization-specific sampling, minimum class counts, error
   bounds, uncertainty, workload, and labeling protocol;
3. run `lurescope shadow run` over the approved export with no enforcement;
4. have qualified reviewers label every case using the fixed vocabulary;
5. evaluate the registered Pilot Gate and investigate any failure or insufficient
   evidence result;
6. create a receipt with an organization-managed signing key;
7. export OSCAL or SIEM files only to approved systems through existing operator
   controls; and
8. repeat on later cohorts to measure drift before making procurement or policy
   claims.

See [Federal Email Assurance](FEDERAL_EMAIL_ASSURANCE.md),
[Shadow Inbox](SHADOW_INBOX.md), and [Pilot Gate](PILOT_GATE.md) for the full
operational boundaries.
