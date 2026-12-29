# Check the producer actually installed

**The current public LureBench 0.11.0 lock fails the unreleased v5 gate.**
The paired source checkout also declares 0.11.0, so a version check or a passing
paired-source test cannot establish release readiness.

## Offline diagnostic

```sh
lurescope check-compatibility
```

The JSON profile `lurescope-producer-capabilities-v5` requires all **14** finite
synthetic checks to be `supported` (exit **0**). Any `missing` or `failed` check
means `compatible: false` (exit **1**), even if all 13 v4 checks pass.
Invalid arguments exit **2**. The diagnostic does not install, repair or upgrade
anything. Failures omit exception messages, paths and environment values.

| Capability | Probe |
|---|---|
| `exact-binomial-tails` | Analytic two-trial roots at tiny/subnormal confidences, zero-event bound, direct survival probability |
| `calibration-preflights` | Valid configuration/population/record metadata; reject missing target, repeated IDs/negative-class lineage, development-regression roles and non-approved review declarations |
| `bound-policy-roundtrip` | Produce synthetic v3 evidence and load it with the actual consumer |
| `strict-moderation-results` | Complete 13-category zero/nonzero scores; reject missing, nonfinite, boolean, null and out-of-range scores |
| `repeated-trial-accounting` | Preserve pending/error/abstained slots, answered-only denominators and duplicate-text records; reject missing/duplicate coordinates and altered retained reports |
| `repeated-trial-comparison-v2` | Preserve default v1, opposite per-case changes despite unchanged aggregate accuracy, pending count bounds and exact replay |
| `private-trial-handoff` | Withhold private fixture fields, reject extra labels/duplicate slots, rejoin reordered responses, and check source/receipt binding |
| `operational-trial-groups` | Preserve duplicate-text cases, missing/invalid/unlisted attributes, empty expected groups and pending bounds; reject injected language defaults and altered source/report bytes |
| `operational-trial-group-comparison` | Retain opposite per-case changes despite unchanged group accuracy; distinguish removed wrong answers from correct answers; reject changed ordered partitions/thresholds and altered source/report bytes |
| `reference-label-sensitivity` | Reconcile reviewer pairs, allowed labels, observed and pending-completion count bounds; check exact replay against all six sources |
| `conditional-reference-rates` | Check nested counts, exact error-response and no-decision fractions, and undefined rates when a class is absent |
| `private-label-review` | Export and replay separate eight-file bundles for `sensitivity` and `rates` after relocation |
| `private-trial-review` | Export and replay the distinct nine-file operational-group comparison after relocation, retaining incomplete work and coverage gaps |
| `finite-population-audit` | Check exact without-replacement limits, equality at the cutoff, unresolved reviews, census counts, minimum clean sample and rejection of invalid types |

[Unrouted audit](UNROUTED_AUDIT.md) reporting and verification validate
private inputs locally and run the finite-population probe before passing
any real counts to the producer. The probe does not validate the draw itself.

Both [private review workflows](EXTERNAL_PREDICTIONS.md#private-review-bundles)
retain **unsanitized labeled sources**. The probes require explicit consent,
check private POSIX modes and exact file bytes, and test read-only replay without
the originals. A rehashed manifest cannot excuse a stale report.

There are no detector constructors, provider calls, credential reads, network
requests or retained report files. The v5 profile creates private temporary
synthetic evidence directories and removes them after each probe, including on
failure. Fixed scores are fixtures, not model measurements. It requires a writable
temporary directory. Ordinary Python imports may create bytecode caches;
use Python's `-B` option if bytecode writes are disallowed. The bound-policy probe
may populate a small in-process parser cache. No production messages are used.

These probes assess the **imported implementation**. They do not authenticate its
origin, prove all schema/numerical behavior, audit every dependency, check runtime
configuration, establish fraud-detection quality, or certify an installation.
An adversarial dependency could imitate the probes. Preserve normal supply-chain
verification, testing and operator approval; this is an additional compatibility
gate, not their replacement. Moderation remains a content-safety proxy, not a
calibrated fraud classifier.

The two operational group probes use five synthetic records and two trials.
They check hand-derived counts, source bindings and read-only replay, not every
selector, population, task, bound or report size. Browser validation is separate:
passing this command does not validate arbitrary evidence or establish that the
browser supports every producer schema.

[NIST's MEASURE guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
motivates context-specific evaluation and attention to subgroup failures. These
finite implementation checks support reproducible tooling, not NIST conformance,
representativeness, fairness, agency approval or successful real-world evaluation.

## Avoid an adjacent checkout masking a release gap

For a matching version string but uncertain wheel identity, run the
[offline pair rehearsal](CANDIDATE_PAIR.md). A supported candidate probe
does not override an installed-file difference or a different lock digest.

For local review only, from LureScope with a reviewed sibling LureBench checkout:

```sh
PYTHONPATH=../lurebench .venv/bin/python -m lurescope.compatibility
```

This deliberately tests the paired sources, **not** the locked dependency.
CI and the low-privilege release build run:

```sh
uv sync --locked --extra dev
env -u PYTHONPATH uv run --frozen python -I -m lurescope.compatibility
```

The lock selects the public dependency. Isolated mode ignores `PYTHONPATH` and
the current directory; the installed project entry remains available through its
editable installation. All artifact upload, attestation, PyPI and container jobs
depend on this gate succeeding. There is no `continue-on-error`, synthetic success
or auto-upgrade. The existing copied-artifact producer-contract check remains
separate: it checks pinned bytes, not installed runtime capabilities.

Consumer unit tests use independent wire-format fixtures where possible.
Paired producer integration tests retain their explicit skips when the newer API
is absent; those skips are not evidence of support. Small-confidence policy
validation also rejects the known unsafe older bound backend at runtime, rather
than relying solely on a test or release gate.

## Pilot preflight (opt-in, unreleased)

Before collecting [pilot attempts](PILOT_ATTEMPT.md), run
`lurescope check-compatibility --pilot` to test whether the imported LureBench
can account for planned attempts, add late returns and compare two studies.
The `lurescope-pilot-capabilities-v1` profile runs only `pilot-replication`,
`pilot-addendum` and `pilot-comparison`, in that order. Omit `--pilot` to run
the unchanged v5 gate.

From LureScope with its locked environment already installed, run **one
block at a time**. Keep the exit code with its report. A shell normally
returns only the last command's status.

**Locked:** expect three missing checks (exit 1) with public 0.11.0.

```sh
env -u PYTHONPATH .venv/bin/python -B -I -m lurescope.compatibility --pilot
```

**Paired:** expect three supported checks (exit 0) with the reviewed sibling.

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m lurescope.compatibility --pilot
```

**Handoff template.** Record observed results, not the expectations above.
If the import origin was not checked independently, mark it unverified.
Never paste local paths, environment variables or private records.

```text
Pilot v1, locked: origin verified/unverified | exit __ | __/3 supported | missing/failed: __
Pilot v1, paired: origin verified/unverified | exit __ | __/3 supported | missing/failed: __
Release v5, locked: not tested unless run separately
```

`supported` means the capability passed these finite probes. All three must
pass for `compatible: true` (exit **0**). If the check exits **1**, look for:

- `missing`: the producer module could not be imported or a required
  callable is unavailable. Check the producer import and its dependencies.
- `failed`: inspect the named capability for malformed results or unsafe behavior.

Invalid arguments, including repeated or abbreviated `--pilot`, exit **2**.

The probes use synthetic data in memory, including an unsuccessful attempt.
Apart from Python imports, they use no files, bundles, network, models, providers
or credentials. They do not verify CLI I/O or provenance, certify an installation
or establish release readiness. A paired pass clears neither a locked failure
nor the separate v5 gate.

## Coordinated release procedure (not performed)

1. Review both diffs and independently reproduce producer tests, numerical
   references, and installed wheel/source checks. Resolve dependency findings or
   record explicit, bounded risk decisions; do not equate this probe with an audit.
2. Assign a **new LureBench version**, update metadata, and use the protected,
   approved release process. Do not overwrite public 0.11.0 or use an imaginary
   future version/Git reference as a dependency.
3. In a separate reviewed LureScope change, pin that actual public release and
   regenerate `uv.lock`. Keep an exact producer pin. Assign a new consumer version.
4. Run clean locked Python 3.11–3.13 CI without adjacent source; require this
   capability gate, the paired contract tests without capability-related skips,
   dependency reports, complete test suites, and wheel/source/installed checks.
5. Obtain release approval and publish the consumer. Verify the public wheel and
   container afterwards; change deployment digests only in an approved rollout.

None of those publication or deployment steps has been performed by this local
milestone. For an agency evaluation, keep the initial workflow offline,
non-enforcing and human-reviewed as described in [AGENCY_EVALUATION.md](AGENCY_EVALUATION.md).
