# Check the producer actually installed

Unreleased local capability profile v3. A passing source test suite
does not mean the public dependency selected by `uv.lock` contains the same code.
The current source branches add behavior that the locked public LureBench 0.11.0
does not contain. Both still declare 0.11.0; version labels alone cannot resolve it.
**This source branch is not ready to publish with the current dependency lock.**

## Offline diagnostic

```sh
lurescope check-compatibility
```

This prints JSON and exits **0** only if all nine finite synthetic probes pass,
otherwise **1**. Invalid CLI arguments exit **2**. Each capability is `supported`,
`missing`, or `failed`; failures never echo exception messages, file paths, or
environment values. The check does not install, repair, or upgrade anything.

| Capability | Probe |
|---|---|
| Exact binomial tails | Analytic two-trial roots at tiny/subnormal confidences, zero-event bound, direct survival probability |
| Calibration preflights | Valid configuration/population/record metadata; reject missing target, repeated IDs/negative-class lineage, development-regression roles and non-approved review declarations |
| Bound-policy round trip | Produce synthetic v3 evidence and load it with the actual consumer |
| Strict moderation results | Complete 13-category zero/nonzero scores; reject missing, nonfinite, boolean, null and out-of-range scores |
| Repeated-trial accounting | Preserve pending/error/abstained slots, answered-only denominators and duplicate-text records; reject missing/duplicate coordinates and altered retained reports |
| Repeated-trial comparison v2 | Preserve default v1, opposite per-case changes despite unchanged aggregate accuracy, pending count bounds and exact replay |
| Private trial handoff | Withhold private fixture fields, reject extra labels/duplicate slots, rejoin reordered responses, and check source/receipt binding |
| Operational trial groups | Preserve duplicate-text cases, missing/invalid/unlisted attributes, empty expected groups and pending bounds; reject injected language defaults and altered source/report bytes |
| Operational group comparison | Retain opposite per-case changes despite unchanged group accuracy; distinguish removed wrong answers from correct answers; reject changed ordered partitions/thresholds and altered source/report bytes |

There are no detector constructors, provider calls, credential reads, network
requests or retained report files. The v3 profile creates private temporary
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

The group probes use five synthetic records, two trials and hand-derived counts.
They check read-only replay and each source binding, but do not exhaustively test
all grouping selectors, populations, tasks, bounds or maximum-size reports. The
browser has a separate validation/test suite; passing this command does not
validate arbitrary uploaded evidence or imply browser/producer schema equivalence.
The diagnostic profile identifier changes from v2 to v3; evidence schemas and
CLI exit codes remain unchanged. Scripts reading the old profile must review this
expanded requirement rather than treating seven passing checks as sufficient.

[NIST's MEASURE guidance](https://airc.nist.gov/airmf-resources/playbook/measure/)
motivates context-specific evaluation and attention to subgroup failures. These
finite implementation checks support reproducible tooling, not NIST conformance,
representativeness, fairness, agency approval or successful real-world evaluation.

## Avoid an adjacent checkout masking a release gap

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

With today's lock this gate is **expected to fail**. Consumer unit tests now use
independent wire-format fixtures where producer construction was unnecessary.
Paired producer integration tests retain their explicit skips when the newer API
is absent; those skips are not evidence of support. Small-confidence policy
validation also rejects the known unsafe older bound backend at runtime, rather
than relying solely on a test or release gate.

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
