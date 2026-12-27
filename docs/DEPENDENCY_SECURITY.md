# Dependency security review

## Optional rendering and retained alerts — 25 December 2026

Use the core API, JSON/Markdown scorecards or the offline
[HTML scorecard report](SCORECARD_REPORT.md) when PNG output is unnecessary.
The HTML report does not import Pillow or Matplotlib. This is an alternative,
not a patch. Keep `viz` in a separate environment for PNG output. A previously
installed package may remain present; check the actual environment separately.
For a proposed lock, [compare core and visualization profiles](DEPENDENCY_AUDIT.md#compare-core-and-optional-dependency-profiles-offline)
without installing either one.

The [ImageMath advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9)
includes the locked **Pillow 13.0.0** and lists no patched version. The
13.0.0 floor addressed earlier findings; it is not a fix for this one.
Both synthetic PNG renderers passed with `PIL.ImageMath` unavailable as well as
with the default imports on Python 3.12, Matplotlib 3.11.1 and Pillow 13.0.0.
This tests two rendering paths, not all third-party operations or future inputs.

An authorized read-only snapshot contained 45 open default-branch alerts.
Against this local lock 44 were outside their reported ranges, including all
six critical alerts. Only the ImageMath finding matched. No alert was dismissed.
Private snapshots and reports are excluded from the repository.

| Local selection, macOS ARM, Python 3.12 | Selected packages | Matches in supplied snapshot |
|---|---:|---|
| Core API | 28 | None |
| `dev` | 44 | None |
| `viz` | 38 | Pillow |
| `dev,viz` | 53 | Pillow |

The separate all-extras runtime audit checked 53 selected packages and returned
one finding (Pillow); the one-package build inventory returned none. Both
retained reports replayed against the checkout. These checks do not establish
coverage of other platforms, installed-environment safety or release readiness.

In a separate temporary environment the built wheel plus `dev,viz` matched all
54 observed names and versions, **including the affected Pillow version**.
Comparing that same [installation evidence](DEPENDENCY_AUDIT.md#compare-a-retained-installation-offline)
against the core API profile reported 25 unexpected packages and still counted
the installed Pillow finding. The core profile alone would not report it.
This is why the installation check reports both drift and observed alerts.
Use the separate [producer gate](PRODUCER_COMPATIBILITY.md) as well: a matching
LureBench version number is not proof of matching producer behavior.

## Companion Accelerate review — 12 December 2026

The optional LureBench model stack's Accelerate risk remains separate from
LureScope's default API dependency graph. The
[upstream maintainer](https://github.com/huggingface/accelerate/issues/4525)
declined a fix for the documented checkpoint load-time risk and intends to seek
CVE withdrawal. That is not proof of withdrawal or remediation. The
[advisory](https://github.com/advisories/GHSA-4j2p-28q2-5m79) still lists no patched
version; static inspection of the
[1.16.0 tagged loader](https://github.com/huggingface/accelerate/blob/v1.16.0/src/accelerate/utils/modeling.py#L1748-L1756)
still shows the unchecked index-to-shard path join at that location. This does
not establish runtime reachability through every adapter or deployment.

The offline alert comparator's `outside_reported_range` and
`no_reported_range_matches` (CLI exit 0) describe only supplied range membership,
not a security approval. Regression fixtures retain the lack of a reported fix
even when a synthetic lock selects a version above the advisory cutoff. No
dependency version, advisory state, model-loading authorization or deployed
environment changed during this review. Keep the service's explicit operator
opt-in and immutable model-revision gate; no model weights were downloaded or
executed. The alert counts below remain dated historical snapshots.

## Mandatory installer-policy checks

CI and the low-privilege release build now require the explicit pip-policy tests
before packaging. The isolated tool environment pins pip 26.3, pytest 9.1.1 and
packaging 26.3. Tool setup may download packages; the resolver tests themselves
use only synthetic local wheels with offline dry runs. Local runs remain opt-in
through `LURE_PIP_PYTHON`. This does not make the constraints automatic for users,
prove actual third-party runtime compatibility, or authorize a release.

## Retained alert review — 1 December 2026

A fresh, paginated, read-only GitHub lookup returned 19 open LureBench alerts and
44 open LureScope alerts. Exact replay against the current local locks found
18 Bench rows and all 44 Scope rows outside their supplied affected ranges.
Accelerate 1.14.0 still matched GHSA-4j2p-28q2-5m79; the
[upstream advisory](https://github.com/advisories/GHSA-4j2p-28q2-5m79)
still listed no patched release. It remains unresolved.

These are comparisons with the proposed branch, not closure of default-branch
alerts, a fresh complete vulnerability audit, or proof of runtime reachability.
No alert was dismissed and no dependency version was changed. Private retained
snapshots and replay reports are under
`/private/tmp/lure-dependency-review.Ow1DTS`, not committed to either repository.

## Explicit pip security constraints — 1 December 2026

The unreleased source branch includes `lurescope/security-constraints.txt` in
its source archive and wheel. It mirrors this project's reviewed uv security
floors without adding those packages as mandatory runtime dependencies. Ordinary
pip does **not** discover or enforce this file automatically; pass it explicitly
when resolving a reviewed checkout, wheel or selected extras:

```sh
python -m pip install --constraint ./lurescope/security-constraints.txt "."
```

Run from this reviewed checkout in a fresh approved environment. The example
may download dependencies; no dependencies are downloaded by the constraints
file itself. Constraints restrict selected versions, not what packages are
installed. They do not force an existing environment to upgrade, provide a full
lock or establish that every dependency is vulnerability-free. Never use
`--no-deps` as a substitute for resolution and verification.

These are installation constraints, **not isolated build constraints**. In
particular, the optional setuptools floor does not by itself secure a build
environment. Use the hash-pinned build procedure in
[BUILD_ENVIRONMENT.md](BUILD_ENVIRONMENT.md); see
[pip's constraints and build-constraints documentation](https://pip.pypa.io/en/stable/user_guide/#constraints-files).
They do not resolve the companion optional Accelerate advisory or close GitHub
alerts. Audit the resulting environment and its selected extras separately.

Tests require exact agreement with uv floors and the reviewed universal lock.
An opt-in offline check (`LURE_PIP_PYTHON=/absolute/approved/python`) exercises
real pip resolution with synthetic wheels: old direct/transitive pins reject,
floor versions resolve, and unrequested packages are not installed. Every run
uses `--dry-run --no-index --ignore-installed`; no fixture wheel is installed.
These tests do not certify compatibility of actual third-party packages.

This describes the unreleased source branch, not published PyPI 0.11.0 or an
updated deployment. A compatible lock is not a vulnerability-free certification
or proof of runtime reachability.

## Optional visualization stack — 4 November 2026

The approved read-only GitHub lookup returned 42 open default-branch alerts:
41 for Pillow (5 critical, 23 high, 13 medium) and one for certifi. All 41 Pillow
entries identify 13.0.0 as the first patched version. The branch previously
locked Pillow 12.3.0, through `lurescope[viz]` → Matplotlib → Pillow. The default
API dependency graph does not include that extra; the reviewed API environment
contained neither Pillow nor Matplotlib. This limited graph/installation check
does not prove that every deployment or custom environment excludes them.

The lock now selects **Pillow 13.0.0**, with other package versions unchanged.
The `viz` extra directly requires `pillow>=13.0.0`, so the floor is emitted into
wheel metadata for pip users as well as enforced by uv resolution. The default
API still does not acquire an imaging dependency. Python 3.11+ was already the
branch minimum and is compatible with Pillow's removal of Python 3.10 support.

Upstream's [13.0.0 release notes](https://pillow.readthedocs.io/en/stable/releasenotes/13.0.0.html)
describe the security fixes and incompatible API changes. The maintainer's
[FlashPix advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-5x8w-8jj5-q52h)
identifies a critical decoder issue fixed in that release. We did not execute
exploit samples or independently verify all upstream patches. The scorecard
renderers create charts from numeric aggregates, not user-uploaded image files;
this observation is not grounds to dismiss alerts or skip the patched version.

Both PNG renderers are tested with actual Matplotlib/Pillow on Python 3.11–3.13,
using synthetic aggregates and no model/provider calls. Checks cover PNG decoding,
nonempty image content, unchanged input data, closed figures, and missing rates
remaining masked rather than becoming zero. This is compatibility evidence for
the locked versions, not all possible future versions permitted by the extra.
The normal API suite remains usable without visualization dependencies.

## Updating an environment

Pulling source or a lockfile does not update an existing installation. From a
reviewed checkout, use `uv sync --locked --extra viz` (add `--extra dev` to test).
For pip, install the `viz` extra of a wheel built from this branch, or explicitly
upgrade Pillow to 13.0.0+ in an independently managed visualization environment
and verify its compatibility. Installing published `lurescope[viz]==0.11.0` does
not acquire this source-branch requirement. Rebuild relevant images separately.
Do not relax the floor or fall back to old Pillow to make an installer succeed.

The branch's certifi 2026.10.23 lock is above the advisory's fixed version and the
project's >=2026.10.19 uv constraint. That pre-existing constraint applies to uv
project resolution, not independent pip installations. See
[certifi's advisory](https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2).

GitHub alerts concern its default-branch dependency graph. These local changes
do not close them, modify released packages, upgrade environments, or establish
that no other vulnerability exists. No alert was dismissed; no push, deployment,
or publishing operation was performed. Consumers must audit their actual
interpreter, selected extras, transitive dependencies, and deployment images.
