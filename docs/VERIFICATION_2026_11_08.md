# External prediction inspection — local verification, 8 November 2026

Unreleased source-branch work, not a hosted deployment or PyPI release.
See [the workflow and limitations](EXTERNAL_PREDICTIONS.md).

The browser now inspects LureBench's external-prediction import receipts, checks
display shapes/counts and preserves **Import claim · unverified** status. It
does not authenticate a detector or recompute source-file digests. The synthetic
producer tutorial exercises both import and comparison views. README navigation
puts concrete user tasks before collapsible advanced profiles.

Local paired Python 3.12 dev/viz suite: **1,806 passed** with 16 existing warnings.
Browser suite: **110 passed**, including three new test groups for real producer
receipt display, invalid shapes/counts and all-abstained outcomes. Tests cover
26 malformed receipt mutations. The checked-in receipt fixture matches the
actual producer tutorial output byte-for-byte; synthetic comparisons remain
labeled as illustrations, not detector performance.

The producer's full suite passes **2,653 with 46 skips** and 15 existing warnings.
Its 66 new prediction tests pass on Python 3.11/3.13. Distinct paired Python and
browser passes total **4,569**; repeated versions and package smoke checks are
not added to that count. No real-world pilot or external model was evaluated.

Ruff, whitespace, browser content stamps, offline dependency locks, built-source
and wheel gates pass. The browser source archive includes its new receipt fixture
and the installed browser smoke checks the new view from an isolated wheel.
Installed model/proof and authentication/upload checks also pass. Producer
installed smoke blocks optional dependencies and validates import/replay/tamper
handling and schema packaging outside the source checkout.

Archive verification completed on 9 November: the extracted consumer passes
**1,806 tests** in a fresh offline locked dev/viz environment, with explicit
source-tree import checks; the extracted producer passes **2,647 / 52**
passes/skips (six extra unbundled-data skips). An initial consumer collection
failure was caused by missing venv metadata in an older temporary environment,
not resolved by weakening tests. Subsequent changes are README/docs only.

Artifacts/logs: `/private/tmp/lure-community-20261108.kb4agE`.
No dependency version changed, private evidence was uploaded, provider was
called, historical scorecard was regenerated, or main-branch merge, release,
deployment, push or remote CI run occurred. Docker checks were not rerun.
The continuous improvement goal remains paused.
