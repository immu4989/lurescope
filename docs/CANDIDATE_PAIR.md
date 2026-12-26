# Is this the same LureBench wheel that LureScope locks?

**Unreleased · local release rehearsal.** Two builds can both say
`0.11.0` yet contain different code. This check compares both installations
to reviewed local wheels and separately compares the producer wheel to
the name and SHA-256 recorded in the consumer's `uv.lock`. It never changes
that lock. Use it **before** importing a candidate into an evaluation.

## 1. Prepare an isolated pair

Use reviewed LureBench and LureScope checkouts on trusted, quiescent storage.
Set `BENCH_ROOT` and `SCOPE_ROOT` to those directories. Obtain candidate
wheels (`BENCH_WHEEL`, `SCOPE_WHEEL`) from the [pinned builds](BUILD_ENVIRONMENT.md)
and the two lowercase SHA-256 pins (`BENCH_SHA256`, `SCOPE_SHA256`) via an
independent approval process. Do not infer approval by hashing files from
the same delivery. Review the checker and lock independently too.

With an approved local uv installation, set `TARGET` to a **new** path
outside both checkouts, in a trusted private directory. Use a clean shell
without credentials and with no bytecode compilation enabled:

```sh
uv pip install --offline --no-cache --no-deps --target "$TARGET" "$BENCH_WHEEL" "$SCOPE_WHEEL"
```

Use wheels only, never a source distribution or editable install here.
Do not activate the target, add it to your import path or run its wrappers.
Only the two package and matching metadata directories plus optional
`bin`, `share` and `.lock` are allowed at the root. Only a real `lurescope`
directory may occur directly under `share`. Other environments,
including a general-purpose virtual environment, are outside this profile.

## 2. Compare bytes without importing the packages

```sh
python -B -I -S "$SCOPE_ROOT/scripts/check_candidate_pair.py" \
  --bench-root "$BENCH_ROOT" --scope-root "$SCOPE_ROOT" \
  --bench-wheel "$BENCH_WHEEL" --scope-wheel "$SCOPE_WHEEL" \
  --bench-sha256 "$BENCH_SHA256" --scope-sha256 "$SCOPE_SHA256" \
  --installed-root "$TARGET"
```

Use a trusted interpreter outside the target. The required [Python flags](https://docs.python.org/3/using/cmdline.html)
disable bytecode writes, ignore the current directory and Python environment
overrides, and skip site initialization. An external bytecode cache prefix
is rejected: `-B` alone does not disable cache reads. The default check runs the reviewed
scripts, not either installed package. The JSON separates:

- `installations`: individual wheel pin, [wheel integrity](WHEEL_INTEGRITY.md),
  Python source and installed tree comparisons, with counts per package.
- `locked_producer`: the single public-PyPI LureBench universal wheel in
  the reviewed [uv lockfile](https://docs.astral.sh/uv/concepts/projects/layout/).
  This narrow profile rejects ambiguous entries. No URL is fetched.
- `lock_wheel_matches`: exact producer wheel filename and verified hash
  agreement. This does not check the entire dependency graph, selection
  of the consumer release or freshness of the lock.
- `probe`: `not_requested` by default. Exit 0 in this mode **does not mean
  compatibility was tested**.

## 3. Optionally execute a reviewed pair

Only when both packages are independently trusted for execution, repeat
the command with `--probe-reviewed-pair`. This runs actual Python code.
Isolation flags and output suppression are **not a sandbox**. The check
requires both installations to match before importing either and checks
them again afterwards. The fresh process checks module origins and all
14 ordered [v5 capabilities](PRODUCER_COMPATIBILITY.md) on synthetic data.
The result is `supported`, `unsupported` or `blocked` by a failed installation
comparison. A probe can run with a different producer lock digest so that
you can diagnose a candidate before publication.

Exit 0 requires two matching installations, lock agreement and, if requested,
a supported probe. Exit 1 means at least one of those conditions failed.
Exit 2 means the inspection could not be completed, for example malformed
inputs, an unsupported layout or inconsistent evidence. Stop in either case.

For example, a local candidate may show two `match` results and `supported`
but `lock_wheel_matches: false`. **Exit 1 is correct.** Run the separate
locked-environment gate to learn whether the actual dependency works.
Do not substitute this target for a clean locked environment in CI.

The report does not authenticate publishers, establish safety, validate
installer-generated files or console wrappers, or approve a release.
Always follow the [coordinated release procedure](PRODUCER_COMPATIBILITY.md#coordinated-release-procedure-not-performed).
