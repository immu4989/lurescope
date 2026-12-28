# Replay a burst of extra reviews

**Unreleased.** `lurescope review-burst` checks whether a feasible plan can
absorb a specific pattern of extra arrivals in one or more periods. No slots
are lost. Check each mode's `met`: even a queue that empties can miss a deadline.

## Run privately offline

Use the [review plan handoff](REVIEW_PLAN.md#check-the-handoff): the original
scenario and complete `lurebench plan-review` output, including `scenario_sha256`.
A receipt, headroom report or infeasibility witness cannot replace the plan.

For `P` periods and `D = within`, each case arriving in zero-based period
`i` is due by the end of `i + D`, including same-period service when `D = 0`.
Give `extra.json` exactly two fields: `schema` set to `lure-review-burst-v1`
and `extra`, a list of `P - D` additional counts starting at period 0.
Include zeros. Counts must be nonnegative integers, never booleans, totaling
1 to 10,000,000,000,000. Later arrivals would be due outside the horizon.

- Keep all three regular, single-link `.json` files at mode `0600` in a private
  directory (`0700`) under trusted local parents. No symlinks. Each file must
  be strict UTF-8 JSON, at most 256 KiB. Keep them unchanged during replay.
- Obtain all three SHA-256 pins from a separate protected record (64 lowercase
  hex characters each). They cover exact bytes, including whitespace and final
  newlines. Neither hashing a delivery yourself nor trusting the digest in the
  plan establishes approval.

The CLI checks all three pins before parsing, checks the plan's scenario
binding and verifies the schedule. It rereads all three files before emitting
only the JSON report on stdout. Exit **0** includes missed deadlines. Exit
**2** means no valid report, including when the original plan is infeasible.

In Python, `lurescope.review_burst.review_burst(data, plan, extra)` verifies
the **core plan** without `scenario_sha256`. It checks no files or pins and
raises `ValueError` for invalid inputs or an infeasible plan.

## How to read the replay

`arrived` counts original cases only. The report's `extra` is the added total;
`first_extra` is the first period with a positive count. Both queues start
empty and follow the scheduled `closed` counts exactly until that period.
Detection and activation happen **before service in that same period**, with
no advance warning. From then on, close as many cases as possible, oldest
first. Original and extra cases each need one interchangeable slot.

- `committed` uses each period's `base + added` from the original plan.
- `surge` uses `base + standby`. Standby already includes `added`.

Unused slots expire. Both modes keep serving overdue cases through the end.
`first_miss` is the first period ending with cases still due; `due_shortfall`
counts only those due by then and still open. If all deadlines hold, these
are `null` and `0`. `peak_open` is the largest end-of-period queue over the
whole horizon, including work not yet due. `open_at_end` is the final queue.

## Synthetic example: one extra referral on each intake shift

A desk expects two reviews on each of two shifts. A third shift clears
remaining work. Save each input as one UTF-8 line with exactly one final LF
in a fresh private directory. These pins apply only to the synthetic bytes shown.

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":2,"base":2,"standby":0},{"arrived":2,"base":2,"standby":0},{"arrived":0,"base":1,"standby":2}]}
```

`plan.json`:

```json
{"schema":"lure-review-plan-v1","periods":3,"within":1,"arrived":4,"feasible":true,"minimum_added":0,"schedule":[{"added":0,"closed":2,"open":0},{"added":0,"closed":2,"open":0},{"added":0,"closed":0,"open":0}],"bottleneck":null,"scenario_sha256":"c2bd114cb1412003807b66eb1b7a75f890a7cb43c1ef36c3e8957621c5a27d6d"}
```

`extra.json`:

```json
{"schema":"lure-review-burst-v1","extra":[1,1]}
```

```sh
lurescope review-burst scenario.json plan.json extra.json \
  --expected-scenario-sha256 c2bd114cb1412003807b66eb1b7a75f890a7cb43c1ef36c3e8957621c5a27d6d \
  --expected-plan-sha256 66020fdb208213b556fe408576fb0ecc1ff0df5491159ddbb5b2fa224607fb2c \
  --expected-extra-sha256 5fdb87c866bd127ebbdee7b39fa9512c2e087744908c4c82fa8ea89909a38e19
```

Expected report (exit 0):

```json
{"arrived":4,"committed":{"due_shortfall":1,"first_miss":2,"met":false,"open_at_end":1,"peak_open":2},"extra":2,"first_extra":0,"periods":3,"schema":"lurescope-review-burst-v1","surge":{"due_shortfall":0,"first_miss":null,"met":true,"open_at_end":0,"peak_open":2},"within":1}
```

Both modes end shifts 0 and 1 with one and then two reviews open. Both
remaining reviews are due in shift 2. One base slot leaves one overdue;
surge uses one standby slot to finish on time.

For this same schedule, `lurebench review-headroom` gives committed limits
of `[1,1]` and surge limits of `[2,3]`. These are alternatives, not quotas
to add together. The largest total safe **however it is split** is one
committed or two with surge. Compare only against the same planner schedule:
another minimum-cost plan can leave a different queue at activation.

## Privacy and limits

Keep files, pins, command history and reports private. Even counts can reveal
staffing gaps. This replay assumes immediate activation. It cannot predict
demand, confirm staff availability, authorize spending or deployment, or
decide policy or individual cases.
