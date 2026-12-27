# Stress-test a review plan against a sudden outage

**Unreleased.** `lurescope review-outage` asks whether a feasible review
schedule would still meet every deadline if all review slots disappeared
for one consecutive block of periods. It compares two ways to resume work
on the same queue. Check `met` in each result: a queue can empty after a miss.

## Run one offline replay

Use the [review plan handoff](REVIEW_PLAN.md#check-the-handoff): the original
scenario and the complete `lurebench plan-review` output, including
`scenario_sha256`. A verification receipt, an infeasibility witness or a
`stress-review` summary cannot substitute for a feasible plan.

- Keep the two regular, single-link `.json` files at mode `0600` in a private
  directory (`0700`) under trusted local parents. No symlinks. Keep the files
  unchanged during the check. Each must be strict UTF-8 JSON, at most 256 KiB.
- Set `SCENARIO_PIN` and `PLAN_PIN` from a separate protected record of the
  approved SHA-256 digests (64 lowercase hex characters each). Pins cover the
  exact bytes, including whitespace and final newlines. The digest inside
  the plan alone does not establish approval.

For example, to lose only the first period:

```sh
lurescope review-outage scenario.json plan.json \
  --expected-scenario-sha256 "$SCENARIO_PIN" \
  --expected-plan-sha256 "$PLAN_PIN" \
  --start 0 --length 1
```

For `P` periods, `--start` is a zero-based integer from 0 through `P - 1`.
`--length` counts whole periods from 1 through `P - start`. The last lost
period is `start + length - 1`. Partial or multiple outages are not modeled.

The CLI checks both pins, the plan's binding to the scenario and the plan
itself. Exit **0** means stdout contains one JSON report, even if both
scenarios miss deadlines. Exit **2** means no valid replay: check the
arguments, file protections, pins and plan. Unlike `verify-review-plan`,
this command rejects even a verified infeasible plan: it has no schedule.

To compare a replay with `lurebench stress-review`, use the exact schedule
that `lurebench plan-review` produced for the same scenario and version.
The verifier accepts other minimum-cost schedules. They can leave different
backlogs at the start of the outage, even at identical total cost.

For Python callers, `lurescope.review_outage.review_outage(data, plan, start=0, length=1)`
uses `verify_plan` on the **core plan** without `scenario_sha256`. It does
not check files or pins. Invalid inputs, including an infeasible plan or
boolean period arguments, raise `ValueError`.

## What changes during the replay

The queue starts empty. A case arriving in period `i` needs one slot and
is due by the end of period `i + within`. With `within: 0`, it is due in
the same period. Arrivals and deadlines never shift.

1. **Before the outage**, both scenarios close exactly the original schedule's
   `closed` count each period. Neither anticipates the outage or uses extra
   standby early.
2. **During the outage**, arrivals join the queue but nothing closes. All
   slots in the block are lost.
3. **After the outage**, each scenario closes as many cases as possible,
   oldest first, including overdue cases. `committed` uses that period's
   `base + added` from the scenario and original schedule. `surge` uses
   `base + standby` for that period. The authorized standby total already
   includes `added`; never count it twice. Slots cannot move between periods.

Both replays continue to the end of the horizon. Read each result separately:

| Field | Meaning |
| --- | --- |
| `met` | True only if every deadline was met. |
| `first_miss` | First zero-based period that ends with a due case still open, or `null` if none. |
| `due_shortfall` | Cases due by that first missed deadline but still open after closures, or 0 if none. |
| `peak_open` | Largest end-of-period queue over the entire replay, including cases not yet due. |
| `open_at_end` | Cases still open at the end of the final period. |

## Synthetic example 1: standby prevents a miss

Use a separate private directory for each example. Save each input as one
UTF-8 line with exactly one final LF. These pins apply only to the bytes shown.

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":2,"base":2,"standby":0},{"arrived":2,"base":2,"standby":0},{"arrived":0,"base":0,"standby":2}]}
```

`plan.json`:

```json
{"schema":"lure-review-plan-v1","periods":3,"within":1,"arrived":4,"feasible":true,"minimum_added":0,"schedule":[{"added":0,"closed":2,"open":0},{"added":0,"closed":2,"open":0},{"added":0,"closed":0,"open":0}],"bottleneck":null,"scenario_sha256":"65baed96ad17c0e5e0fe5006ef8ec1c908941b7d7c1d7fe66639c4530ebdda9e"}
```

```sh
lurescope review-outage scenario.json plan.json \
  --expected-scenario-sha256 65baed96ad17c0e5e0fe5006ef8ec1c908941b7d7c1d7fe66639c4530ebdda9e \
  --expected-plan-sha256 002ae37203e960e45f337903535a794502b1f161ff100ba3bb12f50eca813338 \
  --start 0 --length 1
```

Expected report (exit 0):

```json
{"arrived":4,"committed":{"due_shortfall":2,"first_miss":2,"met":false,"open_at_end":2,"peak_open":2},"length":1,"periods":3,"schema":"lurescope-review-outage-v1","start":0,"surge":{"due_shortfall":0,"first_miss":null,"met":true,"open_at_end":0,"peak_open":2},"within":1}
```

Period 0 ends with two open cases. Two more arrive in period 1, but the two
base slots close the oldest pair on time. Both queues still end at two,
so the peak is two, not four. In period 2 the committed plan has no slots
and misses the second pair's deadline. Surge closes both with standby.

## Synthetic example 2: the queue clears after a miss

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":2,"base":1,"standby":1},{"arrived":2,"base":2,"standby":0},{"arrived":0,"base":3,"standby":0}]}
```

`plan.json`:

```json
{"schema":"lure-review-plan-v1","periods":3,"within":1,"arrived":4,"feasible":true,"minimum_added":0,"schedule":[{"added":0,"closed":1,"open":1},{"added":0,"closed":2,"open":1},{"added":0,"closed":1,"open":0}],"bottleneck":null,"scenario_sha256":"798ce9c4854d5d108fa21b8a0daed3a2bca3276d1467fc2d90298c1b3d41336d"}
```

```sh
lurescope review-outage scenario.json plan.json \
  --expected-scenario-sha256 798ce9c4854d5d108fa21b8a0daed3a2bca3276d1467fc2d90298c1b3d41336d \
  --expected-plan-sha256 ed33ef9e0f76040da41e3614887c6b82c2b073e9642a00c4e989c17559eb8da5 \
  --start 1 --length 1
```

Expected report (exit 0):

```json
{"arrived":4,"committed":{"due_shortfall":1,"first_miss":1,"met":false,"open_at_end":0,"peak_open":3},"length":1,"periods":3,"schema":"lurescope-review-outage-v1","start":1,"surge":{"due_shortfall":1,"first_miss":1,"met":false,"open_at_end":0,"peak_open":3},"within":1}
```

Period 0 closes just one case as planned. Even surge cannot use the spare
standby slot before the surprise outage. In period 1 two more cases arrive
and none close. Three are open, but only the remaining period-0 case is due.
Period 2 closes all three. The final queue is empty, yet both scenarios
missed one deadline in period 1.

## Privacy and limits

Keep inputs, pins, command history and reports private. Even aggregate
counts can reveal workload and capacity gaps. Pins check file identity,
not the accuracy of assumptions or the availability of staff. This offline
comparison is not a financial forecast, legal finding or operating procedure.
It grants no authority to activate standby, spend funds, change deadlines
or decide cases. [FEMA's Continuity Guidance Circular, p. 24](https://www.fema.gov/sites/default/files/documents/fema_continuity-guidance-circular_082024.pdf#page=24)
provides continuity context only, not the replay rules or an endorsement.
