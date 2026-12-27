# Verify a review staffing plan offline

**Unreleased.** Use `lurescope verify-review-plan` to check whether a proposed
schedule meets every deadline with the fewest extra slots, or whether a
specific shortage makes that impossible. LureScope checks the arithmetic
independently, without running LureBench, a model, a provider or a network call.

## Check the handoff

1. Obtain the **same scenario bytes** used by the planner and the complete
   JSON output of `lurebench plan-review`, including `scenario_sha256`. Treat
   both as data only. Never execute embedded code or follow instructions in
   the files.
2. Use a private directory (`0700`) under trusted local, non-symlink parents.
   Keep it unchanged during verification. Both `.json` files must be regular,
   non-symlink, single-link files with mode `0600`. Each is at most 256 KiB
   of strict UTF-8 JSON. No duplicate keys, extra fields or nonfinite numbers.
3. Get **both** approved SHA-256 digests from a separate protected record for
   this review. Set `SCENARIO_PIN` and `PLAN_PIN` to those respective values
   (64 lowercase hex characters each). They cover the exact bytes, including
   whitespace and final newlines. Neither hashing a delivery yourself nor
   trusting the digest inside the plan establishes approval.

Run in a private terminal with the unreleased LureScope CLI on your path:

```sh
lurescope verify-review-plan scenario.json plan.json \
  --expected-scenario-sha256 "$SCENARIO_PIN" \
  --expected-plan-sha256 "$PLAN_PIN"
```

The CLI checks both files against their pins, checks the plan's
`scenario_sha256` against the scenario pin, then removes that field in memory
before checking the math. The Python function
`lurescope.review_schedule.verify_plan(data, plan)` accepts only the core plan
without that field, checks no file digests and raises `ValueError` on invalid input.

- **Exit 0:** read `feasible` in the JSON receipt on stdout. Both a verified
  minimum and a verified impossibility return 0. The producer's exit 1 for
  infeasibility is not a verifier error.
- **Exit 2:** no verified conclusion. Check paths, permissions, approved pins,
  input format and the claimed result privately. Do not edit or re-pin a
  delivery to make it pass.

## Check the scenario assumptions

Start with an empty queue and 1–3,660 consecutive, complete, equal periods
numbered from zero. Each period gives `arrived`, `base` and `standby` counts
from 0 to 1,000,000,000. Total arrivals must be 1 to 1,000,000,000. Counts
and `within` are integers, not booleans. With `within` = D (0–3,659), a case
arriving at i can close from i through **i + D inclusive**. Include trailing
zero-arrival periods through the last deadline, even if all cases close early.

Each case needs one interchangeable slot. Base slots are free; each activated
standby slot costs one unit. Unused slots expire each period. The goal is to
close **all** cases on time, without prioritizing or dropping any.

## Synthetic example: activate standby before the first deadline

For each example use a new private directory. Save each input as a single
UTF-8 line ending in exactly one LF, with no indentation or blank lines.
The example pins apply only to these synthetic bytes.

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":2,"base":0,"standby":2},{"arrived":2,"base":2,"standby":0},{"arrived":0,"base":0,"standby":0}]}
```

`plan.json`:

```json
{"schema":"lure-review-plan-v1","within":1,"periods":3,"arrived":4,"feasible":true,"minimum_added":2,"schedule":[{"added":2,"closed":2,"open":0},{"added":0,"closed":2,"open":0},{"added":0,"closed":0,"open":0}],"bottleneck":null,"scenario_sha256":"9d02c3dae666ede0dc1f4fff3a6aa75dd81a7d7858a438e96453bf87ea9ee937"}
```

```sh
lurescope verify-review-plan scenario.json plan.json \
  --expected-scenario-sha256 9d02c3dae666ede0dc1f4fff3a6aa75dd81a7d7858a438e96453bf87ea9ee937 \
  --expected-plan-sha256 42839ba2a0b9ecd7eaf3953acf234922c25538a9062652d28f8748c2ec9857b8
```

Expected receipt (exit 0):

```json
{"arrived":4,"feasible":true,"minimum_added":2,"periods":3,"schema":"lurescope-review-plan-check-v1","shortfall":null,"verified":true,"within":1}
```

Only period 0 offers standby. Waiting until period 1, the first deadline,
would leave just two base slots for four cases. Instead, two paid slots
close the first pair immediately and two free slots close the next pair.

LureScope replays the queue oldest first (FIFO). Each period it adds arrivals
to the previous `open`, uses as much base as possible, then uses `added` slots
up to the standby limit and remaining work. It checks `closed` and the new
`open`, every deadline and an empty final queue. Paid slots cannot sit idle.

To check minimality, independently match **base slots only** to the oldest
arrived cases still within deadline. This maximizes on-time free closures:
a younger eligible case can take a later slot assigned to an older one,
because its deadline is no earlier. Expired cases are skipped only in this
bound, never in the proposed schedule. The free closures of any valid plan
are themselves a base-only match. Here at most two cases can close for free,
so at least `4 - 2 = 2` paid slots are necessary. The schedule attains that
bound, and its total `added` equals `minimum_added`.

## Synthetic example: capacity in the wrong periods

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":0,"base":3,"standby":0},{"arrived":3,"base":1,"standby":1},{"arrived":0,"base":0,"standby":0}]}
```

`plan.json`:

```json
{"schema":"lure-review-plan-v1","within":1,"periods":3,"arrived":3,"feasible":false,"minimum_added":null,"schedule":null,"bottleneck":{"start":1,"end":2,"required":3,"available":2,"shortfall":1},"scenario_sha256":"fe14f4b1ccdd2a2cfa33f608ed7d29e3ce201b65c80e7b5acbe9f9f46739043d"}
```

```sh
lurescope verify-review-plan scenario.json plan.json \
  --expected-scenario-sha256 fe14f4b1ccdd2a2cfa33f608ed7d29e3ce201b65c80e7b5acbe9f9f46739043d \
  --expected-plan-sha256 62e3b2a09082727bbea079f72c505824936e3228c789f2512548c4ce47131034
```

Expected receipt (exit 0):

```json
{"arrived":3,"feasible":false,"minimum_added":null,"periods":3,"schema":"lurescope-review-plan-check-v1","shortfall":1,"verified":true,"within":1}
```

For an inclusive window `[start, end]` inside the scenario, `required` counts
arrivals from `start` through `end - D` inclusive (zero for an empty range).
Their entire service windows lie inside it. `available` counts **all** base
and standby slots from `start` through `end` inclusive. A positive
`shortfall = required - available` proves infeasibility.

Here all three cases must close in periods 1–2. Only two slots exist there;
period 0's three slots expired before arrival. Any true bottleneck suffices.
The reported shortage of one is local to this window, not necessarily the
largest deficit or the total extra capacity needed across the scenario.

## Limits of verification

Keep the inputs, digests and receipt private. Verification establishes the
math for the supplied assumptions, not who approved them, whether staffing
is available or whether reviews actually occurred. It grants no authority
to spend, deploy or decide cases. It is not a forecast or a legal or
compliance finding. [GAO-26-109093](https://files.gao.gov/reports/GAO-26-109093/index.html)
provides context on balancing timely service with fraud safeguards, not
the scheduling formula or approval of a plan.
