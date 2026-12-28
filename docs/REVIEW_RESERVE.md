# Verify a fixed review reservation offline

**Unreleased.** Can a review desk meet every deadline for up to `K` extra
cases **in total**, however they are split across intake periods? Use
`lurescope verify-review-reserve` to check a minimum advance booking or
proof that even all standby would fall short.

The model fixes all bookings before arrivals, without knowing when extra
cases will appear. The queue starts empty. From period 0, close as many
available cases as possible, oldest first, using only that period's
`base + reserved`. Each case needs one interchangeable slot. Unused slots
expire. Every reserved slot costs one unit, even if idle.
There is no extra activation when a burst appears.

## Check the private handoff

1. Obtain the original [capacity scenario](REVIEW_PLAN.md#check-the-scenario-assumptions)
   and complete `lurebench reserve-review` JSON output, including
   `scenario_sha256`. A `plan-review` schedule cannot substitute.
2. Use a private directory (`0700`) under trusted local parents. No symlinks
   anywhere in either path. Keep both regular, single-link `.json` files at
   mode `0600` and unchanged. Each must be strict UTF-8 JSON, at most 256 KiB,
   without duplicate keys, unexpected fields or nonfinite numbers.
3. Get both approved SHA-256 pins and the requested `K` from a separate
   protected record, not from the delivery. Pins are 64 lowercase hex digits
   covering exact bytes, including final newlines. Supply `--extra` once:
   one or more ASCII digits, 0 through 10,000,000,000,000, leading zeros
   allowed, no sign. JSON counts must be integers, never booleans.

The CLI checks both pins and the plan's `scenario_sha256`. Even with valid
pins, `extra` must match your independent target. The CLI rereads both files
before printing only the JSON receipt on stdout.
**Exit 0** means the proof verified. Read `feasible`: even a valid shortage
returns 0 here (the planner returns 1). **Exit 2** means no verified result.
Check the handoff and proof privately. Do not edit or re-pin a failed delivery.

## Synthetic example: two extra referrals

In a fresh private directory, save each input as one line with exactly one
final LF. The pins below apply only to these example bytes.

`scenario.json`:

```json
{"schema":"lure-review-capacity-v1","within":1,"periods":[{"arrived":2,"base":2,"standby":0},{"arrived":2,"base":2,"standby":2},{"arrived":0,"base":0,"standby":0}]}
```

`plan.json`:

```json
{"schema":"lure-review-reserve-v1","periods":3,"within":1,"arrived":4,"extra":2,"feasible":true,"minimum_reserved":2,"reserved":[0,2,0],"lower_bound":[[0,1,2]],"bottleneck":null,"scenario_sha256":"d7ad89fe8bf345bb0e62102b330a2cc63f050c5184f2188b264e27eff908eba6"}
```

```sh
lurescope verify-review-reserve scenario.json plan.json \
  --expected-scenario-sha256 d7ad89fe8bf345bb0e62102b330a2cc63f050c5184f2188b264e27eff908eba6 \
  --expected-plan-sha256 1864bdc28ca5d754dd1d9de608970a3b2930744991798a9428f33826d30c0a1e \
  --extra 2
```

Expected stdout (exit 0):

```json
{"arrived":4,"extra":2,"feasible":true,"first_binding_deadline":2,"guaranteed_extra":2,"minimum_reserved":2,"periods":3,"schema":"lurescope-review-reserve-check-v1","shortfall":0,"verified":true,"within":1}
```

## Read the guarantee and check the proof

For `P` periods and `D = within`, intake can occur at any zero-based period
`i` from 0 through `P - 1 - D`. Service can start at arrival and must finish
by `i + D` inclusive. LureScope replays **original arrivals only**. For each
`i`, it totals fixed capacity from `i` through `i + D`, then subtracts the
backlog just before `i` and original arrivals at `i`. Earlier extras can add
at most their count to that backlog. All extras arriving at `i` test the full
limit for that deadline.

The smallest such margin is `guaranteed_extra`, the largest total safe under
every split for this booking. `first_binding_deadline` is the earliest deadline
attaining it. Here the margins are `6 - 2 = 4` at deadline 1 and `4 - 2 = 2`
at deadline 2. The booking covers two extras together in either intake
period or one in each. A margin below `K` or a reservation outside
`0..standby` in any period invalidates the plan.

- **Minimum:** Each `lower_bound` triple `[i,t,e]` has `0 <= i <= t <= e < P`
  and `e >= i + D`. Count original arrivals from `i` through `e - D`, add
  `K`, then subtract all base from `i` through `e` and all standby after `t`
  through `e`. The remainder must be positive. Paid intervals `[i,t]` must
  be sorted and disjoint, even though full windows `[i,e]` may overlap.
  The remainders must sum to both the reservation total and
  `minimum_reserved` (use `[]` for zero). Here `4 + 2 - 4 - 0 = 2` slots
  are necessary. `[[1,1,2]]` also proves two, with a different plan pin.
- **Shortage:** A `bottleneck` needs a window from `start` through `end`
  spanning at least `D + 1` periods. `required` counts original arrivals
  from `start` through `end - D`, plus `K`. `available` counts all base and
  standby in the window. Reject incorrect counts or a nonpositive difference.
  With `K = 3`, a separate plan can prove a `shortfall` of `7 - 6 = 1` in
  periods 0–2. The plan's `minimum_reserved`, `reserved` and `lower_bound`
  are `null`. The receipt gives this window's gap, with `minimum_reserved`,
  `guaranteed_extra` and `first_binding_deadline` all `null`.

Keep files, pins, command history and receipts private. Verification checks
arithmetic, not actual staffing or demand. It grants no authority to spend,
deploy, enforce policy or decide individual cases.
