# Did reviews due in this window close on time?

**Unreleased · offline · synthetic.** Use this audit if at least one case
was open at the start of period 0. For a known empty queue, use
[`lurescope-review-cohort-v1`](REVIEW_DELAY.md). Resolve any gaps first.

## Build the private register

Measure the workload still open at the start plus new cases. Already
completed cases are not in this population, even if due in the window.
Use [review-rollover](REVIEW_ROLLOVER.md) across two adjacent registers
when earlier completions also matter.

Include **every opening case and every new arrival** once. Exclude cases
closed before period 0. Keep opening arrivals negative: resetting them to
zero moves deadlines. Save as `window.json` in a trusted private directory (`0700`):

```json
{
  "schema": "lurescope-review-window-v1",
  "periods": 2, "within": 1, "target_bps": 7500,
  "cases": [
    {"id": "46a7195d3f2a8541eca0757887de7382", "arrived": -2, "closed": 1},
    {"id": "aef273d1a60d896b88d2ce5b328c03b5", "arrived": -1, "closed": 0},
    {"id": "b49ddaec805e5defeb304059bdaed845", "arrived": 0, "closed": null},
    {"id": "11e3fee910c70e899537477b8d74c212", "arrived": 1, "closed": null}
  ]
}
```

- Use exactly these fields. Numbers must be integers, never booleans.
  Count equal, consecutive periods 0 through P−1, including idle periods.
  P (`periods`): 1–3,660. D (`within`): 0–3,659. `target_bps`: 1–10,000.
- Give each of 1–10,000 cases a unique random opaque ID (32 lowercase hex
  characters). `arrived`: −1,000,000,000 through P−1; at least one negative.
- `closed`: final closure from `max(0, arrived)` through P−1 inclusive.
  Same-period closure is valid. Use `null` if open at cutoff, even if closed later.

## Run and check the pins

Use a regular file (`0600`, ≤2 MiB), no symlinks or hard links, and a new
counts filename. Set `WINDOW_PIN` to the independently approved SHA-256 of
the exact register bytes (64 lowercase hex digits). **Only for this demo**,
take the first field from `shasum -a 256 window.json`.

```sh
lurescope review-delay window.json --expected-sha256 "$WINDOW_PIN" --counts-out counts.json
```

Scope prints `lurescope-review-window-delay-v1` with `counts_sha256` even
without `--counts-out`. Share only approved counts bytes (≤256 KiB), never
the register. Send the approved `counts_sha256` separately; use it as
`COUNTS_PIN` for Bench's optional check. Bench prints no digest.

```sh
lurebench review-delay counts.json --expected-sha256 "$COUNTS_PIN"
```

Exit 0 means the calculation succeeded, not that the target was met.
On exit 2, stop. Never use counts left by a failed export.

## Read the result

The deadline is the **end of period `arrived + D`, inclusive**. A case counts
as `matured` exactly when due in periods 0 through P−1, regardless of closure.

| Arrived | Due | Closed | Treatment |
| ---: | ---: | ---: | --- |
| −2 | −1 | 1 | Already overdue at entry; excluded |
| −1 | 0 | 0 | Matured, on time |
| 0 | 1 | Open | Matured, missed |
| 1 | 2 | Open | Not yet due; excluded |

In `lure-review-window-counts-v1`, `opening_overdue: 1` and `opening_due: [1]`
give `opening` 2. Keep all D slots of `opening_due` (`[]` for D = 0): index t
counts opening cases due at t, even t ≥ P. Each row counts **new arrivals
only** and **all closures**, here one of each. Totals: `arrived` 2, `closed`
2, `open` 2, `matured` 2, `not_yet_due` 1.

At 75%, `required_on_time = ceil(matured * target_bps / 10000)` is **2**.
Scope counts 1 on time, so `target_status` is **`missed`**. Only matured cases
contribute to `missed`: `closed_late` 0 plus `overdue_open` 1.

| Measure | Scope (linked) | Bench (counts only) |
| --- | ---: | ---: |
| `on_time` | 1 | 0–2 |
| `missed` | 1 | 0–2 |
| `opening_overdue_remaining` (already overdue at entry and still open) | 0 | 0–1 |
| `overdue_at_end` (that remainder plus `overdue_open`) | 1 | 1–2 |

Bench (`lure-review-window-delay-v1`) reports **`indeterminate`**. In periods
0 and 1, closing arrivals −2 then 1 gives zero on time; closing −1 then 0
gives two. Both fit. Without assuming queue order, each `low` and `high`
is attainable, but endpoints need not occur together.

Bench reports `met` if `on_time.low` reaches the requirement, `missed` if
`on_time.high` falls short, otherwise `indeterminate`. With no matured cases,
both report `no_matured` and `required_on_time: null`.
