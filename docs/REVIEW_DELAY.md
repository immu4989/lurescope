# Did the review cohort meet its deadline?

**Unreleased · offline.** Use `lurescope review-delay` to count on-time
reviews exactly when you can link each arrival to its final closure. LureScope
can do this without running LureBench. If only period totals may leave the
private workspace, LureBench can bound the result from those totals.

## Prepare the private register

Start with an empty queue. Count consecutive, equal periods from zero,
including periods with no activity. Record every case once, even if still
open. Use exactly the JSON fields in the example below, with integers for
all numbers (no booleans).

- `periods`: 1–3,660 periods. `within`: 0–3,659 periods after arrival.
  `target_bps`: 1–10,000 basis points (7,500 means 75%).
- `cases`: 1–10,000 rows. Give each a unique random `id` of 32 lowercase
  hex characters. Keep any mapping separate. Never encode personal details.
- `arrived` is the entry period (`0 <= arrived < periods`). `closed` is the
  final closure period (`arrived <= closed < periods`) or `null` if open
  at the cutoff. Same-period closure is allowed.

Use a trusted private directory (`0700`) and a regular register (`0600`,
at most 2 MiB). No symlinks or hard-linked inputs. Obtain the approved
SHA-256 of the exact register bytes independently (64 lowercase hex
characters). Set `COHORT_PIN` to that value and run only the LureScope
command below. Hashing a received file yourself cannot establish approval.

## Run a synthetic example

For a ready-made comparison, run
`python scripts/run_review_delay_demo.py --out delay-demo` from the installed
source checkout. Choose a new directory. The two histories in the demo
produce identical counts, but one meets the target and the other misses it.

In a new private directory with Python and the LureScope CLI on your path,
generate four synthetic cases. **Only for this demo**, pin the bytes you just
created. Fresh IDs change the register digest but not the counts.

```sh
COHORT_PIN=$(python -c '
import hashlib, json, os, secrets

os.umask(0o077)
data = {
    "schema": "lurescope-review-cohort-v1",
    "within": 1, "target_bps": 7500, "periods": 3,
    "cases": [
        {"id": secrets.token_hex(16), "arrived": i, "closed": j}
        for i, j in [(0, 1), (0, 2), (1, 2), (1, None)]
    ],
}
raw = json.dumps(data).encode("utf-8")
with open("cohort.json", "xb") as out:
    out.write(raw)
print(hashlib.sha256(raw).hexdigest())
')

lurescope review-delay cohort.json --expected-sha256 "$COHORT_PIN" \
  --counts-out counts.json
```

Omit `--counts-out` to skip writing the file. Either way, stdout contains
only the `lurescope-review-delay-v1` JSON summary. It always includes
`counts_sha256` for the deterministic counts bytes, never case IDs,
the register digest, paths or file sizes. The optional counts file is at
most 256 KiB. Choose a new name each run; existing files are never replaced.
Exit 0 means a valid result, even for a missed target. On exit 2, stop:
do not use any counts file left behind. Check the approved digest, data,
permissions and output name privately.

## Interpret the result

An arrival in period `i` is due **by the end of `i + within`, inclusive**.
Only cases due by the last period (`periods - 1`) are `matured`. Include
overdue open cases and early closures in that cohort. Exclude all
`not_yet_due` cases, even if already closed.

Here all four cases are due. The first and third closed on time, the second
closed late and the fourth is overdue and open. Thus `on_time` is **2** and
`missed` is **2** (`closed_late` 1 + `overdue_open` 1). The target requires
**3**, so `target_status` is `missed`. The threshold is
`ceil(matured * target_bps / 10000)`; reaching it means `met`. With no
matured cases, `required_on_time` is `null` and the status is `no_matured`.

## Optional: check what the totals alone establish

Protect the register, summary, counts and digests. Small counts can reveal
individual activity. Only release approved `lure-review-counts-v1` bytes,
never the register. Convey the approved `counts_sha256` separately. For this
example the digest is:

```sh
COUNTS_PIN=02a965fc2e63cfd3886cfe3b10f9cca42a017f67e862b9fc635caafd1fffc8d8
lurebench review-delay counts.json --expected-sha256 "$COUNTS_PIN"
```

The pairs `(arrived, closed)` are `(2, 0), (2, 1), (0, 2)`. They do not
say which cases closed. Without assuming FIFO, **1 to 3** on-time cases
are possible. Both endpoints are attainable, so the target of 3 is
`indeterminate` from counts alone, consistent with the private result.

[GAO-26-109093](https://files.gao.gov/reports/GAO-26-109093/index.html)
provides context on timely program delivery alongside fraud controls, not
the formulas here. This is operational evidence about one cohort, not a
forecast, a legal compliance finding or an automated case decision.
