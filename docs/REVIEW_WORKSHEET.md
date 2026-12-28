# Reserve review slots offline

**Unreleased.** Find the fewest standby slots to book **before intake**
to cover extra cases, however they split across eligible periods.

Open the [standalone worksheet](../lurescope/static/review.html) from a
trusted checkout, or copy it to a new file in a private local directory:

```sh
lurescope review-worksheet --out staffing.html
```

The copy command requires a local POSIX filesystem with hard links.
It will not replace an existing file. Keep the mode-0600 copy private.
The JSON receipt includes its byte count and SHA-256 digest. Compare
the digest with an independently trusted copy of the bundled HTML;
the receipt alone does not authenticate the source or verify a plan.

Open the HTML file offline in a modern browser with JavaScript enabled.
The page sends and saves nothing itself. Paste only synthetic or approved
aggregate counts, never case details. Protect the clipboard and printouts.

## Try the example

The page opens with **Due after** = `1`, **Extra cases** = `2` and these
three periods. Select **Example** to restore them.

```text
2,2,0
2,2,2
0,0,0
```

Read the **Reserve** column as `[0, 2, 0]`: book **2** slots in period 1
in addition to base. **Extra cases covered** is **2**, the largest total
this booking can handle whether both arrive in period 0, both in period 1,
or one in each. **First tight deadline** is **period 2**, the earliest
deadline limiting that guarantee.

Change **Extra cases** to `3` and select **Calculate**. If all three arrive
in period 1, five cases need review in periods 1–2. Even with all standby,
only four slots are available: **shortfall 1**. Recheck capacity in the
reported window and recalculate. Fixing one window may reveal another.

## Enter a scenario

1. Paste one row per period starting at 0: baseline arrivals, base slots,
   standby limit. Use either commas or tabs consistently. Use only spaces
   for padding; a tab is a separator. Omit headings and blank rows.
   Use 1–366 rows (at most 32,768 characters). Each count can be
   zero to 1 billion. Baseline arrivals must total at least one and
   at most 1 billion.
2. Set **Due after** (0–365). A case arriving in period `i` is due by the
   end of `i + delay`; 0 means same-period review. Include rows through
   the last deadline, with zero arrivals in the final `delay` rows.
3. Set **Extra cases** (zero to 10 trillion) once for the whole table. Extras
   can arrive in any period whose deadline fits, even one with zero
   baseline arrivals.

Use only digits `0`–`9` for each number (up to 16 digits). Edits clear the
answer immediately; select **Calculate** again. **Clear** empties inputs
and results, as does leaving the page.

Start empty and use base plus booked slots from period 0, oldest cases
first. Each case needs one interchangeable slot. Unused slots expire;
you pay for every booking and cannot activate more on demand. This is
neither a forecast nor staffing approval. The worksheet provides no proof;
for independent verification use the [reservation handoff](REVIEW_RESERVE.md).
