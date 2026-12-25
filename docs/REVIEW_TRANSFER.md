# Did the intended private review bundle arrive intact?

**Unreleased.** Use `lurescope check-review-transfer` before replay when a
reviewer receives a LureBench evidence directory. It compares the delivery to
an export digest you retained **separately**. This command does not import
LureBench or require a model, credentials, network, original paths or temporary
copies. The full LureScope installation still declares a LureBench dependency.
The check opens private files locally to hash them but never decodes their
contents, including messages and reports. No evidence is written.

## Before transferring anything

1. Approve the study, recipient, secure transfer channel and retention policy.
   These directories contain raw messages, identifiers, labels, metadata and
   potentially reviewer evidence. They are not anonymized or encrypted. They
   must not be sent to suppliers who are meant to be blind to labels.
2. The sender runs the appropriate [private export](EXTERNAL_PREDICTIONS.md#private-review-bundles)
   on trusted, quiescent storage. Record the study identity, kind and successful
   export receipt's `manifest_sha256` in a separately protected review record.
   Control access to the record: even the digest can identify the study.
3. Deliver the directory with file names, bytes and permissions intact. Have
   the receiver obtain the expected digest and kind independently from the
   protected record. **Never use a digest calculated from the received folder
   or delivered beside it as your only expectation.** A replacement study
   could otherwise pass both transfer checking and source replay.

## At the receiving workstation

In an approved private shell, set `REVIEW_PIN` to the 64 lowercase hexadecimal
characters from that record. Do not include a `sha256:` prefix. The argument
may appear in local process listings; protect the workstation and its logs.
Choose the row for the intended report:

| Expected kind | Directory | Replay after a match |
|---|---|---|
| `sensitivity` | Eight files, label count report | `lurebench verify-label-review --kind sensitivity --bundle ./received` |
| `rates` | Eight files, conditional rate report | `lurebench verify-label-review --kind rates --bundle ./received` |
| `groups` | Nine files, group comparison | `lurebench verify-trial-review --bundle ./received` |

Example for a rate report:

```sh
lurescope check-review-transfer --kind rates --bundle ./received \
  --expected-manifest-sha256 "$REVIEW_PIN"
```

| Exit | Result | What to do |
|---|---|---|
| 0 | `bytes_match` | Compare the study identity with your review record. Continue to source replay. |
| 1 | `manifest_pin_mismatch` | Stop. No payload was opened. Check the independently retained expectation and delivery. |
| 1 | `bundle_mismatch` | Stop. The pin matched but the fixed manifest reconstructed from the files and kind did not. |
| 2 | Invalid arguments, access, layout, permissions, size or observed changes | Stop. Preserve the delivery; resolve with the sender. Do not edit it to make it pass. |

After successful replay, compare the replay receipt's `manifest_sha256` to the
same protected record **again**. Transfer and replay are separate operations;
neither locks the directory. A byte match alone can include nonsensical report
bytes, and even a correct replay can contain unresolved reviews or failed trials.
For independent interpretation see [reference-label review](EVIDENCE_EXPLORER.md#reference-label-counts-and-conditional-rates).

## What is checked

Only the expected fixed filenames are allowed. The directory and its immediate
parent must not be symlinks. Files must be regular, not symlinks; on POSIX the
directory and files must grant no group or other access. Use trusted directory
ancestors and review platform ACLs separately. The manifest (16 KiB maximum)
is compared to the pin first. On a match, the checker reconstructs exact v1
manifest bytes twice from the fixed contract and the actual payload bytes.
The manifest never selects a path. The dataset cap is 64 MiB, plans and group
declarations 64 KiB each, and outcomes, label evidence and report 16 MiB each.
Empty payload files reject. A missing or extra directory entry rejects even
before checking the pin. A matching delivery is recorded without a path, digest,
case ID or performance claim.

This separation of payload checking from interpretation is motivated by the
[BagIt file packaging description](https://www.rfc-editor.org/rfc/rfc8493.html)
and the use of independent expectations in
[SLSA artifact verification](https://slsa.dev/spec/v1.2/verifying-artifacts).
The bundles are **not** BagIt packages, SLSA attestations, authenticated
identities or trusted timestamps. The check cannot establish who controlled the
expected digest, guard against changes between reads on hostile storage, prove
execution, or authorize release, sharing or deployment.
