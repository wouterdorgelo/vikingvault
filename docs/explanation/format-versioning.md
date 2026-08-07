# Format versioning

Why a released profile is frozen, and why the self-test vectors only ever grow. This is the rule that keeps old vaults readable.

## The rule

**Never edit a released profile. Add a new version instead.**

A vault can only be opened with the exact parameters it was written with. Those parameters live in `PROFILES`, keyed by format version, and the vault stores its version number in the header. Change an entry in that table and every vault already written with that version stops opening — not with a warning, but permanently, because the key can no longer be derived.

Adding a version costs nothing by comparison. Old vaults keep resolving to their old profile; new vaults get the new one; `rotate` moves a vault forward when you want it moved.

## Why the check is byte-exact

On decrypt, Viking Vault does not read the parameters out of the header and use them. It reads the **version number**, looks up the approved profile, rebuilds what that profile's header must look like, and compares all 13 bytes.

That exactness is what makes a downgrade attack impossible — a vault claiming cheap Argon2id parameters is rejected rather than obeyed. But it is also what makes a profile edit fatal: an old vault's header no longer matches the rebuilt one, so it fails with `The header contains unsupported cryptographic parameters.` even though the file is perfectly intact.

The strictness that protects you from an attacker is the same strictness that punishes an edit. You cannot have one without the other.

## How to change parameters

If the entry has never been released, edit it freely. Otherwise add a new version — new profile, higher `CURRENT_FORMAT_VERSION`, new test vector — because editing the released one makes every vault written with it undecryptable.

```mermaid
flowchart TD
    W[Want stronger parameters?] --> Q{Does a released version<br/>already use this entry?}
    Q -->|No, it is unreleased| E[Edit it freely]
    Q -->|Yes| A[Add a new version]
    A --> A1[New entry in PROFILES]
    A1 --> A2[Raise CURRENT_FORMAT_VERSION]
    A2 --> A3[Add a line to SELF_TEST_VECTORS]
    A3 --> A4[Run self-test]
    A4 --> OK[Old vaults still open<br/>New vaults use the new profile]
    Q -->|Yes, but edited anyway| BAD[Every vault of that version<br/>is now undecryptable]

    style OK fill:#2f855a,color:#fff
    style BAD fill:#9b2c2c,color:#fff
```

The procedure is written out step by step in [add a format version](../how-to/add-a-format-version.md).

## The self-test vectors

`SELF_TEST_VECTORS` maps each format version to the SHA-256 of a vault built from a fixed plaintext, salt and nonce. `self-test` rebuilds that vault for **every** released version and compares.

The table has one rule, and it is narrower than it looks:

> **Only ever add a line. Never edit one.**

Not "do not edit it carelessly" — never. If an existing value has to change for the self-test to pass, that is not a stale constant. It means a released profile was altered, and every vault written with that version has already become undecryptable. The failing test is the alarm working correctly.

The tempting response is exactly the wrong one. The test says "the hash does not match", the fix looks like one line, and updating it makes the failure disappear along with the only evidence that anything broke. A deliberate parameter change is not a reason to edit a line there. It is a reason to add one.

## A worked example

Suppose a future release raised the Argon2id memory cost from 256 MiB to 512 MiB, and did it the tempting way — by editing profile 1 in place rather than adding a version.

Everything would look right. The code would be correct, the new parameters genuinely stronger, and encryption and decryption would round-trip perfectly — for vaults written after the change.

Two things would be broken:

1. **Every existing vault would be dead.** Their headers record the old memory cost; the header rebuilt from the edited profile claims the new one; the byte comparison fails. The symptom is `The header contains unsupported cryptographic parameters.` on a file that is completely intact and whose password is completely correct.
2. **The self-test would fail** with `Fixed test vector for format version 1 differs`, which is precisely what it exists to do.

The repair is to restore profile 1 exactly and add the stronger parameters as a new version. The self-test is also the proof that the restore was exact: the vector for version 1 comes back byte-identical to the value that was there all along.

Had that vector been "updated" instead, the test would have gone green and the data loss would have shipped silently — with the only evidence of it deleted in the same commit.

## Testing old versions matters

`self-test` deliberately exercises every released version, not just the current one. A tool that only tested what it writes today would happily let you break what it wrote last year.

Run it in CI. A rule that lives only in a code comment gets broken by whoever did not read the comment.
