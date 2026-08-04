# Diagnose a failed decrypt

`decrypt` failed. Work out whether the problem is the password, the file, or the build — before spending more key derivations.

This page is organised by symptom. For the exact meaning of any single message, see the [error catalogue](../reference/errors.md).

## Start with `check`

Run this first. It costs nothing — no password, no key derivation, no waiting.

```bash
python viking.py check secret.vault
```

The result splits the problem in two:

| Outcome | What it means | Go to |
| --- | --- | --- |
| `check` **fails** | The file is damaged or is not a vault | [The file is broken](#the-file-is-broken) |
| `check` **passes**, `decrypt` still fails | The file is well-formed | [The file is fine](#the-file-is-fine) |

## The file is fine

`check` passed, so the runes, base64, header and lengths are all correct. The failure is:

```text
Error: Wrong password, or the vault has been modified.
```

Viking Vault cannot tell these two apart, and neither can anyone else — a wrong password and a tampered ciphertext both fail the same authentication tag. Work through the likely causes in order:

**1. The password is wrong.** By far the most common cause.

- Retype it rather than pasting — a trailing newline or space from a copy changes it.
- Read it from the keyfile directly instead of by eye: `cat key.txt`.
- Confirm you are using the keyfile for *this* vault. After a [rotation](rotate-a-password.md), the old keyfile no longer works.

**2. You rotated and kept a stale copy.** Rotation writes a new vault; backups and synced copies keep the old password. Try the previous keyfile against the copy you have.

**3. The vault was modified.** If you are certain the password is right, someone or something changed the ciphertext. A truncating sync, a text editor that "fixed" the encoding, or deliberate tampering. Restore from backup — the content cannot be recovered from a modified vault.

## The file is broken

`check` failed. The message tells you how.

| Message | Cause | What to do |
| --- | --- | --- |
| `The input contains invalid runes.` | Not a vault, or the paste picked up stray characters | Confirm the file is a vault. If pasted, re-copy the whole block. |
| `The rune text is malformed.` | Runes are valid but the base64 is not — characters were lost or added | The file was truncated or mangled in transit. Restore from backup. |
| `The vault file is not valid UTF-8 rune text.` | The bytes are not UTF-8 | The file was saved in another encoding, or it is binary. |
| `The Viking Vault content is incomplete.` | Too short to hold a header | Truncated. Restore from backup. |
| `The Viking Vault content has an invalid length.` | Length does not fit header + salt + nonce + tag | Truncated or padded. |
| `This is not a Viking Vault file.` | The magic bytes are not `VV` | Wrong file. |
| `Invalid Viking Vault header.` | The header does not unpack | Truncated at the very start. |

Rune text tolerates whitespace, so re-wrapping or indenting a vault is safe. It does not tolerate missing characters.

## Version problems

```text
Error: Viking Vault format version 2 is not supported.
```

The vault was written by a newer Viking Vault. Upgrade — older builds cannot read newer formats, and there is no workaround.

```text
Error: The header contains unsupported cryptographic parameters.
```

The version is known but the header does not match that version's approved profile. Two possible causes:

- **The header was tampered with**, most likely an attempt to claim weaker parameters. Rejecting this is the check working correctly.
- **A released profile was edited in this build.** If your own vaults suddenly stopped opening after a code change, this is almost certainly it. See [format versioning](../explanation/format-versioning.md) — restore the profile, do not update the test vector.

## Environment problems

```text
Error: Argon2id is unavailable in this build. It requires cryptography 44 or
newer, linked against OpenSSL 3.2 or newer.
```

The vault is fine; this build cannot derive the key. Upgrade `cryptography`:

```bash
pip install --upgrade "cryptography>=44"
python viking.py self-test
```

`self-test` passing confirms the environment can do everything the vault needs.

```text
Error: Not enough free disk space for a safe write.
```

Decryption itself worked. The plaintext could not be written. Free up space and retry — the vault is untouched.

## Still stuck

Confirm the build itself is healthy before suspecting the file:

```bash
python viking.py self-test
```

If that fails, the problem is your installation, not your vault. If it passes and `check` passes, the vault is well-formed and the build is sound — which leaves the password.
