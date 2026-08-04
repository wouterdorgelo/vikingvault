# Verify a vault

Two commands answer two different questions. Pick the one you actually mean.

| Question | Command | Password |
| --- | --- | --- |
| Can this build read the file at all? | `check` | no |
| Has the file been altered? | `verify` | yes |

`check` derives no key, so it costs nothing and runs across a whole directory. `verify` costs one key derivation and is the only one that detects tampering — but it still writes no plaintext anywhere.

## Prove a vault is unaltered

```bash
python viking.py verify backup.vault
python viking.py verify backup.vault --password-file key.txt
```

```text
Authenticated: the tag validates under the password you supplied.
That proves the vault is unmodified and was written by someone who
knew this password. It says nothing about who, or when.
```

Use this before trusting a backup, after copying vaults between machines, or whenever `check` passed but you need more than "well-formed".

**Read "authenticated" narrowly.** It does not tell you who wrote the vault, when, or which backup it is — anyone with the password could have produced it, and a different vault under the same password verifies just as happily. Provenance needs signatures, which Viking Vault does not have.

## Check structure only, without a password

```bash
python viking.py check notes.vault
```

```text
Vault:            notes.vault
Format version:   1 (current)
Key derivation:   Argon2id (t=3, m=256 MiB, p=4)
Cipher:           AES-256-GCM
Rune characters:  114
Payload:          85 bytes
Plaintext size:   28 bytes

Structure is valid and the profile is approved.
This does NOT verify authenticity: the GCM tag can only be checked
with the key, which requires the password.
```

Exit code `0` means well-formed. Anything else exits `1` with a message from the [error catalogue](../reference/errors.md).

## What this does and does not prove

| Question | Does `check` answer it? |
| --- | --- |
| Is the file valid rune text? | Yes |
| Does it decode to valid base64? | Yes |
| Is the header a profile this build supports? | Yes |
| Are the lengths consistent? | Yes |
| Has the ciphertext been tampered with? | **No** |
| Is the password correct? | **No** |

> A tampered vault passes `check` and fails at `verify`. Only the GCM tag detects modification, and validating it needs the key. See [cryptographic design](../explanation/cryptographic-design.md).

To prove a vault is unaltered, use `verify` — it needs the password but writes nothing.

## Check every vault in a directory

After a backup restore, a disk move, or a sync you do not fully trust:

```bash
for f in *.vault; do
    python viking.py check "$f" > /dev/null 2>&1 \
        && echo "OK   $f" \
        || echo "FAIL $f"
done
```

In PowerShell:

```powershell
Get-ChildItem *.vault | ForEach-Object {
    python viking.py check $_.FullName *> $null
    if ($LASTEXITCODE -eq 0) { "OK   $($_.Name)" } else { "FAIL $($_.Name)" }
}
```

Anything reported `FAIL` is corrupt, truncated, not a vault, or written by a version this build cannot read. Run `check` on it directly to see which.

## Find vaults on an older format version

The `Format version` line says `(current)` only for the version this build writes. Vaults without that marker still open, but will not benefit from newer parameters.

```bash
for f in *.vault; do
    version=$(python viking.py check "$f" 2>/dev/null | grep '^Format version:')
    case "$version" in
        *"(current)"*) ;;
        "") echo "unreadable  $f" ;;
        *) echo "outdated    $f  ($version)" ;;
    esac
done
```

```powershell
Get-ChildItem *.vault | ForEach-Object {
    $version = python viking.py check $_.FullName 2>$null |
        Select-String '^Format version:'
    if (-not $version)                     { "unreadable  $($_.Name)" }
    elseif ($version -notmatch '\(current\)') { "outdated    $($_.Name)  ($version)" }
}
```

Move an outdated vault forward with [rotate](rotate-a-password.md) — re-encrypting always writes the current version.

## Triage before spending a key derivation

`check` separates *corrupt file* from *wrong password* for free. When `decrypt` fails, run `check` first:

- **`check` fails** — the file is damaged. No password will open it.
- **`check` passes but `verify` fails** — the file is fine; the password is wrong, or someone modified the ciphertext.

Full decision path in [diagnose a failed decrypt](diagnose-a-failed-decrypt.md).

## Record the results

```bash
python viking.py check notes.vault --audit-log audit.jsonl
```

`check` writes `input_bytes` but no `output_bytes`, because it produces no file. See the [audit log reference](../reference/audit-log.md).
