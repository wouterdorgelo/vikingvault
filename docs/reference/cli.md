# Command-line reference

Every command, flag, limit and exit code. Look things up here; to learn the tool, start with the [tutorial](../tutorials/your-first-vault.md).

```text
usage: viking.py [-h] [--version]
                 {encrypt,decrypt,rotate,check,verify,self-test} ...
```

Run `viking.py` with no arguments to enter [interactive mode](#interactive-mode).

## Password entry

Viking Vault **never accepts a password as a command-line argument**. This applies to every command that needs one. A password reaches the tool in one of three ways: typed at a prompt, generated, or read from a file.

### From a file

`--password-file FILE` reads the password from a file instead of prompting, which makes every command fully unattended. The password itself never enters `argv`, so it stays out of shell history, process listings and CI logs — only the path is visible.

| Command | `--password-file` means | Second password |
| --- | --- | --- |
| `encrypt` | The password to encrypt under | — |
| `decrypt` | The password that opens the vault | — |
| `rotate` | The **current** password | `--new-password-file FILE` |

The file must be UTF-8 and hold the password on a single line. One trailing newline is stripped — `\n` or `\r\n`, so a file written on Windows works too — which means a keyfile written by `--password-out` feeds straight back in:

```bash
python viking.py encrypt notes.txt notes.vault --password-out key.txt
python viking.py decrypt notes.vault out.txt --password-file key.txt
```

Any other whitespace is kept, because it may be part of the password. A password supplied this way still has to meet the 20-character minimum.

`--password-file` (on `encrypt`) and `--new-password-file` (on `rotate`) are mutually exclusive with `--password-out` and `--show-password`: a supplied password has nothing to deliver.

> **A password file is as sensitive as the vault.** Anyone who can read it can open the vault. Keep it outside the directory you are encrypting, restrict its permissions, and delete it when it is no longer needed.

See [automate with a password file](../how-to/automate-with-a-password-file.md).

### From a prompt

Without `--password-file`, `encrypt` and `rotate` **always** prompt first, whichever other flags you pass:

- **Type a password** — minimum 20 characters, entered twice. It is used as-is. `--password-out` and `--show-password` then do nothing, because there is no generated password to deliver.
- **Press Enter on the empty prompt** — a 24-character random password is generated. This requires `--password-out` or `--show-password`, so the password has somewhere to go. Without either, the command stops rather than generate a password it would immediately lose.

A generated password is delivered **before** the vault is written, so it can never be lost for a vault that exists. If the write then fails, Viking Vault warns that the keyfile is orphaned. The reasoning is in [operational safety](../explanation/operational-safety.md).

## `encrypt`

Encrypts a regular file into a rune vault.

```bash
python viking.py encrypt <input> <output> [options]
```

| Argument | Meaning |
| --- | --- |
| `input` | Regular source file |
| `output` | Target file with runes |

| Option | Meaning |
| --- | --- |
| `--password-out FILE` | Store a generated password in a private file. |
| `--show-password` | Print a generated password explicitly to the terminal. Refused when stderr is redirected. |
| `--password-file FILE` | Read the password from a file instead of prompting. |
| `--force` | Overwrite the target explicitly. |
| `--audit-log FILE` | Append non-sensitive JSONL audit records. |

`--password-out`, `--show-password` and `--password-file` are mutually exclusive.

## `decrypt`

Decrypts a rune vault back to the original bytes. Prompts for the password.

```bash
python viking.py decrypt <input> <output> [options]
```

| Argument | Meaning |
| --- | --- |
| `input` | Vault file with runes |
| `output` | Target file for the plaintext |

Supports `--force`, `--audit-log` and `--password-file`.

## `rotate`

Decrypts with the current password and re-encrypts under a new one, with a fresh salt and nonce.

```bash
python viking.py rotate <input> [output] [options]
```

| Argument | Meaning |
| --- | --- |
| `input` | Existing vault file |
| `output` | New vault file. Omit it when using `--in-place`. |

| Option | Meaning |
| --- | --- |
| `--in-place` | Replace the existing vault explicitly and atomically. |
| `--force` | Overwrite the target explicitly. |
| `--audit-log FILE` | Append non-sensitive JSONL audit records. |
| `--password-file FILE` | Read the **current** password from a file instead of prompting. |
| `--password-out FILE` | Store a generated password in a private file. |
| `--show-password` | Print a generated password explicitly to the terminal. |
| `--new-password-file FILE` | Read the **new** password from a file instead of prompting. |

`--password-out`, `--show-password` and `--new-password-file` are mutually exclusive — they are three answers to the same question, namely where the new password comes from. `--password-file` is independent of all three, because it supplies the current password instead.

You are prompted for the current password first, then for the new one; each prompt is skipped when its file is supplied. Passing `output` together with `--in-place` is an error, and so is omitting both.

Rotating entirely unattended needs both files, and they must be different:

```bash
python viking.py rotate secret.vault --in-place \
    --password-file old-key.txt --new-password-file new-key.txt
```

See [how to rotate a password](../how-to/rotate-a-password.md).

## `check`

Validates a vault's structure **without the password**. No key is derived, so it costs no memory and no waiting.

```bash
python viking.py check <input> [options]
```

| Argument | Meaning |
| --- | --- |
| `input` | Vault file with runes |

| Option | Meaning |
| --- | --- |
| `--audit-log FILE` | Append non-sensitive JSONL audit records. |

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

> **`check` does not verify authenticity.** A tampered ciphertext still passes it and fails at `decrypt`. Read "structure is valid" as *well-formed*, never as *unmodified*. Use [`verify`](#verify) for that. The trust boundary is drawn in [cryptographic design](../explanation/cryptographic-design.md).

See [how to verify a vault](../how-to/verify-a-vault.md).

## `verify`

Proves a vault authenticates, **without writing any plaintext**. It decrypts in memory purely to validate the GCM tag, then discards the result.

```bash
python viking.py verify <input> [options]
```

| Argument | Meaning |
| --- | --- |
| `input` | Vault file with runes |

| Option | Meaning |
| --- | --- |
| `--password-file FILE` | Read the password from a file instead of prompting. |
| `--audit-log FILE` | Append non-sensitive JSONL audit records. |

No `--force`: nothing is written, so there is nothing to overwrite.

```text
Vault:            backup.vault
Format version:   1 (current)
Key derivation:   Argon2id (t=3, m=256 MiB, p=4)
Cipher:           AES-256-GCM
Rune characters:  99
Payload:          74 bytes
Plaintext size:   17 bytes

Authenticated: the tag validates under the password you supplied.
That proves the vault is unmodified and was written by someone who
knew this password. It says nothing about who, or when.
```

### `check` or `verify`

| | `check` | `verify` |
| --- | --- | --- |
| Password | not needed | required |
| Cost | free | one key derivation |
| Writes | nothing | nothing |
| Detects a tampered ciphertext | **no** | **yes** |
| Proves | well-formed | authenticated |

### What `verify` does not prove

Read "authenticated" narrowly. It means the vault has not been altered **and** was produced by someone holding this password. It does **not** establish:

- **Who** wrote it. Anyone with the password could have.
- **When** it was written. There is no timestamp inside a vault.
- **Which** version it is. A different backup encrypted under the same password verifies just as happily.

For provenance you need signatures, and Viking Vault has none.

See [how to verify a vault](../how-to/verify-a-vault.md).

## `self-test`

Runs fixed cryptographic regression tests for **every** released format version.

```bash
python viking.py self-test
```

```text
Format version 1 (current): SHA-256 1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf
Self-test passed.
```

For each version it encrypts a fixed test vector and compares the SHA-256, verifies a round-trip, confirms a tampered vault is rejected, and confirms `check` reads it back. Testing older versions too is the point: an accidental change to an already-released profile fails here instead of silently making every vault written with that version undecryptable.

## Interactive mode

Running `viking.py` with no arguments prompts for a mode:

```text
[e]ncrypt, [d]ecrypt, [r]otate key, [c]heck or [v]erify a vault?
```

| Key | Mode |
| --- | --- |
| `e` | Encrypt a file, or a short piece of text typed at the prompt |
| `d` | Decrypt a file, or runes pasted at the prompt |
| `r` | Rotate a vault password |
| `c` | Check a vault |
| `v` | Verify a vault authenticates |

Interactive mode never overwrites an existing file — it has no `--force` equivalent.

## Limits

| Limit | Value |
| --- | --- |
| Maximum plaintext | 1,000,000 bytes (~1 MB) |
| Maximum password | 1,024 bytes |
| Minimum typed password | 20 characters |
| Generated password length | 24 characters from `[A–Z a–z 0–9]`, about 143 bits of entropy |
| Free-space margin required before writing | 1 MiB above the data size |
| Maximum rune characters accepted | 1,333,410 |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Expected failure — `VaultError`, `MemoryError`, or output that cannot display runes |
| `2` | Command-line usage error, reported by the argument parser |
| `130` | Interrupted with Ctrl+C |

Every message behind exit code `1` is catalogued in [errors](errors.md).

## Version

```bash
python viking.py --version
```

```text
viking.py 1.0.0
```

The application version is independent of the vault format version, which is currently 1.
