# Error messages

Every failure message Viking Vault can print, with its cause and fix. All of these exit with code `1`.

Messages are shown as templates: `<path>`, `<n>` and `<reason>` are filled in at runtime. For symptom-driven help, start at [diagnose a failed decrypt](../how-to/diagnose-a-failed-decrypt.md).

`tools/check_docs.py` verifies that this page still covers every message in the source.

## Vault content and format

| Message | Meaning | What to do |
| --- | --- | --- |
| `Invalid Viking Vault header.` | The header is not 13 bytes, or does not unpack. | The file is truncated or not a vault. Restore from backup. |
| `This is not a Viking Vault file.` | The magic bytes are not `VV`. | You pointed at the wrong file. |
| `Viking Vault format version <n> is not supported.` | The header names a version this build does not know. | Use a newer Viking Vault, or check whether the file is corrupt. |
| `The header contains unsupported cryptographic parameters.` | The header matches a known version but its parameters differ from the approved profile. | The vault was written by an altered build, or the header was tampered with. See [format versioning](../explanation/format-versioning.md). |
| `The Viking Vault content is incomplete.` | Fewer bytes decoded than a header needs. | The file is truncated. |
| `The Viking Vault content has an invalid length.` | The payload is shorter than header + salt + nonce + tag, or longer than the maximum. | The file is truncated or padded. |
| `Invalid cryptographic material length.` | Internal check: salt or nonce does not match the profile. | Only reachable through the API, not the CLI. Report it as a bug. |
| `Invalid salt length.` | The salt handed to key derivation is the wrong size. | As above. |
| `Wrong password, or the vault has been modified.` | The GCM tag did not validate. | Retry the password. If it is certainly right, the vault was altered. |

## Rune decoding

| Message | Meaning | What to do |
| --- | --- | --- |
| `The rune input is too large.` | The raw text exceeds twice the maximum rune count. | Not a vault, or badly padded. |
| `The rune input has an invalid length.` | The text is empty, or longer than the maximum after whitespace is stripped. | Check you pasted the whole vault and nothing else. |
| `The input contains invalid runes.` | A character outside U+16A0–U+16DF is present. | Ordinary text was passed as a vault, or the paste picked up stray characters. |
| `The rune text is malformed.` | The runes map back to invalid base64. | The vault lost or gained characters in transit. |
| `The vault file is not valid UTF-8 rune text.` | The file's bytes are not UTF-8. | The file was saved in another encoding, or is binary. |
| `The content is not UTF-8 text; use file mode.` | Interactive decrypt produced bytes that are not text. | Decrypt to a file instead of the terminal. |

## Passwords

| Message | Meaning | What to do |
| --- | --- | --- |
| `The password must not be empty.` | An empty password reached key derivation. | Type a password at the prompt. |
| `The password is too long.` | Over 1,024 bytes. | Use a shorter password. |
| `Use at least 20 characters, or let a random password be generated.` | A typed password is under the minimum. | Type a longer one, or press Enter to generate. |
| `The passwords do not match.` | The two prompts differed. | Retype both. |
| `Choose --password-out or --show-password when generating a password.` | You left the prompt empty without saying where the password should go. | Add one of the two flags. |
| `A password is not written to redirected terminal output.` | `--show-password` was used while stderr is not a terminal. | Use `--password-out` instead. |

## Password files

| Message | Meaning | What to do |
| --- | --- | --- |
| `The password file '<path>' is empty.` | The file holds nothing, or only a newline. | Write the password into it. |
| `The password file '<path>' must contain a single line.` | The file holds more than one line. | A password cannot contain a newline. Remove the extra lines. |
| `The password file '<path>' is not valid UTF-8.` | The bytes are not UTF-8. | The file is binary, or saved in another encoding. |
| `'<path>' is larger than the allowed limit.` | The file exceeds the maximum password length plus its newline. | You pointed at the wrong file. |

## Sizes

| Message | Meaning | What to do |
| --- | --- | --- |
| `The input is larger than 1,000,000 bytes.` | The plaintext exceeds the maximum. | Split the file, or archive and compress it first. |
| `'<path>' is larger than the allowed limit.` | The file on disk is bigger than the read limit. | As above. |

## Key derivation

| Message | Meaning | What to do |
| --- | --- | --- |
| `Argon2id is unavailable in this build. It requires cryptography 44 or newer, linked against OpenSSL 3.2 or newer.` | The installed `cryptography` cannot do Argon2id. | Upgrade `cryptography`, or use a build linked against a newer OpenSSL. |
| `Unsupported key derivation function id <n>.` | The profile names a KDF this build cannot run. | Use a Viking Vault version that supports it. |

## Files and paths

| Message | Meaning | What to do |
| --- | --- | --- |
| `Source file '<path>' does not exist.` | The input is missing. | Check the path. |
| `Cannot inspect source file '<path>': <reason>` | `lstat` on the input failed. | Usually permissions. |
| `Source '<path>' is not a regular file.` | The input is a directory, device or pipe. | Point at a regular file. |
| `Directory '<path>' does not exist.` | The target's parent directory is missing. | Create it first. |
| `Cannot inspect directory '<path>': <reason>` | `lstat` on the parent failed. | Usually permissions. |
| `'<path>' is not a directory.` | The target's parent is a file. | Fix the path. |
| `Cannot inspect target file '<path>': <reason>` | `lstat` on the target failed. | Usually permissions. |
| `Target '<path>' is not a regular file.` | The target exists but is not a regular file. | Choose another target. |
| `Target file '<path>' already exists. Use --force.` | Refusing to overwrite silently. | Add `--force`, or pick a new name. |
| `Cannot inspect audit log '<path>': <reason>` | `lstat` on the audit log failed. | Usually permissions. |
| `Audit log '<path>' is not a regular file.` | The audit log path is not a regular file. | Choose another path. |
| `Symlinks and reparse points are not allowed: '<path>'.` | A path component is a symlink or Windows reparse point. | Use the real path. This is deliberate — see [operational safety](../explanation/operational-safety.md). |
| `Cannot open '<path>': <reason>` | Opening the file failed. | Usually permissions, or the file vanished. |

## Distinct paths

Viking Vault refuses to let two roles share one file, so an operation cannot destroy its own input. In every case the fix is the same: give each role its own path.

| Message | Meaning | What to do |
| --- | --- | --- |
| `Source and target must not be the same file.` | Input and output are the same file. | Choose a different output path. |
| `The password file must not be the source file.` | A password file points at the input. | Move the password file out of the way. |
| `Vault and password file must be different.` | A password file points at the vault. | Store the password elsewhere. |
| `The audit log must not be the source file.` | `--audit-log` points at the input. | Give the log its own path. |
| `Vault and audit log must be different.` | `--audit-log` points at the vault. | Give the log its own path. |
| `Password file and audit log must be different.` | Both flags point at one file. | Give the log its own path. |
| `Plaintext and audit log must be different.` | `--audit-log` points at the decrypt target. | Give the log its own path. |
| `The password file must not be the vault.` | During `rotate`, a password file points at the vault. | Store the password elsewhere. |
| `The audit log must not be the vault.` | During `rotate` or `check`, `--audit-log` points at the vault. | Give the log its own path. |
| `New vault and audit log must be different.` | During `rotate`, `--audit-log` points at the new vault. | Give the log its own path. |
| `Plaintext and password file must be different.` | During `decrypt`, `--password-file` points at the output. | Store the password elsewhere. |
| `The current and new password files must be different.` | `--password-file` and `--new-password-file` point at one file, which would rotate to the same password. | Write the new password to its own file. |

## Rotate

| Message | Meaning | What to do |
| --- | --- | --- |
| `With --in-place the target must be the source.` | `--in-place` was combined with a different target. | Drop the target argument. |
| `Use --in-place to replace a vault explicitly.` | Input and output are the same file without `--in-place`. | Add `--in-place`. |
| `Do not pass a separate target file with --in-place.` | Both `--in-place` and an output were given. | Remove one. |
| `Provide a target file or use --in-place.` | Neither was given. | Add one. |

## Writing

| Message | Meaning | What to do |
| --- | --- | --- |
| `Free disk space could not be determined: <reason>` | Querying free space failed. | Check the target filesystem. |
| `Not enough free disk space for a safe write.` | Less free space than the data plus a 1 MiB margin. | Free up space. |
| `Cannot write '<path>' safely: <reason>` | The write, rename or flush failed. | Check space and permissions. Nothing was committed. |
| `The file system does not support a safe no-clobber write.` | The filesystem cannot create a hard link, so a no-overwrite commit is impossible. | Write to a different filesystem, or use `--force`. |
| `Directory '<path>' could not be flushed durably.` | `fsync` on the directory failed. | The write may not survive a power loss. Check the filesystem. |
| `Secure file permissions could not be enforced.` | The mode could not be set to owner-only. | Check the filesystem's permission support. |
| `Cannot create '<path>' privately: error <n>: <reason>` | The file could not be created with owner-only permissions. | Write to a local NTFS or ReFS directory you own. |
| `Secure Windows file permissions could not be enforced: blocking inherited permissions failed with error <n>: <reason>` | The file was created, but the permissions inherited from its directory could not be removed. | As above; see the causes below. |
| `Secure Windows file permissions could not be confirmed: the file still inherits permissions from its directory.` | The permissions were set but inheritance was not blocked, so the directory's entries still apply. | The filesystem is not honouring permissions. Do not store secrets there. |
| `Secure Windows file permissions could not be enforced: this account's default permissions name no private account (dropped: <sids>).` | Every account in this token's default permissions is a group meaning "other people", so no private file can be built from them. | Unusual; report it with the SIDs from the message. |
| `Secure Windows file permissions could not be confirmed: the file is reachable by other accounts (<sid>).` | An entry names a group that means "other people" — Everyone, Users, Authenticated Users and the like. | The filesystem rewrote the permissions. Do not store secrets there. |
| `Secure Windows file permissions could not be confirmed: reading the permissions failed with error <n>: <reason>` | The permissions could not be read back for verification. | Check the reason quoted in the message. |
| `Secure Windows file permissions could not be enforced: <call> failed with error <n>: <reason>` | A Windows security call failed. The call and the system's own explanation are named. | Check the reason quoted in the message. |
| `Could not create a temporary file in '<path>'.` | A hundred random names in a row were all taken. | Effectively impossible; report it as a bug. |
| `Secure file permissions for '<path>' could not be set.` | `chmod` failed. | Check ownership. |
| `Secure file permissions for '<path>' could not be confirmed.` | The mode was set but read back wrong. | The filesystem does not honour permissions — do not store secrets there. |
| `This platform is not supported because private file permissions cannot be enforced safely.` | The operating system is neither POSIX nor Windows. | Deliberate refusal. Use a supported platform. |
| `The audit log could not be written safely: <reason>` | Appending to the audit log failed. | Check the path and permissions. |
| `The <operation> operation completed, but the audit record could not be written: <reason>` | The vault or plaintext was written successfully; only the log entry failed. The log keeps its `started` marker and gains no outcome record, so the operation shows as incomplete rather than failed. | Your data is safe on disk. Fix the log path, then re-run only if you need the record. |

### Why a private write is refused

Viking Vault refuses rather than write a secret with inherited permissions. The message names the Windows security call that failed, its numeric code and the system's own explanation. The cause is almost always one of two:

| Cause | How to tell |
| --- | --- |
| **A filesystem without ACLs**, such as FAT32 or exFAT on a USB stick, or some network shares. | Check with `Get-Volume -DriveLetter X`; anything other than NTFS or ReFS cannot carry the permissions this tool requires. |
| **No permission to set permissions** in that directory. | Possible on managed or sandboxed machines. The error names the Windows call and its own explanation. |

Viking Vault creates every file with its permissions already attached, so there is no moment when a secret exists readable. It then reads the permissions back and refuses if they did not hold.

Refusing is deliberate, but it does narrow where the tool runs on Windows — see [the requirements](../../README.md#requirements).

## Self-test

| Message | Meaning | What to do |
| --- | --- | --- |
| `No fixed test vector for format version(s) <list>.` | A profile was added without its test vector. | Add the entry. See [add a format version](../how-to/add-a-format-version.md). |
| `Fixed test vector for format version <n> differs; the format or crypto of a released profile has changed.` | A released profile was altered. | **Do not update the hash.** Restore the profile — every vault written with it is otherwise unreadable. |
| `Round-trip test for format version <n> failed.` | Encrypt then decrypt did not return the input. | Serious bug. Do not use this build. |
| `Tamper test for format version <n> failed.` | A modified vault decrypted successfully. | Serious bug. Authentication is not working. |
| `Inspection for format version <n> failed.` | `check` reported the wrong plaintext size. | Bug in the size arithmetic or the format. |

## Command line

| Message | Meaning | What to do |
| --- | --- | --- |
| `Choose e, d, r, c or v.` | Interactive mode got an unknown key. | Enter one of the five letters. |
| `Unknown command.` | An unrecognised subcommand reached the dispatcher. | Not reachable through the CLI; report it as a bug. |
