# Operational safety

Everything Viking Vault does to avoid losing or leaking your data, beyond the cryptography itself. Most bad outcomes with an encryption tool are not broken ciphers — they are overwritten originals and world-readable keyfiles.

## Atomic writes

No file is ever written in place. Data goes to a temporary file in the same directory, gets its permissions locked down before any bytes are written, is flushed to disk, and only then replaces the target.

```mermaid
sequenceDiagram
    participant C as Caller
    participant T as Temp file
    participant D as Target
    participant FS as Directory

    C->>C: Validate target and parent
    C->>C: Check free space (data + 1 MiB)
    C->>T: mkstemp in the same directory
    C->>T: Restrict permissions (0600 / owner-only ACL)
    Note over T: Permissions set BEFORE any data
    C->>T: Write in 64 KiB chunks
    C->>T: flush + fsync
    C->>D: Commit (rename, or link when no-clobber)
    C->>D: Re-apply permissions
    C->>FS: fsync directory
    Note over C,FS: On any failure: close handle,<br/>unlink temp, fsync directory
```

A crash at any point leaves either the original file untouched or the new file complete. There is no window in which the target is half-written.

Two details carry weight:

- **Permissions come before data.** On POSIX the temp file is restricted while still empty; on Windows it is created with its permissions in place. Writing first and restricting afterwards would leave a readable window, however brief — which is exactly what an earlier version did while it waited for `icacls` to return.
- **The handle is closed before cleanup.** Windows refuses to unlink a file that still has an open handle, so a failure path that skipped the close would leave the temp file behind — with its contents.

## No silent overwrite

An existing target is never replaced without `--force`. On POSIX the no-overwrite commit uses a hard link, which fails atomically if the name is taken; on Windows it uses `MoveFileEx` without the replace flag.

This is a check against the filesystem at the moment of commit, not a check against `lstat` a moment earlier — a file created in between is still caught.

Interactive mode has no `--force` equivalent at all. It cannot overwrite anything.

## Private permissions

Vaults, keyfiles and audit logs are restricted to the owner:

- **POSIX:** mode `0600`, then read back and verified. If the filesystem quietly ignored it, the operation fails rather than continuing.
- **Windows:** the file is *created* with its permissions already attached — the token's own default DACL, the one Windows applies to anything this process creates, marked so it inherits nothing from its directory. It is then read back, and the file is refused if any entry names a group meaning "other people". Nothing is spawned; the security API is called directly.

  Constructing that DACL by hand was tried and abandoned. Which SID counts as "me" depends on the shape of the token — a filtered token can carry the user SID for deny purposes only — and getting it wrong produces a file its own creator cannot reopen. Asking the token removes the guess; verification then checks the property that matters, which is that nobody else is named.
- **Anywhere else:** refused outright. A platform where private permissions cannot be enforced is not one where secrets should be written.

Verification matters more than setting. Network and FAT filesystems often accept a `chmod` and discard it.

## Symlinks, reparse points and TOCTOU

Every path is checked with `lstat`, never `stat`, and a symlink or Windows reparse point anywhere in the chain is rejected. Reads add `O_NOFOLLOW` where the platform has it.

Checking a path and then opening it is a race: an attacker who can create files in the directory can swap the target in between. Viking Vault closes it by **opening first and validating the open descriptor** with `fstat`. The thing that gets validated is the same object that gets read, not a name that may since have been repointed.

## Disk-space preflight

Before writing, Viking Vault requires free space for the data plus a 1 MiB margin. This turns "disk filled up halfway through" into a clean refusal before anything is created.

## The password is written before the vault

This ordering looks wrong and is deliberate.

When a password is generated, it lands in the keyfile *before* the vault is encrypted. The alternative — write the vault, then deliver the password — has a failure mode that is unrecoverable: if delivery fails, a vault exists whose password was never shown to anyone. The data is gone.

The chosen order fails the other way. If encryption fails after the keyfile is written, you are left with a keyfile for a vault that does not exist. That is untidy, not fatal, and Viking Vault says so:

```text
Warning: 'key.txt' holds the password for a vault that was not written.
Delete this file before starting over.
```

Viking Vault does not delete the file itself. With `--force`, that path could have been an existing file of yours, and cleaning up after a failure is not worth destroying something a user pointed at deliberately.

## The audit log

The optional audit log records metadata only — operation, outcome, byte counts, timestamps. Never passwords, never plaintext, never file paths. It is opened with `O_APPEND` and `fsync`'d per record, so concurrent writers cannot interleave partial lines.

Full schema in the [audit log reference](../reference/audit-log.md).

## What this does not cover

Operational safety is about accidents and local adversaries. It does not defend against a compromised machine — see the [threat model](threat-model.md).
