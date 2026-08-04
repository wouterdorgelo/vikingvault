# Rotate a password

Re-encrypt an existing vault under a new password. Use this after a keyfile is exposed, when someone leaves, or on a schedule.

Rotation decrypts with the current password and re-encrypts with a fresh salt and nonce, so the new vault shares nothing with the old one beyond its plaintext.

## Rotate to a new file

Safest option: the original stays untouched until you are satisfied.

```bash
python viking.py rotate secret.vault rotated.vault --password-out new-key.txt
```

You are prompted twice:

1. `Current password:` — the existing password.
2. `New password (min. 20 characters; empty = generate securely):` — press **Enter** to generate one.

```text
Password written securely to: new-key.txt
New vault written to: rotated.vault
```

Verify the new vault opens before deleting anything:

```bash
python viking.py decrypt rotated.vault check.txt
```

## Rotate in place

When you want the vault to keep its name, pass `--in-place` and **omit** the output argument:

```bash
python viking.py rotate secret.vault --in-place --password-out new-key.txt
```

The replacement is atomic — a crash leaves the original intact. There is no window where `secret.vault` is half-written.

`--in-place` and an output file are mutually exclusive:

| You wrote | Result |
| --- | --- |
| `rotate a.vault b.vault` | New file, original kept |
| `rotate a.vault --in-place` | Replaces `a.vault` |
| `rotate a.vault a.vault` | Error: `Use --in-place to replace a vault explicitly.` |
| `rotate a.vault b.vault --in-place` | Error: `With --in-place the target must be the source.` |

The refusal to treat `rotate a.vault a.vault` as in-place is deliberate: replacing a vault should be something you asked for, not something you typed by accident.

## Show the password instead of storing it

```bash
python viking.py rotate secret.vault --in-place --show-password
```

The password is printed once to stderr. This is refused when stderr is redirected, so it cannot end up in a log file.

## Keep your own password

Type a password at the second prompt instead of pressing Enter. It must be at least 20 characters and is asked for twice.

`--password-out` and `--show-password` then do nothing — there is no generated password to deliver, and **no keyfile is written**. If you expected a keyfile, check that you did not type at the prompt.

## After rotating

- **Delete the old keyfile.** The old password still opens any copy of the old vault you have not destroyed.
- **Check your backups.** Rotation does not reach vaults already copied elsewhere; those still open with the old password.
- **Store the new keyfile away from the vault.** Anyone with both has everything.

## If it fails partway

The password file is written before the vault. If the rotation then fails, you get:

```text
Warning: 'new-key.txt' holds the password for a vault that was not written.
Delete this file before starting over.
```

Your original vault is untouched and still opens with the current password. Delete the orphaned keyfile and retry. The reasoning behind this ordering is in [operational safety](../explanation/operational-safety.md).
