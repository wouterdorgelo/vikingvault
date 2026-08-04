# Your first vault

Encrypt a file, inspect it, and get it back. About 10 minutes, no prior knowledge needed.

You will end up with a vault written in runes, a keyfile holding its password, and your original text recovered from the vault.

## Before you start

You need **Python 3.11 or newer**. Check it:

```bash
python --version
```

The easiest way to run Viking Vault is with [`uv`](https://docs.astral.sh/uv/), which installs the dependency for you. Every command below uses plain `python`; if you have `uv`, substitute `uv run` for `python` throughout.

Otherwise install the dependency yourself:

```bash
pip install "cryptography==46.0.4"
```

**On Windows**, run these in PowerShell. Commands are shown for bash; where PowerShell needs something different, the alternative is given right below it. `cat` and `rm` are built-in aliases there and work as written.

## Step 1 — Confirm the build works

```bash
python viking.py self-test
```

```text
Format version 1 (current): SHA-256 1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf
Self-test passed.
```

This encrypts a fixed test vector, checks it against a known hash, decrypts it again, and confirms a tampered vault is rejected. If this passes, everything else in this tutorial will work.

If it fails, stop here — the problem is your installation, not anything you are about to do.

## Step 2 — Create something to encrypt

```bash
printf 'Odin gave an eye for wisdom.' > notes.txt
```

PowerShell has no `printf`:

```powershell
Set-Content -NoNewline -Encoding utf8 notes.txt 'Odin gave an eye for wisdom.'
```

That is 28 bytes, with no trailing newline. Using this exact text means the numbers you see will match the ones below.

## Step 3 — Encrypt it

```bash
python viking.py encrypt notes.txt notes.vault --password-out key.txt
```

Viking Vault asks for a password:

```text
New password (min. 20 characters; empty = generate securely):
```

**Press Enter without typing anything.** This is the step people get stuck on — the prompt appears even though you passed `--password-out`. An empty answer means "generate a strong random password for me and put it in the keyfile".

```text
Password written securely to: key.txt
Vault written to: notes.vault
```

Two files now exist. Look at the vault:

```bash
cat notes.vault
```

```text
ᚵᛅᚸᚡᚠᚰᚤᚣᚠᚠᚰᚠᚠᚠᚰᚰᚣᚧᛃᛊᚳᛑᚪᛝᚹᚮᚶᚼᚫᛊᛜᚯᛝᛑᛘᚾᛋᚵᚷᛜᛜᚡᚯᛓᚺᛟᛔᛒᛄᚪᚭᚩᚮᚵᛖᛌᚹᚪᛇᛟᛌᛞᚼᛘᛐᛁᛇᛀᚪᚶᛎᛄᛂᛙᚶᛛᛔᚯᚸᛉ
ᚥᛌᚵᛑᛂᛙᛒᛐᚲᛂᚨᚿᛚᚳᚷᛁᛎᛒᛏᛕᛙᚷᛊᚹᛂᚽᚶᚸᚻᚿᛏᛅᛘᚰ
```

Yours will differ — a fresh random salt and nonce go into every encryption, so encrypting the same file twice never produces the same runes.

And the keyfile:

```bash
cat key.txt
```

```text
1U0P8xB9e6inVBnqYr2pOozb
```

24 random characters. Yours will differ. **This is the only copy of your password.**

## Step 4 — Inspect the vault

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

Note that `check` never asked for the password. It reads only the structure — which is why it can tell you the plaintext was 28 bytes, but not whether anyone has modified it.

## Step 5 — Decrypt it

```bash
python viking.py decrypt notes.vault recovered.txt
```

```text
Password:
```

Paste the password from `key.txt`.

```text
Decrypted content written to: recovered.txt
```

Check you got the original back:

```bash
cat recovered.txt
```

```text
Odin gave an eye for wisdom.
```

## Step 6 — See authentication work

Encryption alone would let someone alter your file undetected. Try it. Change one rune in the vault:

```bash
python -c "
from pathlib import Path
RUNES = ''.join(chr(0x16A0 + i) for i in range(64))
text = Path('notes.vault').read_text(encoding='utf-8')
pos = len(text) // 2
swapped = RUNES[(RUNES.index(text[pos]) + 1) % 64]
Path('tampered.vault').write_text(text[:pos] + swapped + text[pos+1:], encoding='utf-8')
print('changed one rune at position', pos)
"
```

The structure is still valid:

```bash
python viking.py check tampered.vault
```

But decryption refuses, even with the correct password:

```bash
python viking.py decrypt tampered.vault nope.txt
```

```text
Error: Wrong password, or the vault has been modified.
```

That is the authentication tag doing its job. You never get quietly corrupted plaintext back.

## Step 7 — Do it all without prompts

Every step so far asked you something. That is fine at a keyboard and useless in a script, so there is a way to supply the password from a file.

Write one:

```bash
printf 'A password of at least twenty characters\n' > my-key.txt
```

```powershell
Set-Content -Encoding utf8 my-key.txt 'A password of at least twenty characters'
```

Now run the same encrypt and decrypt with `--password-file`:

```bash
python viking.py encrypt notes.txt auto.vault --password-file my-key.txt
python viking.py decrypt auto.vault auto-out.txt --password-file my-key.txt
```

```text
Vault written to: auto.vault
Decrypted content written to: auto-out.txt
```

Neither command prompted. That is the whole difference — same vault format, same guarantees, no keyboard.

Two things worth noticing:

- **The password is still not on the command line.** Only the path is. It stays out of your shell history and out of anything watching running processes.
- **The 20-character minimum still applies.** A file is a way to deliver a password, not a way around the rules.

A keyfile from `--password-out` works here directly, because one trailing newline is stripped:

```bash
python viking.py decrypt notes.vault from-key.txt --password-file key.txt
```

> **Treat `my-key.txt` as seriously as the vault.** It holds the password in plain text, and unlike `--password-out` it has whatever permissions you gave it. Anyone who can read it can open the vault.

## What you learned

- **`encrypt` always prompts**, and an empty answer generates a password.
- **A fresh salt and nonce** mean the same file encrypts differently every time.
- **`check` is free** and needs no password — but proves only that a vault is well-formed.
- **`decrypt` is the only step that proves authenticity**, because only it validates the tag.
- **`--password-file` removes every prompt**, without ever putting the password on the command line.

## Clean up

```bash
rm notes.txt notes.vault tampered.vault recovered.txt key.txt
rm auto.vault auto-out.txt from-key.txt my-key.txt
```

On Windows, `rm` is an alias for `Remove-Item` and works the same way.

## Next steps

- [Automate with a password file](../how-to/automate-with-a-password-file.md) — scripts, CI and tests, building on step 7
- [Rotate a password](../how-to/rotate-a-password.md) — re-encrypt under a new one
- [Verify a vault](../how-to/verify-a-vault.md) — check a whole directory at once
- [Command-line reference](../reference/cli.md) — every flag and limit
- [Cryptographic design](../explanation/cryptographic-design.md) — why it is built this way
