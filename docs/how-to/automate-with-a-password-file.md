# Automate with a password file

Run `encrypt`, `decrypt` and `rotate` without a single prompt — in scripts, CI, scheduled jobs, or your own tests.

Every command that needs a password accepts `--password-file`, which reads it from a file. The password itself never enters `argv`, so it stays out of shell history, process listings and CI logs. Only the path is visible.

## Encrypt and decrypt

```bash
printf 'A password of at least twenty characters\n' > key.txt

python viking.py encrypt notes.txt notes.vault --password-file key.txt
python viking.py decrypt notes.vault recovered.txt --password-file key.txt
```

```powershell
Set-Content -Encoding utf8 key.txt 'A password of at least twenty characters'
```

Neither command prompts. A supplied password still has to be at least 20 characters — the file is a delivery mechanism, not an exemption.

## Reuse a generated keyfile

`--password-out` writes exactly one trailing newline, and `--password-file` strips exactly one. A keyfile therefore feeds straight back in with no massaging:

```bash
python viking.py encrypt notes.txt notes.vault --password-out key.txt
python viking.py decrypt notes.vault recovered.txt --password-file key.txt
```

The first command still prompts once — press Enter to generate. Everything after it is unattended.

## Rotate unattended

Rotation needs two passwords, so it takes two files:

```bash
python viking.py rotate secret.vault --in-place \
    --password-file old-key.txt --new-password-file new-key.txt
```

The two files must be different. Pointing both at one file would rotate to the same password, which Viking Vault rejects rather than silently accept.

To rotate to a *generated* password without prompting, you cannot — generation always asks first. Generate the password yourself and write it to a file:

```bash
python -c "
import secrets, string
alphabet = string.ascii_letters + string.digits
print(''.join(secrets.choice(alphabet) for _ in range(24)))
" > new-key.txt
```

That is the same alphabet and length Viking Vault uses internally: 24 characters, about 143 bits.

## Use it in tests

This is what makes the tool testable end to end. A round-trip check with no console interaction:

```bash
set -e
printf 'test-password-at-least-twenty-chars\n' > /tmp/key.txt
printf 'hello runes' > /tmp/in.txt

python viking.py encrypt /tmp/in.txt /tmp/test.vault --password-file /tmp/key.txt
python viking.py check /tmp/test.vault
python viking.py decrypt /tmp/test.vault /tmp/out.txt --password-file /tmp/key.txt
cmp /tmp/in.txt /tmp/out.txt && echo "round-trip OK"
```

Exit codes make this scriptable: `0` on success, `1` on any expected failure, `2` on a usage error. Full table in the [CLI reference](../reference/cli.md#exit-codes).

## File format rules

| Rule | Detail |
| --- | --- |
| Encoding | UTF-8. Anything else is rejected. |
| Lines | Exactly one. A password cannot contain a newline. |
| Trailing newline | One is stripped, `\n` or `\r\n`. So `printf 'pw\n'`, `printf 'pw'`, and a file written by Python's `print()` on Windows all work. |
| Other whitespace | Preserved — it may be part of the password. |
| Maximum size | 1,024 bytes plus its newline. |

## Keep the file safe

**A password file is as sensitive as the vault it opens.** It holds the secret in cleartext, and unlike `--password-out` — which restricts permissions as it writes — a file you create yourself gets whatever permissions you gave it.

- **Restrict it.** `chmod 600 key.txt` on POSIX; on Windows, remove inherited permissions with `icacls key.txt /inheritance:r /grant:r "$env:USERNAME:(F)"`.
- **Keep it out of the repository.** The shipped `.gitignore` covers `*key*.txt` and `*password*.txt`, but check before you commit.
- **Prefer a secret manager in CI.** Have the runner write the file at the start of the job and delete it at the end, rather than storing it anywhere persistent.
- **Delete it when done.** The password remains valid until you [rotate](rotate-a-password.md).

Viking Vault deliberately does not check the file's permissions. It cannot know whether a mode came from your secret manager or from carelessness, and refusing to run would break legitimate setups. The judgement is yours — see the [threat model](../explanation/threat-model.md).
