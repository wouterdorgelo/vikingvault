# Publish the challenge

Generate the challenge ciphertext and publish it as `challenge.vault`.

The README carries a standing challenge: a page of text, encrypted, with the source public and the password withheld. The README links to `challenge.vault` rather than inlining it — this is how you produce that file.

> **Work outside the repository.** The plaintext and the password must never live in the project folder. A `.gitignore` entry does not keep a file out of a zip, a release asset, a backup or a hand-made copy — only absence does. `tools/check_docs.py` fails if either file reappears here.

## 1. Make a directory for the secrets

Anywhere outside the project. These commands use a sibling folder:

```bash
mkdir -p ../viking-vault-secrets
```

```powershell
New-Item -ItemType Directory -Force ..\viking-vault-secrets | Out-Null
```

## 2. Write the challenge text there

Roughly one page. Anything you are happy to see decrypted if the challenge is ever won. Keep it under 1,000,000 bytes — a page is nowhere near the limit.

```bash
printf 'Your challenge text goes here.\n' > ../viking-vault-secrets/challenge.txt
```

```powershell
Set-Content -Encoding utf8 ..\viking-vault-secrets\challenge.txt 'Your challenge text goes here.'
```

## 3. Generate the password, then encrypt

Use a generated password. **Never type your own** — the whole claim rests on 143 bits of entropy, and an invented phrase does not have it.

```bash
python -c "
import secrets, string
alphabet = string.ascii_letters + string.digits
print(''.join(secrets.choice(alphabet) for _ in range(24)))
" > ../viking-vault-secrets/challenge-key.txt

python viking.py encrypt ../viking-vault-secrets/challenge.txt challenge.vault \
    --password-file ../viking-vault-secrets/challenge-key.txt --force
```

That is the same alphabet and length Viking Vault generates internally. Using `--password-file` keeps the whole step unattended and writes nothing secret into the repository.

```text
Vault written to: challenge.vault
```

Only `challenge.vault` lands in the project. It is the one file meant to be published.

## 4. Record the format version

```bash
python viking.py check challenge.vault
```

```text
Format version:   1 (current)
```

Note that number. The README quote states it, and a mismatch there is a documentation error like any other.

## 5. Leave the ciphertext in its own file

`challenge.vault` sits in the repository root, and the README links to it. **Do not paste the runes into the README.**

One page of text produces about 4,000 runes across 50-odd lines. Inlining that would swamp a landing page, and — more importantly — a Markdown renderer that re-wraps or substitutes a character silently corrupts the challenge. A separate file is what challengers download, byte for byte, with nothing in between.

If the README's quote names a different format version than step 4 reported, fix the quote.

## 6. Verify what you published

Confirm the published file still decrypts with the password you stored:

```bash
python viking.py decrypt challenge.vault ../viking-vault-secrets/verify.txt \
    --password-file ../viking-vault-secrets/challenge-key.txt --force

cmp ../viking-vault-secrets/challenge.txt ../viking-vault-secrets/verify.txt \
    && echo "published vault matches the original"

rm ../viking-vault-secrets/verify.txt
```

Note that the comparison happens **outside** the repository, so no plaintext is ever written into it.

## 7. Confirm nothing leaked

```bash
python tools/check_docs.py
```

Among its checks are four about secrets: neither file is in the working tree, both are covered by `.gitignore`, git actually ignores them, and neither appears in any commit. All four must pass before you publish.

The CI workflow runs the same checks on every push, plus a scan of the full history.

## 8. Turn on private vulnerability reporting

The challenge invites people to break this, and [SECURITY.md](../../SECURITY.md)
tells them to report privately through GitHub. That channel does not exist on a
private repository — it appears only once the repository is public.

Enable it in the same breath as making the repository public, or the policy
points at a door that is not there:

**Settings → Security → Private vulnerability reporting → Enable**

Verify it took:

```bash
gh api repos/OWNER/REPO/private-vulnerability-reporting --jq '.enabled'
```

It must print `true`. Note the dedicated endpoint: this setting does **not**
appear under `security_and_analysis` on the repository object, so querying
there returns nothing whether it is on or off — which reads exactly like a
failure and is not one.

## 9. Store the secrets, and keep them

| File | Why it must stay private |
| --- | --- |
| `challenge-key.txt` | The password. Anyone with it opens the vault. |
| `challenge.txt` | The plaintext. Publishing it makes the challenge pointless. |

Move the secrets directory somewhere durable and offline — a password manager, an encrypted volume, a printed copy in a safe. **Keep them.** Without the password you cannot prove afterwards that the ciphertext held what you claimed it held.

If either file is ever exposed — committed, zipped, copied to a shared drive — treat the challenge as void. Generate a new password, re-encrypt from step 3, and publish the new `challenge.vault`. Rotating the key is cheap; a challenge whose answer is already out is worthless.

## What the challenge does and does not prove

The algorithm being public is deliberate — see Kerckhoffs's principle in the [threat model](../explanation/threat-model.md). But be accurate about the claim in the README: the challenge tests whether a 143-bit random key can be brute-forced, not whether an attacker is clever.

If someone succeeds, the cause will be outside the cipher: a leaked password, or a bug in this code. Both are worth learning about, and both are why publishing the source alongside is the point rather than a risk.
