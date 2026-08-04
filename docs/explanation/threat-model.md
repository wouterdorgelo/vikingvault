# Threat model

What Viking Vault protects, what it does not, and why the challenge proves less than it appears to. Be honest with yourself before you rely on it.

## What it protects

A vault at rest, against someone who has the file but not the password. That is the whole claim. Within it, the guarantees are strong:

- **Confidentiality.** AES-256-GCM under a key no one can derive without the password.
- **Integrity.** Any modification to the ciphertext, header, salt or nonce fails the authentication tag. You learn that the file changed; you never get quietly wrong plaintext back.
- **Offline guessing resistance.** Argon2id at 256 MiB makes each password guess expensive in a way that GPUs and ASICs cannot cheaply escape.

## What it does not protect against

### A weak or leaked password

All security rests on the password. Everything else is arithmetic around it.

A generated 24-character password carries about 143 bits of entropy and is beyond reach. A memorable phrase you invented is not, and no KDF cost fixes a password that appears in a wordlist. **Use the generated one.**

### Your machine being compromised

If an attacker can read your process memory while the tool runs, or log your keystrokes, encryption at rest does not help. They get the password or the key directly.

**Secrets are not wiped from memory.** Passwords and derived keys are ordinary Python objects. Python offers no reliable way to zero them — strings are immutable, the garbage collector may copy them, and the interpreter may keep interned copies. Assume a memory dump taken during or shortly after a run contains the key.

### The keyfile

`--password-out` writes the password in cleartext. The file is owner-only (`0600` on POSIX, an owner ACL on Windows), but that is the only barrier. Anyone who can read it can open the vault.

`--password-file` reads a password back, and there the permissions are whatever **you** gave the file. Viking Vault does not check them: it cannot distinguish a mode set by your secret manager from one set by carelessness, and refusing to run would break legitimate automation. Keeping that file private is your responsibility — see [automate with a password file](../how-to/automate-with-a-password-file.md).

Treat either file as equal in value to the plaintext. Store it somewhere other than beside the vault, and delete it when it is no longer needed.

What a password file does *not* do is put the secret on the command line. Only the path appears in `argv`, so the password stays out of shell history, process listings and CI logs — which is exactly why passing a password as an argument is never supported.

### The audit log

`--audit-log` writes a plain file that anyone with write access can edit, truncate or forge. There is no chained hash and no signature, so a record proves nothing against a local attacker — and neither does a missing one.

It is a diagnostic aid, not evidence. The name is the most dangerous thing about it: "audit log" suggests a trail you can rely on after an incident, and this is not that. Full detail in the [audit log reference](../reference/audit-log.md).

### Metadata

A vault reveals its approximate size — GCM does not hide plaintext length, and rune count maps directly back to byte count. It also reveals that it *is* a Viking Vault, from its magic bytes and its distinctive appearance.

If the existence or size of the message is the secret, this is the wrong tool.

### Deletion of the original

Viking Vault encrypts a copy. It never removes the source file, and it cannot scrub what your editor, backup software or filesystem journal already wrote elsewhere.

### A malicious build

Everything here assumes you are running the real `viking.py`. A modified copy could log passwords or weaken the KDF, and `self-test` would still pass if the attacker updated the vectors to match. Verify the source you run.

## The challenge

Viking Vault ships with a standing challenge: a page of text, encrypted, with the source public and the password withheld.

**The algorithm being public is the point.** Strong encryption must never depend on hiding the method — that is Kerckhoffs's principle, and a design that needs its internals kept quiet has already failed.

But be clear about what a successful challenge would and would not demonstrate. The challenge does not test "can AI break encryption". It tests whether a 143-bit random key can be brute-forced, and that answer has been settled for decades: no. Searching 2¹⁴³ keys, each requiring a full memory-hard Argon2id evaluation over 256 MiB, is infeasible by margins that dwarf any conceivable amount of computing power. No cleverness closes that gap, human or machine, because it is not a cleverness problem.

If someone does succeed, it will be because of a mistake **outside** the cipher — a weak or leaked password, or a bug in this code — not because they out-thought AES. That is the useful thing the challenge can surface, and it is worth surfacing.

## When to use something else

- **Sharing with other people** — this is a single-password tool with no key exchange. Use age or GnuPG.
- **Large files** — the limit is 1,000,000 bytes, and the whole plaintext is held in memory.
- **Files that must stay encrypted while in use** — use full-disk or filesystem-level encryption.
- **Hiding that a message exists** — see the metadata section above.
