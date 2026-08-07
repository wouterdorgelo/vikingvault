# Cryptographic design

Why Viking Vault is built the way it is. Read this to understand the reasoning; for exact values see the [vault format](../reference/vault-format.md).

If the vocabulary is new — KDF, salt, nonce, tag, AAD — start with [how the crypto works](how-the-crypto-works.md), which explains the terms and follows the data through the code. This page assumes them and argues the choices.

## Why Argon2id

Argon2id won the Password Hashing Competition, is specified in [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106), and is OWASP's first recommendation for password storage.

The property that matters here is that it is **memory-hard**. A password-derived key is only as strong as the cost of guessing passwords, and an attacker guessing offline brings hardware you do not have. A KDF that only burns CPU cycles is cheap to parallelise on a GPU or bake into an ASIC. Forcing each guess through 256 MiB of memory makes that hardware advantage collapse — memory is expensive to replicate, and bandwidth to it is the bottleneck.

Argon2id specifically is the hybrid mode: it starts with data-independent addressing, which resists side-channel observation, then switches to data-dependent addressing, which resists time-memory trade-offs. It is the variant to pick when you do not have a reason to pick another.

## Why these cost parameters

Version 1 uses **t=3, m=256 MiB, p=4**, which takes roughly 0.3–0.4 seconds per derivation on a modern desktop.

RFC 9106 gives two recommended options: t=1 with 2 GiB, or t=3 with 64 MiB. The chosen setting keeps the higher iteration count and raises the memory fourfold above the second option, while staying far below the first so the tool runs on ordinary laptops.

The trade-off is deliberate. Waiting a third of a second once per file is invisible to a person and multiplies an attacker's cost by the same factor across every guess they make. Pushing higher would start to hurt legitimate use — `rotate` derives two keys, and 256 MiB is already more memory than some small machines can spare comfortably.

## Why the header is authenticated

The header, salt and nonce are passed to AES-GCM as **Additional Authenticated Data**. They are not secret — they travel in the clear inside the vault — but they are covered by the authentication tag.

Without that binding, an attacker could edit the stored parameters. The natural attack is to rewrite the header to claim a much weaker KDF cost, hand the vault back, and let the victim's own tool derive a key that is cheap to brute-force.

Viking Vault closes this twice over:

1. **The header is re-derived, not read.** On decrypt, the version number selects a profile from a fixed table, and the stored header is compared byte for byte against the header that profile would produce. Anything else is rejected outright. The stored parameters never drive the derivation — they only have to match.
2. **The tag covers them anyway.** Even a header that survived step 1 could not be paired with someone else's ciphertext, because the AAD would differ and the tag would fail.

Step 1 alone would be enough, but step 2 costs nothing and means the check does not depend on the profile table being complete.

## Why a fresh salt per message

Every encryption draws a new 16-byte salt and a new 12-byte nonce.

The salt is what makes this safe. AES-GCM fails catastrophically if a key and nonce are ever reused for two different messages — an attacker who sees both can recover the XOR of the plaintexts and forge tags. With a random 12-byte nonce, birthday collisions become a real concern after enough messages under one key.

Because the key is derived from `password + salt`, and the salt is fresh, **every message uses a different key**. Two messages therefore never share a key at all, so nonce reuse across messages cannot happen even in principle. The nonce only has to be unique within a single key, and a single key encrypts exactly one message.

The cost is that each operation pays a full Argon2id derivation. That is the price of not having to reason about nonce management, and it is worth paying.

## Why runes

The rune encoding is **presentation, not protection**.

Base64 output is mapped onto the Unicode Runic block so a vault can be pasted into a chat message, a document or an email and stay recognisable as a single opaque blob. The mapping is a fixed, public, one-to-one substitution — anyone can reverse it by inspection, and it is documented in full in the [vault format](../reference/vault-format.md).

Treat a vault's runes exactly as you would treat its raw ciphertext. Nothing about them adds secrecy, and reasoning otherwise would be [security through obscurity](threat-model.md).

## What `check` proves, and what it does not

`check` and `decrypt` sit on opposite sides of a trust boundary. `check` reads only what the file claims about itself; `decrypt` is the first step that requires the key, and therefore the first that can detect tampering.

```mermaid
flowchart TD
    F[Vault file] --> R{Valid runes?}
    R -->|no| X1[Reject]
    R -->|yes| B{Valid base64?}
    B -->|no| X1
    B -->|yes| H{Header matches<br/>an approved profile?}
    H -->|no| X1
    H -->|yes| L{Length consistent?}
    L -->|no| X1
    L -->|yes| OK[check passes<br/>= well-formed]
    OK -.->|needs the password| K[Derive key<br/>Argon2id]
    K --> T{GCM tag valid?}
    T -->|no| X2[Wrong password,<br/>or modified vault]
    T -->|yes| PT[decrypt succeeds<br/>= authentic]

    style OK fill:#4a5568,color:#fff
    style PT fill:#2f855a,color:#fff
    style X1 fill:#9b2c2c,color:#fff
    style X2 fill:#9b2c2c,color:#fff
```

Everything above the dotted line is free — no key, no memory, no waiting. Everything below costs one Argon2id derivation and needs the password.

`verify` is the lower half without the write: it derives the key and validates the tag, then discards the plaintext. That is the cheapest honest answer to "has this been altered?", and the only one there is.

The practical consequence: **a tampered ciphertext passes `check`.** Flipping bits inside the ciphertext changes nothing about the runes, the base64, the header or the length. Only the tag catches it, and only `decrypt` checks the tag. `check` answers "can this build read this file at all?" — never "is this file unmodified?"

## What is not done

- **Secrets are not wiped from memory.** Passwords and keys are ordinary Python objects; the language gives no reliable way to zero them. See the [threat model](threat-model.md).
- **No key stretching beyond the KDF.** The Argon2id output is used directly as the AES key. There is one key and one purpose, so a derivation hierarchy would add nothing.
- **No compression.** Compressing before encrypting leaks information through the ciphertext length whenever an attacker can influence the plaintext.
