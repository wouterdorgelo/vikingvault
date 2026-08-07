# How the crypto works

In one sentence: **your password is turned into a secret key, that key locks the
data behind a seal that makes tampering detectable, and the result is written out
as runes.** Everything else in the file exists to do that without losing or
leaking anything along the way.

This page is for someone reading `viking.py` for the first time. It explains the
vocabulary, then follows the data through the code in the order it actually
moves. It deliberately does not argue for any of the choices — that is
[cryptographic design](cryptographic-design.md) — and it quotes no sizes, because
those belong to the [vault format](../reference/vault-format.md).

## The vocabulary

**A password is not a key.** A password is something a person types: any length,
any characters, and far from random. A key is what the cipher needs: a fixed
block of bytes that must look completely random. Turning one into the other is a
job in itself, and it is the first thing that happens.

**A KDF** — key derivation function — does that conversion. Viking Vault uses
Argon2id. The point of a KDF is that it is *slow and memory-hungry on purpose*.
You pay the cost once, and it is barely noticeable. An attacker guessing
passwords pays it on every single guess, which is where it hurts. Why this KDF
and these settings: [why Argon2id](cryptographic-design.md#why-argon2id).

**A salt** is a chunk of randomness that goes into the KDF alongside the
password. Same password with a different salt produces a completely different
key. That is what stops two people who chose the same password from getting the
same key, and what makes precomputed lookup tables useless. A salt is *not
secret* — it is stored in plain sight inside the vault, because you need it to
derive the key again later.

**A nonce** — "number used once" — is a unique value handed to the cipher for
each encryption. Without it, encrypting the same text twice with the same key
would produce identical output. With AES-GCM, reusing a nonce under the same key
is worse than untidy; it breaks the cipher's guarantees outright. Like the salt,
it is stored in the open. How Viking Vault sidesteps the problem entirely:
[why a fresh salt per message](cryptographic-design.md#why-a-fresh-salt-per-message).

**An AEAD, and its tag.** AES-256-GCM is *authenticated* encryption: as well as
concealing the data, it produces a short **authentication tag** — a seal. On the
way back, the tag is checked before you are given anything. If the data or the
tag has been altered by even one bit, decryption fails and returns nothing at
all. That is the difference between "encrypted" and "encrypted and
tamper-evident", and it is why a wrong answer is never handed back as if it were
right.

**AAD** — additional authenticated data — is data that is *not* encrypted but
*is* covered by the tag. Viking Vault puts the header, the salt and the nonce in
there. They stay readable, which they must be, but they can no longer be
modified without breaking the seal:
[why the header is authenticated](cryptographic-design.md#why-the-header-is-authenticated).

## The two paths through the code

The functions that matter are few, and each direction is a short chain. Encryption
starts at `encrypt_bytes` and decryption at `decrypt_bytes`, and both funnel
through a single helper before touching the cipher.

```mermaid
flowchart TD
    E[encrypt_bytes] --> EM[_encrypt_with_material]
    EM --> BH[build_header]
    EM --> DK1[derive_key]
    EM --> ENC[AESGCM.encrypt]
    EM --> RE[rune_encode]

    D[decrypt_bytes] --> PV[_parse_vault]
    C[inspect_vault - the check command] --> PV
    PV --> RD[rune_decode]
    PV --> PH[parse_header]
    D --> DK2[derive_key]
    D --> DEC[AESGCM.decrypt]

    style EM fill:#2f855a,color:#fff
    style PV fill:#2b6cb0,color:#fff
```

Note that `check` and `decrypt` share `_parse_vault` and then part company. That
shared prefix is exactly what `check` can prove, and the part after it is
everything it cannot.

## The encrypt path

`encrypt_bytes` does the checking and the coin-flipping:

1. **Refuse bad input early.** Oversized plaintext and unusable passwords raise a
   `VaultError` before any work happens. Note that the minimum password length is
   enforced here, when *creating* — `validate_password` takes a `creating` flag,
   and opening an existing vault does not re-apply a rule that may not have
   existed when it was written.
2. **Pick a profile.** A `CryptoProfile` is a frozen bundle of parameters
   belonging to one format version, looked up in `PROFILES`. Parameters are never
   chosen ad hoc; they are chosen by version, once, and then frozen forever
   ([format versioning](format-versioning.md)).
3. **Draw fresh randomness** for the salt and the nonce with
   `secrets.token_bytes`. `secrets`, not `random` — the latter is predictable and
   would be a real vulnerability here.

It then hands off to `_encrypt_with_material`, which is the deterministic part —
given the same inputs it always produces the same output, which is what lets
`self-test` check it against a fixed vector:

4. **Build the header** with `build_header`, packing the profile's parameters
   into a fixed-size block with `struct.pack`. Think of it as the label on the
   jar.
5. **Assemble the AAD**: `header + salt + nonce`. The not-secret-but-sealed part.
6. **Derive the key** with `derive_key`, which runs Argon2id over the password
   and the salt.
7. **Encrypt** with `AESGCM(key).encrypt(nonce, plaintext, aad)`. The returned
   ciphertext already has the tag appended.
8. **Serialise** with `rune_encode(aad + ciphertext)` — the header, salt, nonce
   and sealed ciphertext go out as one block.

So the stored order is header, then salt, then nonce, then ciphertext. The salt
and nonce sit there in the open on purpose: they are not secrets, and without
them the file could never be opened again. The exact sizes and the byte-level
layout are in the [vault format](../reference/vault-format.md#payload-layout).

### The rune encoding

`rune_encode` is two steps: standard URL-safe base64 to get from bytes to safe
text characters, then `str.translate` to swap each base64 character for a rune.
The tables are built once with `str.maketrans`, and `rune_decode` reverses them.

This is cosmetic. It adds no security whatsoever, and the mapping is published in
full in the [vault format](../reference/vault-format.md#rune-encoding). Treat a
vault's runes exactly as you would treat raw ciphertext:
[why runes](cryptographic-design.md#why-runes).

## The decrypt path

`decrypt_bytes` runs the same route backwards, but the first move is a single
call to `_parse_vault`, which does the decoding *and* the structural validation
together:

1. **`rune_decode`** turns runes back into bytes: it tolerates a stray
   byte-order mark and any whitespace you introduced by re-wrapping the file,
   bounds the input size before and after cleaning, rejects any character that is
   not a rune, restores the base64 padding, and decodes strictly.
2. **`parse_header`** resolves the header — and this is the subtle part worth
   slowing down for. It reads the *version number*, looks the profile up in
   `PROFILES`, then **rebuilds what that profile's header must look like and
   compares the stored bytes against it.** The stored parameters never drive
   anything. A file claiming cheap KDF settings is not obeyed and then regretted;
   it simply fails to match, and is rejected.
3. **Length consistency** is checked against the profile before anything
   expensive happens.

Back in `decrypt_bytes`:

4. **Slice out** the salt, nonce and ciphertext at the offsets the profile
   specifies, and rebuild the same `aad` the encrypting side used.
5. **Re-derive the key** from the password and the *stored* salt.
6. **Decrypt and verify** with `AESGCM(key).decrypt(...)`. If the seal does not
   check out, the library raises `InvalidTag`, and the code turns it into a
   readable `VaultError`.

The critical property is in step 6: when something is wrong you get **nothing**,
rather than plausible-looking wrong data.

### Why one message covers two problems

A wrong password and a modified file produce the same error:
`Wrong password, or the vault has been modified.` That is deliberate. The tag
check cannot distinguish them anyway — a wrong key and altered bytes both simply
fail to authenticate — and reporting which one it was would tell an attacker
whether they had guessed the password correctly. Working out which it is in
practice is a task, not an error message:
[diagnose a failed decrypt](../how-to/diagnose-a-failed-decrypt.md).

## The 70% that is not cryptography

Most of `viking.py` is not the code above. The cipher is the easy part; the hard
part is getting a secret onto a disk without overwriting something, leaving a
half-written file, or making it readable by the wrong account.

Nothing is written in place: data goes to a temporary file in the same directory,
gets locked down *before* any bytes are written, is flushed to disk, and only
then replaces the target. Files holding secrets are created private and then read
back to confirm it actually took, because some filesystems accept a permission
change and quietly discard it. Every path is checked without following symlinks,
and validated on the open file descriptor rather than on the name, so it cannot
be swapped out underneath. Before any of that — and before any key derivation —
the `preflight_*` functions check that the source, target, password file and
audit log are not secretly the same file, so a bad command costs nothing and
leaves nothing behind.

All of it is explained in [operational safety](operational-safety.md), which owns
the subject. It is worth reading: those are the failure modes that actually bite.

## The self-test

`run_self_test` encrypts a fixed plaintext with a fixed salt and nonce for every
released format version and compares the digest of the result against a stored
value. It also checks a full round trip, and that a deliberately corrupted vault
is rejected.

If a stored digest ever stops matching, the answer is never to update it. It
means a released profile changed, and every vault written with that version has
already become unreadable — see
[format versioning](format-versioning.md#the-self-test-vectors).

## Further reading

Viking Vault is a small tool built from standard parts. If you want to go
further, these are where the parts come from.

**The primitives**

- [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106) — the Argon2 specification,
  including the reasoning behind the recommended parameter sets.
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final) — the GCM mode
  of operation, where the tag and the nonce-reuse warnings come from.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  and [Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
  — practical, current, and short.

**Real tools that solve the real version of this problem**

- [age](https://age-encryption.org/) — a modern file encryption tool with a
  deliberately small feature set. Read its spec next to
  [the vault format](../reference/vault-format.md); the resemblances and the
  differences are both instructive.
- [libsodium](https://doc.libsodium.org/) — the library most projects should
  reach for, and its documentation is an education on its own.

**On writing it down**

- [Diátaxis](https://diataxis.fr/) — the framework these docs are organised by,
  and the reason this page explains rather than instructs.

Then read [the threat model](threat-model.md), which is the honest account of
what this tool does not do.
