# Vault format

Byte-level specification of a Viking Vault file. This page owns every format fact; other pages link here rather than repeat them.

## Current version

Viking Vault writes **format version 1**. A vault records its version in the header, and each version pins one frozen set of parameters.

| Version | KDF | Cipher | Memory per derivation | Status |
| --- | --- | --- | --- | --- |
| 1 | Argon2id (t=3, m=256 MiB, p=4) | AES-256-GCM | ~256 MiB | Current |

The reasoning behind freezing a released profile lives in [format versioning](../explanation/format-versioning.md).

## Construction

A vault is built in four steps: derive a key from the password and a fresh salt, encrypt under AES-256-GCM, prepend the authenticated header, then map the bytes onto runes.

```mermaid
flowchart LR
    PT[Plaintext bytes] --> GCM
    PW[Password] --> KDF[Argon2id]
    SALT[Random salt<br/>16 bytes] --> KDF
    KDF -->|32-byte key| GCM[AES-256-GCM]
    NONCE[Random nonce<br/>12 bytes] --> GCM
    HDR[Header<br/>13 bytes] --> AAD
    SALT --> AAD
    NONCE --> AAD
    AAD[AAD] --> GCM
    GCM -->|ciphertext + 16-byte tag| PAY[Payload]
    AAD --> PAY
    PAY --> B64[base64url] --> RUNES[Rune text UTF-8]
```

In formula form:

```text
payload = header ‖ salt ‖ nonce ‖ ciphertext(+tag)
vault   = runes( base64url( payload ) )

AAD     = header ‖ salt ‖ nonce           (authenticated, not secret)
key     = Argon2id(password, salt, t=3, m=256 MiB, p=4) → 32 bytes
cipher  = AES-256-GCM(key, nonce, plaintext, AAD)
```

## Payload layout

| Section | Size | Notes |
| --- | --- | --- |
| Header | 13 bytes | Fixed; see below |
| Salt | 16 bytes | Fresh random per encryption |
| Nonce | 12 bytes | Fresh random per encryption |
| Ciphertext | Plaintext size | AES-256-GCM output |
| Tag | 16 bytes | GCM authentication tag, appended to the ciphertext |

Total overhead is **57 bytes** per vault, before rune expansion.

## Header

The header is packed big-endian with the struct format `>2sBBBBIBBB`, giving **13 bytes**. Every field is fixed by the profile — none of it is free input.

| Offset | Size | Type | Field | Value in version 1 |
| --- | --- | --- | --- | --- |
| 0 | 2 | `2s` | Magic | `VV` (`0x5656`) |
| 2 | 1 | `B` | Format version | `1` |
| 3 | 1 | `B` | KDF id | `1` (Argon2id) |
| 4 | 1 | `B` | AEAD id | `1` (AES-256-GCM) |
| 5 | 1 | `B` | Argon2id iterations (t) | `3` |
| 6 | 4 | `I` | Argon2id memory, KiB (m) | `262144` (256 MiB) |
| 10 | 1 | `B` | Argon2id lanes (p) | `4` |
| 11 | 1 | `B` | Salt length | `16` |
| 12 | 1 | `B` | Nonce length | `12` |

A version 1 header is therefore always these exact bytes:

```text
5656 01 01 01 03 00040000 04 10 0c
```

**The header is validated, not trusted.** On decrypt, Viking Vault looks up the profile by version number and compares the stored header byte for byte against the profile's own header. A vault that claims weakened Argon2id parameters is rejected with `The header contains unsupported cryptographic parameters.` — it is never used to drive the key derivation.

## Rune encoding

The payload is encoded as URL-safe base64 without padding, then each base64 character is mapped onto a rune from the Unicode Runic block.

Base64 character at alphabet index *n* maps to codepoint **U+16A0 + n**, covering **U+16A0 – U+16DF** (64 runes).

| Base64 | Rune | Codepoint | | Base64 | Rune | Codepoint |
| --- | --- | --- | --- | --- | --- | --- |
| `A` | ᚠ | U+16A0 | | `a` | ᚺ | U+16BA |
| `B` | ᚡ | U+16A1 | | `z` | ᛓ | U+16D3 |
| `C` | ᚢ | U+16A2 | | `0` | ᛔ | U+16D4 |
| `Z` | ᚹ | U+16B9 | | `9` | ᛝ | U+16DD |
| | | | | `-` | ᛞ | U+16DE |
| | | | | `_` | ᛟ | U+16DF |

The alphabet order is `A–Z`, `a–z`, `0–9`, `-`, `_`.

Runes are **presentation only**. They add no security — the mapping is public and reversible by inspection. See [cryptographic design](../explanation/cryptographic-design.md).

## File encoding

- The vault file is **UTF-8** text. Each rune occupies three UTF-8 bytes.
- Lines are wrapped at **80 characters** with a trailing newline.
- Whitespace is ignored when reading, so you can re-wrap or indent a vault freely.

## Self-test vector

`viking.py self-test` encrypts a fixed plaintext with a fixed salt and nonce for every released version, and compares the SHA-256 of the resulting rune text:

| Version | SHA-256 of the test vault |
| --- | --- |
| 1 | `1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf` |

These values only ever grow. Changing one means a released profile was altered — see [format versioning](../explanation/format-versioning.md).

## Deriving sizes

Vault size follows directly from the plaintext size, with no cryptography involved:

```text
payload = 13 + 16 + 12 + len(plaintext) + 16
runes   = (payload * 4 + 2) // 3
```

A 28-byte plaintext therefore yields an 85-byte payload and 114 runes, which is exactly what `viking.py check` reports.

The largest accepted plaintext is 1,000,000 bytes, giving a maximum of **1,333,410 runes**.
