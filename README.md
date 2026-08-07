# Viking Vault

[![CI](https://github.com/wouterdorgelo/vikingvault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/wouterdorgelo/vikingvault/actions/workflows/ci.yml)

**Local, authenticated file encryption with rune-only output.**

Viking Vault encrypts a small file (or a short piece of text) under a password, authenticates it so any tampering is detected, and serializes the result as Elder Futhark runes (ᚠᚢᚦ…). Everything runs locally — nothing is sent anywhere.

- **KDF:** Argon2id (t=3, m=256 MiB, p=4) → 256-bit key
- **Cipher:** AES-256-GCM (authenticated encryption)
- **Binding:** header, salt and nonce are authenticated as Additional Authenticated Data
- **Output:** URL-safe base64 mapped onto 64 runes, stored as UTF-8

Vaults use **format version 1** — see the [vault format reference](docs/reference/vault-format.md).

## Requirements

Python **3.11+** and `cryptography==46.0.4` ([PyPI](https://pypi.org/project/cryptography/); Argon2id needs 44 or newer, linked against OpenSSL 3.2+), plus ~256 MiB of free memory per key derivation.

**Linux, macOS and Windows**, with one condition: Viking Vault only writes where it can make a file private, and it refuses rather than write a secret readable by others. On Windows that means a **local NTFS or ReFS** directory you have permission to re-permission — not FAT32 or exFAT, and not every network share or sandbox. Other platforms are refused outright. If a write is refused, the message says which of these it hit; see [error messages](docs/reference/errors.md#why-a-private-write-is-refused).

The script carries [PEP 723](https://peps.python.org/pep-0723/) metadata, so [`uv`](https://docs.astral.sh/uv/) installs the dependency for you — or install it yourself and use plain `python`:

```bash
uv run viking.py self-test
pip install "cryptography==46.0.4" && python viking.py self-test
```

## Quick start

```bash
# Encrypt a file, generate a strong password and save it to a keyfile
python viking.py encrypt secret.txt secret.vault --password-out key.txt

# Decrypt (you will be prompted for the password)
python viking.py decrypt secret.vault recovered.txt

# Re-encrypt under a fresh password
python viking.py rotate secret.vault rotated.vault --password-out new-key.txt

# Inspect without the password, or prove it still authenticates
python viking.py check secret.vault
python viking.py verify secret.vault
```

You are always prompted for a password; press **Enter** to have one generated. Add `--password-file key.txt` to run [unattended](docs/how-to/automate-with-a-password-file.md), or run `python viking.py` with no arguments for an interactive prompt.

## Documentation

Full documentation lives in [`docs/`](docs/README.md), organised by [Diátaxis](https://diataxis.fr/).

| I want to… | Go to |
| --- | --- |
| Learn the basics, step by step | [Your first vault](docs/tutorials/your-first-vault.md) |
| Get a specific task done | [How-to guides](docs/README.md#how-to-guides) |
| Look up a flag, limit or error | [Reference](docs/README.md#reference) |
| Understand why it works this way | [Explanation](docs/README.md#explanation) |

Read the [threat model](docs/explanation/threat-model.md) before trusting it with anything that matters.

## The Challenge

> Below is roughly one page of text, encrypted with Viking Vault format version 1. The full source is in this repository. The 24-character random password is **not** published. Decrypt the text. You may use anything — including AI.

The ciphertext is in [`challenge.vault`](challenge.vault). Verify it with `python viking.py check challenge.vault`.

The algorithm being public is by design. What the challenge does and does not prove is discussed in the [threat model](docs/explanation/threat-model.md); how to regenerate it is in [publish the challenge](docs/how-to/publish-the-challenge.md).

## Security

Found a weakness? Report it privately — see [SECURITY.md](SECURITY.md). That includes breaking the challenge.

## License

MIT — see [LICENSE.md](LICENSE.md).
