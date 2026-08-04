# Add a format version

Change the cryptographic parameters without breaking a single existing vault.

> **Read this first.** Never edit an entry in `PROFILES` that has been released. A vault can only be opened with the exact parameters it was written with, and the header check is byte-exact — editing a released profile makes every vault of that version permanently undecryptable. This has happened before; the story is in [format versioning](../explanation/format-versioning.md).

## 1. Add the profile

Add a new entry to `PROFILES` in `viking.py`. Leave every existing entry untouched.

```python
PROFILES: Final[dict[int, CryptoProfile]] = {
    1: CryptoProfile(
        version=1,
        kdf_id=KDF_ARGON2ID,
        aead_id=AEAD_AES256_GCM,
        argon2_iterations=3,
        argon2_memory_kib=262_144,  # 256 MiB
        argon2_lanes=4,
        salt_len=16,
        nonce_len=12,
    ),
    # Version 2 doubles the Argon2id memory to 512 MiB.
    2: CryptoProfile(
        version=2,
        kdf_id=KDF_ARGON2ID,
        aead_id=AEAD_AES256_GCM,
        argon2_iterations=3,
        argon2_memory_kib=524_288,  # 512 MiB
        argon2_lanes=4,
        salt_len=16,
        nonce_len=12,
    ),
}
```

The `version` field must equal the dictionary key. Values must fit the header layout — see [vault format](../reference/vault-format.md).

## 2. Make it current

```python
CURRENT_FORMAT_VERSION: Final = 2
```

New vaults now use version 2. Version 1 vaults keep opening, because `parse_header` resolves them to their own profile.

## 3. Add a self-test vector

Add a line to `SELF_TEST_VECTORS`. **Add — do not edit.** Use a placeholder for now:

```python
SELF_TEST_VECTORS: Final[dict[int, str]] = {
    1: "1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf",
    2: "REPLACE_ME",
}
```

## 4. Compute the real hash

Never guess this value or copy it from anywhere. Derive it from the code you just wrote:

```bash
python -c "
import hashlib, importlib.util, sys
spec = importlib.util.spec_from_file_location('vv', 'viking.py')
m = importlib.util.module_from_spec(spec); sys.modules['vv'] = m
spec.loader.exec_module(m)
pw = 'VikingVault-Test-Password-2026'
pt = b'Viking Vault fixed profile test\x00\xff'
for v, p in sorted(m.PROFILES.items()):
    vault = m._encrypt_with_material(
        pt, pw, p, bytes(range(p.salt_len)), bytes(range(32, 32 + p.nonce_len))
    )
    print(v, hashlib.sha256(vault.encode()).hexdigest())
"
```

Paste the new version's hash over `REPLACE_ME`.

**The hash printed for version 1 must be unchanged.** If it is not, you edited a released profile — go back to step 1.

## 5. Run the self-test

```bash
python viking.py self-test
```

```text
Format version 1: SHA-256 1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf
Format version 2 (current): SHA-256 <the new hash>
Self-test passed.
```

Both versions must pass. If version 1 fails with `Fixed test vector for format version 1 differs`, **do not update its hash** — restore the profile instead.

## 6. Confirm old vaults still open

The self-test proves the code is self-consistent. This proves compatibility with files that already exist:

```bash
python viking.py check some-old.vault
python viking.py decrypt some-old.vault out.txt
```

`check` should still report `Format version: 1` — without `(current)` — and `decrypt` should succeed.

## 7. Update the documentation

| File | What to change |
| --- | --- |
| `docs/reference/vault-format.md` | Add a row to the version table and to the self-test vector table |
| `docs/explanation/cryptographic-design.md` | Explain why the new parameters were chosen |
| `README.md` | Update the KDF summary line if the current parameters changed |

## 8. Verify the docs match the code

```bash
python tools/check_docs.py
```

This catches a version added to the code but missing from the documentation.

## What you do not need to do

- **No migration.** Old vaults keep working indefinitely.
- **No conversion tool.** `rotate` already re-encrypts under the current version.
- **No bump of `CURRENT_FORMAT_VERSION` for unrelated changes.** The format version describes the vault layout and parameters, not the application. That is `APP_VERSION`.
