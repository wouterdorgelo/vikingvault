# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Viking Vault is a single-file Python tool that encrypts a file under a password (Argon2id → AES-256-GCM) and serializes the result as Elder Futhark runes. See [README.md](README.md) for what it does and [docs/README.md](docs/README.md) for the full documentation map — do not restate either here.

## Commands

```bash
pip install -r requirements-dev.txt

# The four gates. All must pass before committing; all four run in CI on
# Linux, macOS and Windows.
python -m unittest discover -s tests -t .
python viking.py self-test
python tools/check_docs.py
python viking.py check challenge.vault
```

Run one test class or method:

```bash
python -m unittest tests.test_viking.AtomicWriteTests -v
python -m unittest tests.test_viking.PreflightTests.test_encrypt_rejects_shared_roles
```

Coverage is measured locally and deliberately not enforced — the commands and the reasoning are in [docs/README.md#conventions](docs/README.md#conventions).

`tests/test_check_docs.py` copies the whole project into a temp dir and runs `git init` per test class, so it is the slow half of the suite; run `python -m unittest tests.test_viking` alone while iterating on `viking.py`.

## Architecture

**`viking.py` is the entire product.** No package, no modules — the PEP 723 header makes it `uv run`-able as a script. It reads top to bottom in layers, and the layer boundaries matter more than the function names:

1. **Constants and `CryptoProfile` / `PROFILES`** — one frozen dataclass per released format version, keyed by the version byte the vault header carries. `CURRENT_FORMAT_VERSION` picks the one used for new vaults; decryption looks up whatever the header says.
2. **Crypto core** — `build_header`/`parse_header`, `derive_key`, `encrypt_bytes`/`decrypt_bytes`. The header, salt and nonce are passed to AES-GCM as AAD, so a tampered header fails authentication rather than silently selecting different parameters.
3. **Rune codec** — URL-safe base64 (`B64`) translated character-for-character onto `RUNES` (U+16A0 + 0..63) via `str.maketrans`. A vault file is UTF-8 rune text, nothing else.
4. **Path validation and the preflight matrix** — `validate_source_file` / `validate_target_file` / `validate_audit_path` / `ensure_paths_distinct`, composed into `preflight_encrypt_paths`, `preflight_decrypt_paths`, `preflight_read_paths`, `preflight_rotate_paths`. Every path rule is checked *before* any key derivation or write, so a bad invocation costs no 256 MiB Argon2 run and leaves nothing half-written. New flags that name a file must be threaded through the matching preflight function — that is where the "these two files must not be the same" rules live.
5. **Private-file writing** — `secure_file_permissions` and, on Windows, a ~350-line `ctypes` layer (`_windows_open_private`, `_windows_private_acl`, `_windows_assert_private`) that builds a protected DACL directly against advapi32. This exists because the tool refuses to write a secret that others can read, and it must do so **without spawning `icacls` or anything else** — `check_docs.py` fails the build if `viking.py` imports `subprocess` again.
6. **Atomic writes** — `_open_private_temp` → write → `_commit_temp_file`, i.e. a private temp file in the target directory, fsync, then rename over the target. Nothing is written in place.
7. **Command implementations, then `build_parser` / `run_cli`, then `run_interactive`** for the no-argument prompt flow.

**`tools/check_docs.py` is a build gate, not a helper.** It imports `viking.py`, walks its AST and argparse internals, and asserts that the docs still match: constants quoted verbatim, no stale KDF string or SHA-256 anywhere in any `*.md`, every subcommand/option/mutually-exclusive-group/exit-code documented in its own section, every `VaultError` message present as a complete row in `docs/reference/errors.md`, every relative link and anchor resolving, and no secret in the tree, in `.gitignore`, in the index or in history. Adding a flag, an error message or an exit code without touching `docs/reference/` breaks CI.

**`tests/test_check_docs.py` tests the gate by mutation, not by coverage.** The `MUTATIONS` table breaks one thing in a project copy and asserts the check named for it goes `FAIL`. `CoverageMapTests` then asserts that *every* check the tool emits is either proven by a mutation or listed in `COVERED_BY_FAMILY` with a reason. So a new check in `check_docs.py` fails the suite until it gets a mutation or an explicit exemption entry.

**`tests/test_viking.py`** registers a deliberately cheap Argon2 profile (`FAST_PROFILE`, version 99, 8 MiB) in `setUp` and monkeypatches `encrypt_bytes`, because the shipped 256 MiB profile would dominate the runtime. Set `fast_kdf = False` on a test class to exercise the real parameters — `ShippedProfileTests` does exactly that, on purpose.

## Invariants

- **Never modify a released entry in `PROFILES`.** Existing vaults resolve their parameters by version byte; changing them makes those vaults undecryptable. Add a new version instead — see [docs/how-to/add-a-format-version.md](docs/how-to/add-a-format-version.md).
- **Never edit an existing value in `SELF_TEST_VECTORS`.** If the self-test needs a changed hash to pass, a released profile was altered. Restore the profile; only ever *add* an entry alongside a new version.
- **`cryptography==46.0.4` is pinned in three places** — the PEP 723 header of `viking.py`, `requirements-dev.txt`, and `README.md`. `check_docs.py` fails if they disagree, so bump all three together.
- **Passwords are never command-line arguments**, only prompted, generated, or read from `--password-file`.
- **The challenge plaintext and password live outside the repository.** `challenge.txt` and `challenge-key.txt` must not exist anywhere in the tree at any depth — an ignore rule is not enough, and CI scans the full history for them.
- **The documentation conventions in [docs/README.md#conventions](docs/README.md#conventions) are enforced by `check_docs.py`, not advisory.** Read them before editing any `*.md` — including this file.
