#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==46.0.4"]
# ///

"""Viking Vault: local authenticated encryption with rune-only output.

Cryptographic design:
- Argon2id derives a 256-bit key from the password.
- AES-256-GCM encrypts and authenticates the data.
- Header, salt and nonce are bound as Additional Authenticated Data (AAD).
- Approved immutable profiles preserve backwards compatibility.
- The serialized vault is always UTF-8 rune text.

Examples:
    python viking.py encrypt input.txt output.vault --password-out key.txt
    python viking.py decrypt output.vault recovered.txt
    python viking.py decrypt output.vault recovered.txt --password-file key.txt
    python viking.py rotate output.vault rotated.vault --password-out new-key.txt
    python viking.py rotate output.vault --in-place --show-password
    python viking.py check output.vault
    python viking.py verify output.vault --password-file key.txt
    python viking.py self-test

Passwords are never accepted as command-line arguments.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ctypes
import errno
import hashlib
import json
import os
import secrets
import shutil
import stat
import string
import struct
import sys
import tempfile
import textwrap
from dataclasses import dataclass
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

APP_NAME: Final = "Viking Vault"
APP_VERSION: Final = "4.1.0"
MAGIC: Final = b"VV"
KDF_ARGON2ID: Final = 1
AEAD_AES256_GCM: Final = 1
KEY_LEN: Final = 32
TAG_LEN: Final = 16
MAX_PLAINTEXT_BYTES: Final = 1_000_000
MAX_PASSWORD_BYTES: Final = 1_024
MIN_MANUAL_PASSWORD_CHARS: Final = 20
GENERATED_PASSWORD_LENGTH: Final = 24
WRITE_SAFETY_MARGIN: Final = 1_048_576

# magic, version, KDF id, AEAD id, Argon2 iterations, Argon2 memory (KiB),
# Argon2 lanes, salt length, nonce length
HEADER_FORMAT: Final = ">2sBBBBIBBB"
HEADER_LEN: Final = struct.calcsize(HEADER_FORMAT)

B64: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
RUNES: Final = "".join(chr(0x16A0 + i) for i in range(64))
RUNE_SET: Final = frozenset(RUNES)

# Byte-order mark. Not a rune; some editors prepend one on save.
BOM: Final = chr(0xFEFF)
TO_RUNES: Final = str.maketrans(B64, RUNES)
FROM_RUNES: Final = str.maketrans(RUNES, B64)


@dataclass(frozen=True)
class CryptoProfile:
    """Immutable parameters belonging to one vault-format version."""

    version: int
    kdf_id: int
    aead_id: int
    argon2_iterations: int
    argon2_memory_kib: int
    argon2_lanes: int
    salt_len: int
    nonce_len: int


# Never modify an existing released profile. Add a new version instead.
# A vault stores its version in the header; decryption looks the profile up
# here, so old vaults keep working only as long as their entry stays untouched.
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
}
CURRENT_FORMAT_VERSION: Final = 1

# SHA-256 of the fixed self-test vault, per released format version.
#
# Only ever ADD an entry here, when a new profile is added. If an existing
# value has to be changed to make the self-test pass, that is not a stale
# constant: it means a released profile was altered, and every vault already
# written with that version has become undecryptable. Restore the profile
# instead of updating the hash. A deliberate parameter change is never a
# reason to edit a line here -- it is a reason to add one.
SELF_TEST_VECTORS: Final[dict[int, str]] = {
    1: "1cd2f2a6957f8ba170b8572a34ae13b271e2042bf9cc644b833bb100ce34d8bf",
}


class VaultError(ValueError):
    """Expected user-facing failure."""


def build_header(profile: CryptoProfile) -> bytes:
    return struct.pack(
        HEADER_FORMAT,
        MAGIC,
        profile.version,
        profile.kdf_id,
        profile.aead_id,
        profile.argon2_iterations,
        profile.argon2_memory_kib,
        profile.argon2_lanes,
        profile.salt_len,
        profile.nonce_len,
    )


def parse_header(header: bytes) -> CryptoProfile:
    """Resolve a header to an approved profile without trusting free parameters."""
    if len(header) != HEADER_LEN:
        raise VaultError("Invalid Viking Vault header.")

    try:
        values = struct.unpack(HEADER_FORMAT, header)
    except struct.error as exc:
        raise VaultError("Invalid Viking Vault header.") from exc

    magic, version, *_ = values
    if magic != MAGIC:
        raise VaultError("This is not a Viking Vault file.")

    profile = PROFILES.get(version)
    if profile is None:
        raise VaultError(f"Viking Vault format version {version} is not supported.")

    if header != build_header(profile):
        raise VaultError("The header contains unsupported cryptographic parameters.")

    return profile


def describe_kdf(profile: CryptoProfile) -> str:
    if profile.kdf_id == KDF_ARGON2ID:
        return (
            f"Argon2id (t={profile.argon2_iterations}, "
            f"m={profile.argon2_memory_kib // 1024} MiB, "
            f"p={profile.argon2_lanes})"
        )
    return f"unknown KDF id {profile.kdf_id}"


def describe_aead(profile: CryptoProfile) -> str:
    if profile.aead_id == AEAD_AES256_GCM:
        return "AES-256-GCM"
    return f"unknown AEAD id {profile.aead_id}"


def validate_password(password: str, *, creating: bool) -> bytes:
    raw = password.encode("utf-8")
    if not raw:
        raise VaultError("The password must not be empty.")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise VaultError("The password is too long.")
    if creating and len(password) < MIN_MANUAL_PASSWORD_CHARS:
        raise VaultError(
            f"Use at least {MIN_MANUAL_PASSWORD_CHARS} characters, "
            "or let a random password be generated."
        )
    return raw


def generate_password(length: int = GENERATED_PASSWORD_LENGTH) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def derive_key(password: str, salt: bytes, profile: CryptoProfile) -> bytes:
    if len(salt) != profile.salt_len:
        raise VaultError("Invalid salt length.")
    if profile.kdf_id != KDF_ARGON2ID:
        raise VaultError(f"Unsupported key derivation function id {profile.kdf_id}.")

    raw = validate_password(password, creating=False)
    try:
        return Argon2id(
            salt=salt,
            length=KEY_LEN,
            iterations=profile.argon2_iterations,
            lanes=profile.argon2_lanes,
            memory_cost=profile.argon2_memory_kib,
        ).derive(raw)
    except UnsupportedAlgorithm as exc:
        raise VaultError(
            "Argon2id is unavailable in this build. It requires cryptography 44 "
            "or newer, linked against OpenSSL 3.2 or newer."
        ) from exc


def rune_encode(data: bytes) -> str:
    encoded = base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    return encoded.translate(TO_RUNES)


def max_payload_bytes() -> int:
    return max(
        HEADER_LEN
        + profile.salt_len
        + profile.nonce_len
        + MAX_PLAINTEXT_BYTES
        + TAG_LEN
        for profile in PROFILES.values()
    )


def max_rune_characters() -> int:
    return (max_payload_bytes() * 4 + 2) // 3


def rune_decode(text: str) -> bytes:
    # A UTF-8 BOM survives a round trip through an editor -- Notepad adds one
    # on save. It is not a rune, but reporting the whole vault as invalid
    # sends the reader looking for the wrong problem, so drop it.
    text = text.lstrip(BOM)

    # Formatting whitespace is accepted, but both raw and cleaned input are bounded.
    if len(text) > max_rune_characters() * 2:
        raise VaultError("The rune input is too large.")

    clean = "".join(text.split())
    if not clean or len(clean) > max_rune_characters():
        raise VaultError("The rune input has an invalid length.")
    if any(char not in RUNE_SET for char in clean):
        raise VaultError("The input contains invalid runes.")

    encoded = clean.translate(FROM_RUNES)
    encoded += "=" * (-len(encoded) % 4)
    try:
        return base64.b64decode(
            encoded.encode("ascii"), altchars=b"-_", validate=True
        )
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise VaultError("The rune text is malformed.") from exc


def _encrypt_with_material(
    plaintext: bytes,
    password: str,
    profile: CryptoProfile,
    salt: bytes,
    nonce: bytes,
) -> str:
    """Internal deterministic primitive used by encryption and fixed self-tests."""
    if len(salt) != profile.salt_len or len(nonce) != profile.nonce_len:
        raise VaultError("Invalid cryptographic material length.")

    header = build_header(profile)
    aad = header + salt + nonce
    key = derive_key(password, salt, profile)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return rune_encode(aad + ciphertext)


def encrypt_bytes(
    plaintext: bytes, password: str, *, version: int = CURRENT_FORMAT_VERSION
) -> str:
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise VaultError(f"The input is larger than {MAX_PLAINTEXT_BYTES:,} bytes.")
    validate_password(password, creating=True)

    profile = PROFILES.get(version)
    if profile is None:
        raise VaultError(f"Viking Vault format version {version} is not supported.")

    return _encrypt_with_material(
        plaintext,
        password,
        profile,
        secrets.token_bytes(profile.salt_len),
        secrets.token_bytes(profile.nonce_len),
    )


def _parse_vault(runes: str) -> tuple[bytes, CryptoProfile]:
    """Decode and structurally validate a vault, without needing the password."""
    payload = rune_decode(runes)
    if len(payload) < HEADER_LEN:
        raise VaultError("The Viking Vault content is incomplete.")

    profile = parse_header(payload[:HEADER_LEN])

    minimum = HEADER_LEN + profile.salt_len + profile.nonce_len + TAG_LEN
    maximum = minimum + MAX_PLAINTEXT_BYTES
    if not minimum <= len(payload) <= maximum:
        raise VaultError("The Viking Vault content has an invalid length.")

    return payload, profile


@dataclass(frozen=True)
class VaultInspection:
    """What can be established about a vault without the password."""

    profile: CryptoProfile
    rune_characters: int
    payload_bytes: int
    plaintext_bytes: int


def inspect_vault(runes: str) -> VaultInspection:
    """Validate a vault's structure without deriving a key.

    This proves the vault is well-formed and claims an approved profile. It
    does NOT prove authenticity: the GCM tag can only be checked with the key,
    and the key can only come from the password.
    """
    payload, profile = _parse_vault(runes)
    overhead = HEADER_LEN + profile.salt_len + profile.nonce_len + TAG_LEN
    return VaultInspection(
        profile=profile,
        rune_characters=len("".join(runes.split())),
        payload_bytes=len(payload),
        plaintext_bytes=len(payload) - overhead,
    )


def decrypt_bytes(runes: str, password: str) -> bytes:
    payload, profile = _parse_vault(runes)

    header = payload[:HEADER_LEN]
    salt_start = HEADER_LEN
    nonce_start = salt_start + profile.salt_len
    ciphertext_start = nonce_start + profile.nonce_len
    salt = payload[salt_start:nonce_start]
    nonce = payload[nonce_start:ciphertext_start]
    ciphertext = payload[ciphertext_start:]
    aad = header + salt + nonce

    try:
        key = derive_key(password, salt, profile)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultError("Wrong password, or the vault has been modified.") from exc


def _is_reparse_point(file_stat: os.stat_result) -> bool:
    attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(getattr(file_stat, "st_file_attributes", 0) & attribute)


def _reject_symlink_or_reparse(path: Path, file_stat: os.stat_result) -> None:
    if stat.S_ISLNK(file_stat.st_mode) or _is_reparse_point(file_stat):
        raise VaultError(f"Symlinks and reparse points are not allowed: '{path}'.")


def validate_source_file(path: Path) -> Path:
    path = path.expanduser()
    try:
        file_stat = path.lstat()
    except FileNotFoundError as exc:
        raise VaultError(f"Source file '{path}' does not exist.") from exc
    except OSError as exc:
        raise VaultError(f"Cannot inspect source file '{path}': {exc}") from exc

    _reject_symlink_or_reparse(path, file_stat)
    if not stat.S_ISREG(file_stat.st_mode):
        raise VaultError(f"Source '{path}' is not a regular file.")
    return path


def validate_parent_directory(path: Path) -> Path:
    parent = path.expanduser().parent
    try:
        parent_stat = parent.lstat()
    except FileNotFoundError as exc:
        raise VaultError(f"Directory '{parent}' does not exist.") from exc
    except OSError as exc:
        raise VaultError(f"Cannot inspect directory '{parent}': {exc}") from exc

    _reject_symlink_or_reparse(parent, parent_stat)
    if not stat.S_ISDIR(parent_stat.st_mode):
        raise VaultError(f"'{parent}' is not a directory.")
    return parent


def validate_target_file(path: Path, *, overwrite: bool) -> Path:
    path = path.expanduser()
    validate_parent_directory(path)

    try:
        target_stat = path.lstat()
    except FileNotFoundError:
        return path
    except OSError as exc:
        raise VaultError(f"Cannot inspect target file '{path}': {exc}") from exc

    _reject_symlink_or_reparse(path, target_stat)
    if not stat.S_ISREG(target_stat.st_mode):
        raise VaultError(f"Target '{path}' is not a regular file.")
    if not overwrite:
        raise VaultError(f"Target file '{path}' already exists. Use --force.")
    return path


def paths_refer_to_same_file(source: Path, target: Path) -> bool:
    try:
        if source.exists() and target.exists():
            return os.path.samefile(source, target)
    except OSError:
        pass
    return os.path.abspath(source) == os.path.abspath(target)


def ensure_paths_distinct(first: Path, second: Path, message: str) -> None:
    if paths_refer_to_same_file(first.expanduser(), second.expanduser()):
        raise VaultError(message)


def validate_audit_path(path: Path) -> Path:
    path = path.expanduser()
    validate_parent_directory(path)
    try:
        audit_stat = path.lstat()
    except FileNotFoundError:
        return path
    except OSError as exc:
        raise VaultError(f"Cannot inspect audit log '{path}': {exc}") from exc

    _reject_symlink_or_reparse(path, audit_stat)
    if not stat.S_ISREG(audit_stat.st_mode):
        raise VaultError(f"Audit log '{path}' is not a regular file.")
    return path


def preflight_password_file(
    path: Path | None,
    *,
    source: Path,
    target: Path,
    audit_log: Path | None,
    target_message: str,
) -> None:
    """A supplied password file must exist and share no role with anything else."""
    if path is None:
        return
    validate_source_file(path)
    ensure_paths_distinct(path, source, "The password file must not be the source file.")
    ensure_paths_distinct(path, target, target_message)
    if audit_log is not None:
        ensure_paths_distinct(
            path, audit_log, "Password file and audit log must be different."
        )


def preflight_encrypt_paths(
    source: Path,
    target: Path,
    *,
    password_out: Path | None,
    password_file: Path | None,
    audit_log: Path | None,
    force: bool,
) -> None:
    validate_source_file(source)
    validate_target_file(target, overwrite=force)
    ensure_paths_distinct(source, target, "Source and target must not be the same file.")

    preflight_password_file(
        password_file,
        source=source,
        target=target,
        audit_log=audit_log,
        target_message="Vault and password file must be different.",
    )

    if password_out is not None:
        validate_target_file(password_out, overwrite=force)
        ensure_paths_distinct(source, password_out, "The password file must not be the source file.")
        ensure_paths_distinct(target, password_out, "Vault and password file must be different.")

    if audit_log is not None:
        validate_audit_path(audit_log)
        ensure_paths_distinct(source, audit_log, "The audit log must not be the source file.")
        ensure_paths_distinct(target, audit_log, "Vault and audit log must be different.")
        if password_out is not None:
            ensure_paths_distinct(
                password_out, audit_log, "Password file and audit log must be different."
            )


def preflight_decrypt_paths(
    source: Path,
    target: Path,
    *,
    password_file: Path | None,
    audit_log: Path | None,
    force: bool,
) -> None:
    validate_source_file(source)
    validate_target_file(target, overwrite=force)
    ensure_paths_distinct(source, target, "Source and target must not be the same file.")
    preflight_password_file(
        password_file,
        source=source,
        target=target,
        audit_log=audit_log,
        target_message="Plaintext and password file must be different.",
    )
    if audit_log is not None:
        validate_audit_path(audit_log)
        ensure_paths_distinct(source, audit_log, "The audit log must not be the source file.")
        ensure_paths_distinct(target, audit_log, "Plaintext and audit log must be different.")


def preflight_read_paths(
    source: Path, *, password_file: Path | None = None, audit_log: Path | None
) -> None:
    """Path rules for the operations that read a vault and write nothing.

    Shared by check and verify: the rules are identical, and naming this after
    either command would obscure that.
    """
    validate_source_file(source)
    if password_file is not None:
        validate_source_file(password_file)
        ensure_paths_distinct(
            password_file, source, "The password file must not be the vault."
        )
    if audit_log is not None:
        validate_audit_path(audit_log)
        ensure_paths_distinct(source, audit_log, "The audit log must not be the vault.")
        if password_file is not None:
            ensure_paths_distinct(
                password_file, audit_log, "Password file and audit log must be different."
            )


def preflight_rotate_paths(
    source: Path,
    target: Path,
    *,
    password_out: Path | None,
    password_file: Path | None,
    new_password_file: Path | None,
    audit_log: Path | None,
    force: bool,
    in_place: bool,
) -> None:
    validate_source_file(source)
    same = paths_refer_to_same_file(source.expanduser(), target.expanduser())
    if in_place:
        if not same:
            raise VaultError("With --in-place the target must be the source.")
        validate_target_file(target, overwrite=True)
    else:
        if same:
            raise VaultError("Use --in-place to replace a vault explicitly.")
        validate_target_file(target, overwrite=force)

    for supplied in (password_file, new_password_file):
        if supplied is not None:
            validate_source_file(supplied)
            ensure_paths_distinct(
                supplied, source, "The password file must not be the vault."
            )
            ensure_paths_distinct(
                supplied, target, "Vault and password file must be different."
            )
            if audit_log is not None:
                ensure_paths_distinct(
                    supplied, audit_log, "Password file and audit log must be different."
                )

    if password_file is not None and new_password_file is not None:
        ensure_paths_distinct(
            password_file,
            new_password_file,
            "The current and new password files must be different.",
        )

    if password_out is not None:
        validate_target_file(password_out, overwrite=force)
        ensure_paths_distinct(source, password_out, "The password file must not be the vault.")
        ensure_paths_distinct(target, password_out, "Vault and password file must be different.")

    if audit_log is not None:
        validate_audit_path(audit_log)
        ensure_paths_distinct(source, audit_log, "The audit log must not be the vault.")
        ensure_paths_distinct(target, audit_log, "New vault and audit log must be different.")
        if password_out is not None:
            ensure_paths_distinct(
                password_out, audit_log, "Password file and audit log must be different."
            )


def read_bytes_limited(path: Path, limit: int) -> bytes:
    path = validate_source_file(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise VaultError(f"Cannot open '{path}': {exc}") from exc

    try:
        opened_stat = os.fstat(fd)
        if not stat.S_ISREG(opened_stat.st_mode):
            raise VaultError(f"Source '{path}' is not a regular file.")
        if opened_stat.st_size > limit:
            raise VaultError(f"'{path}' is larger than the allowed limit.")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65_536, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise VaultError(f"'{path}' is larger than the allowed limit.")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_password_file(path: Path) -> str:
    """Read a password from a file, for unattended use.

    The password still never appears in argv -- only the path does -- so this
    keeps it out of shell history, process listings and CI logs.
    """
    path = validate_source_file(path)
    # Allow room for the trailing newline that --password-out writes.
    raw = read_bytes_limited(path, MAX_PASSWORD_BYTES + 2)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultError(f"The password file '{path}' is not valid UTF-8.") from exc

    # --password-out writes exactly one trailing newline; strip it back off so
    # a keyfile round-trips, while any other whitespace is left untouched.
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]

    if "\n" in text or "\r" in text:
        raise VaultError(f"The password file '{path}' must contain a single line.")
    if not text:
        raise VaultError(f"The password file '{path}' is empty.")
    return text


def resolve_existing_password(prompt: str, password_file: Path | None) -> str:
    """The password that opens an existing vault: from a file, or a prompt."""
    if password_file is not None:
        return read_password_file(password_file)
    return getpass(prompt)


def resolve_new_password(
    *, password_file: Path | None, password_out: Path | None, show_password: bool
) -> tuple[str, bool]:
    """The password for a vault being written, and whether it was generated."""
    if password_file is not None:
        password = read_password_file(password_file)
        validate_password(password, creating=True)
        return password, False
    return ask_new_password(password_out=password_out, show_password=show_password)


def read_vault(path: Path) -> str:
    # Each rune occupies three UTF-8 bytes; permit line breaks and a small margin.
    limit = max_rune_characters() * 4 + 4_096
    raw = read_bytes_limited(path, limit)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultError("The vault file is not valid UTF-8 rune text.") from exc


def _secure_posix_permissions_fd(fd: int) -> None:
    os.fchmod(fd, 0o600)
    mode = stat.S_IMODE(os.fstat(fd).st_mode)
    if mode & 0o077:
        raise VaultError("Secure file permissions could not be enforced.")


# --- Windows: private files without shelling out -----------------------------
#
# This used to run `whoami` and `icacls` per file. That needed icacls to reopen
# the file by name and change its DACL, which fails with "Access is denied"
# wherever the environment does not hand out WRITE_DAC -- and the file existed
# with inherited permissions until it succeeded.
#
# Creating the file with the DACL already attached removes both problems: there
# is no window, no reopen, and no subprocess. WRITE_DAC is requested up front so
# the DACL can also be marked protected, which strips inherited ACEs.

TOKEN_QUERY: Final = 0x0008
TOKEN_USER_CLASS: Final = 1
TOKEN_DEFAULT_DACL_CLASS: Final = 6
SE_KERNEL_OBJECT: Final = 6
SE_FILE_OBJECT: Final = 1
DACL_SECURITY_INFORMATION: Final = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION: Final = 0x80000000
ACL_REVISION: Final = 2
FILE_ALL_ACCESS: Final = 0x001F01FF
SE_DACL_PROTECTED: Final = 0x1000
ACL_SIZE_INFORMATION_CLASS: Final = 2
SECURITY_DESCRIPTOR_REVISION: Final = 1
GENERIC_READ: Final = 0x80000000
GENERIC_WRITE: Final = 0x40000000
WRITE_DAC: Final = 0x00040000
READ_CONTROL: Final = 0x00020000
FILE_APPEND_DATA: Final = 0x00000004
CREATE_NEW: Final = 1
OPEN_ALWAYS: Final = 4
FILE_ATTRIBUTE_NORMAL: Final = 0x80
ERROR_FILE_EXISTS: Final = 80


if os.name == "nt":  # pragma: no cover - exercised only on Windows
    import msvcrt
    from ctypes import wintypes

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class _TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", _SID_AND_ATTRIBUTES)]

    class _ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    # Without explicit signatures ctypes truncates HANDLE on 64-bit, which
    # produces a baffling ERROR_INVALID_HANDLE.
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    for _fn, _args, _res in (
        (_advapi32.OpenProcessToken,
         [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)], wintypes.BOOL),
        (_advapi32.GetTokenInformation,
         [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
          ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
        (_advapi32.GetLengthSid, [ctypes.c_void_p], wintypes.DWORD),
        (_advapi32.SetNamedSecurityInfoW,
         [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p], wintypes.DWORD),
        (_advapi32.ConvertSidToStringSidW,
         [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)], wintypes.BOOL),
        (_advapi32.GetAce,
         [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)], wintypes.BOOL),
        (_advapi32.InitializeAcl,
         [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD], wintypes.BOOL),
        (_advapi32.AddAccessAllowedAce,
         [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p], wintypes.BOOL),
        (_advapi32.InitializeSecurityDescriptor,
         [ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
        (_advapi32.SetSecurityDescriptorDacl,
         [ctypes.c_void_p, wintypes.BOOL, ctypes.c_void_p, wintypes.BOOL], wintypes.BOOL),
        (_advapi32.SetSecurityInfo,
         [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p], wintypes.DWORD),
        (_advapi32.GetSecurityInfo,
         [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
          ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
          ctypes.POINTER(ctypes.c_void_p)], wintypes.DWORD),
        (_advapi32.GetNamedSecurityInfoW,
         [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
          ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p,
          ctypes.POINTER(ctypes.c_void_p)], wintypes.DWORD),
        (_advapi32.GetAclInformation,
         [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int], wintypes.BOOL),
        (_advapi32.GetSecurityDescriptorControl,
         [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
          ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL),
    ):
        _fn.argtypes, _fn.restype = _args, _res


# A file is private when no group that means "other people" can reach it.
# Administrators and SYSTEM are not on this list for the same reason root is
# not on the POSIX one: they can read anything regardless.
WORLD_SIDS: Final = frozenset({
    "S-1-1-0",       # Everyone
    "S-1-5-7",       # Anonymous
    "S-1-5-11",      # Authenticated Users
    "S-1-5-4",       # Interactive
    "S-1-5-13",      # Terminal Server User
    "S-1-5-32-545",  # Users
    "S-1-5-32-546",  # Guests
    "S-1-2-0",       # Local
})


def _windows_error(call: str) -> VaultError:
    code = ctypes.get_last_error()
    return VaultError(
        f"Secure Windows file permissions could not be enforced: {call} failed "
        f"with error {code}: {ctypes.FormatError(code).strip()}"
    )


def _windows_default_dacl() -> ctypes.Array:
    """The DACL Windows itself applies to objects this token creates.

    Building one from token SIDs was tried twice and was wrong twice: the user
    SID can be present for deny purposes only, and the owner can differ again.
    Asking the token for its default DACL removes the guesswork entirely --
    whatever the token's shape, this names the identity that will actually be
    able to reopen and delete the file.
    """
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(
        _kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        raise _windows_error("OpenProcessToken")
    try:
        size = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(
            token, TOKEN_DEFAULT_DACL_CLASS, None, 0, ctypes.byref(size)
        )
        buffer = ctypes.create_string_buffer(size.value)
        if not _advapi32.GetTokenInformation(
            token, TOKEN_DEFAULT_DACL_CLASS, buffer, size, ctypes.byref(size)
        ):
            raise _windows_error("GetTokenInformation")
        # TOKEN_DEFAULT_DACL is a single pointer to an ACL; the ACL header
        # carries its own size in bytes at offset 2.
        source = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents
        acl_size = ctypes.cast(source, ctypes.POINTER(wintypes.WORD))[1]
        acl = ctypes.create_string_buffer(acl_size)
        ctypes.memmove(acl, source, acl_size)
        return acl
    finally:
        _kernel32.CloseHandle(token)


def _windows_private_acl() -> ctypes.Array:
    """The token's default permissions, with anything world-readable removed.

    Two earlier attempts guessed which SID counts as "me" and both were wrong.
    The token's default DACL names the right identities by construction -- but
    it is not automatically private: it can carry Everyone or Users, and does
    on some machines. So take its entries and drop the ones that mean other
    people. Identity comes from the token; privacy is enforced here.
    """
    source = _windows_default_dacl()
    ace_count = ctypes.cast(source, ctypes.POINTER(wintypes.WORD))[2]

    kept: list[tuple[int, ctypes.Array]] = []
    dropped: list[str] = []
    for index in range(ace_count):
        ace = ctypes.c_void_p()
        if not _advapi32.GetAce(source, index, ctypes.byref(ace)):
            raise _windows_error("GetAce")
        mask = ctypes.cast(ctypes.c_void_p(ace.value + 4), ctypes.POINTER(wintypes.DWORD))[0]
        sid_pointer = ctypes.c_void_p(ace.value + 8)
        identifier = _windows_sid_string(sid_pointer)
        if identifier in WORLD_SIDS:
            dropped.append(identifier)
            continue
        length = _advapi32.GetLengthSid(sid_pointer)
        sid = ctypes.create_string_buffer(length)
        ctypes.memmove(sid, sid_pointer, length)
        kept.append((mask, sid))

    if not kept:
        raise VaultError(
            "Secure Windows file permissions could not be enforced: this account's "
            f"default permissions name no private account (dropped: {', '.join(dropped)})."
        )

    size = 8 + sum(8 + len(sid) for _, sid in kept) + 16
    acl = ctypes.create_string_buffer(size)
    if not _advapi32.InitializeAcl(acl, size, ACL_REVISION):
        raise _windows_error("InitializeAcl")
    for mask, sid in kept:
        if not _advapi32.AddAccessAllowedAce(acl, ACL_REVISION, mask, sid):
            raise _windows_error("AddAccessAllowedAce")
    return acl


def _windows_sid_string(sid: ctypes.c_void_p) -> str:
    text = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise _windows_error("ConvertSidToStringSidW")
    try:
        return text.value or ""
    finally:
        _kernel32.LocalFree(text)


def _windows_assert_private(handle: int | None = None, path: Path | None = None) -> None:
    """Read the DACL back: exactly one ACE, and inheritance blocked.

    Setting permissions is not the same as holding them, so this mirrors the
    POSIX path, which also verifies rather than trusts.
    """
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    if handle is not None:
        status = _advapi32.GetSecurityInfo(
            wintypes.HANDLE(handle), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
        )
    else:
        status = _advapi32.GetNamedSecurityInfoW(
            str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
        )
    if status != 0:
        raise VaultError(
            "Secure Windows file permissions could not be confirmed: reading the "
            f"permissions failed with error {status}: {ctypes.FormatError(status).strip()}"
        )
    try:
        info = _ACL_SIZE_INFORMATION()
        if not _advapi32.GetAclInformation(
            dacl, ctypes.byref(info), ctypes.sizeof(info), ACL_SIZE_INFORMATION_CLASS
        ):
            raise _windows_error("GetAclInformation")
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not _advapi32.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise _windows_error("GetSecurityDescriptorControl")
        if not control.value & SE_DACL_PROTECTED:
            raise VaultError(
                "Secure Windows file permissions could not be confirmed: the file "
                "still inherits permissions from its directory."
            )
        # Check the property, not the identity. Which SID is "me" depends on
        # the token; which SIDs mean "other people" does not.
        for index in range(info.AceCount):
            ace = ctypes.c_void_p()
            if not _advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise _windows_error("GetAce")
            sid = _windows_sid_string(ctypes.c_void_p(ace.value + 8))
            if sid in WORLD_SIDS:
                raise VaultError(
                    "Secure Windows file permissions could not be confirmed: the "
                    f"file is reachable by other accounts ({sid})."
                )
    finally:
        _kernel32.LocalFree(descriptor)


def _windows_open_private(path: Path, *, append: bool = False) -> int:
    """Create a file that is private from the instant it exists.

    Returns a C runtime file descriptor, so callers use it like any other.
    """
    acl = _windows_private_acl()
    descriptor = ctypes.create_string_buffer(40)  # SECURITY_DESCRIPTOR
    if not _advapi32.InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION):
        raise _windows_error("InitializeSecurityDescriptor")
    if not _advapi32.SetSecurityDescriptorDacl(descriptor, True, acl, False):
        raise _windows_error("SetSecurityDescriptorDacl")
    attributes = _SECURITY_ATTRIBUTES(
        ctypes.sizeof(_SECURITY_ATTRIBUTES),
        ctypes.cast(descriptor, ctypes.c_void_p),
        False,
    )

    access = GENERIC_READ | GENERIC_WRITE | WRITE_DAC | READ_CONTROL
    if append:
        access = FILE_APPEND_DATA | WRITE_DAC | READ_CONTROL
    handle = _kernel32.CreateFileW(
        str(path), access, 0, ctypes.byref(attributes),
        OPEN_ALWAYS if append else CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None,
    )
    if handle is None or handle == ctypes.c_void_p(-1).value:
        code = ctypes.get_last_error()
        if code == ERROR_FILE_EXISTS:
            raise FileExistsError(errno.EEXIST, "file exists", str(path))
        raise VaultError(
            f"Cannot create '{path}' privately: error {code}: "
            f"{ctypes.FormatError(code).strip()}"
        )

    # WRITE_DAC was requested up front, so the DACL can be marked protected --
    # which is what strips any inheritable entries from the parent directory.
    try:
        status = _advapi32.SetSecurityInfo(
            wintypes.HANDLE(handle), SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, acl, None,
        )
        if status != 0:
            raise VaultError(
                "Secure Windows file permissions could not be enforced: blocking "
                f"inherited permissions failed with error {status}: "
                f"{ctypes.FormatError(status).strip()}"
            )
        _windows_assert_private(handle=handle)
    except BaseException:
        # Close before unlinking: Windows refuses to remove an open file, and
        # a refused write must not leave the file it refused to make behind.
        _kernel32.CloseHandle(handle)
        if not append:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    flags = os.O_APPEND if append else 0
    return msvcrt.open_osfhandle(handle, flags | os.O_BINARY)


def secure_file_permissions(path: Path, *, fd: int | None = None) -> None:
    if os.name == "posix":
        if fd is not None:
            _secure_posix_permissions_fd(fd)
        else:
            try:
                os.chmod(path, 0o600, follow_symlinks=False)
                mode = stat.S_IMODE(path.lstat().st_mode)
            except OSError as exc:
                raise VaultError(
                    f"Secure file permissions for '{path}' could not be set."
                ) from exc
            if mode & 0o077:
                raise VaultError(
                    f"Secure file permissions for '{path}' could not be confirmed."
                )
    elif os.name == "nt":
        # The file was created private; confirm it still is.
        _windows_assert_private(handle=None if fd is None else msvcrt.get_osfhandle(fd),
                                path=path)
    else:
        raise VaultError(
            "This platform is not supported because private file permissions "
            "cannot be enforced safely."
        )


def _fsync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(directory, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise VaultError(f"Directory '{directory}' could not be flushed durably.") from exc


def _windows_move(source: Path, target: Path, *, overwrite: bool) -> None:
    movefile_replace_existing = 0x1
    movefile_write_through = 0x8
    flags = movefile_write_through | (movefile_replace_existing if overwrite else 0)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    move_file_ex = kernel32.MoveFileExW
    move_file_ex.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    move_file_ex.restype = ctypes.c_int
    if not move_file_ex(str(source), str(target), flags):
        error = ctypes.get_last_error()
        if error in (80, 183):
            raise VaultError(f"Target file '{target}' already exists. Use --force.")
        raise OSError(error, os.strerror(error), str(target))


def _commit_temp_file(temp_path: Path, target: Path, *, overwrite: bool) -> None:
    if os.name == "nt":
        _windows_move(temp_path, target, overwrite=overwrite)
        return

    if overwrite:
        os.replace(temp_path, target)
    else:
        try:
            os.link(temp_path, target, follow_symlinks=False)
        except FileExistsError as exc:
            raise VaultError(f"Target file '{target}' already exists. Use --force.") from exc
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOTSUP):
                raise VaultError(
                    "The file system does not support a safe no-clobber write."
                ) from exc
            raise
        os.unlink(temp_path)


def _open_private_temp(parent: Path, prefix: str) -> tuple[int, Path]:
    """A temporary file that is private from the instant it exists."""
    if os.name != "nt":
        fd, name = tempfile.mkstemp(prefix=prefix, dir=parent)
        return fd, Path(name)

    # No mkstemp on Windows: the file must be created with its permissions
    # already attached, so the name is drawn here and CREATE_NEW rejects a
    # collision.
    for _ in range(100):
        candidate = parent / f"{prefix}{secrets.token_hex(8)}"
        try:
            return _windows_open_private(candidate), candidate
        except FileExistsError:
            continue
    raise VaultError(f"Could not create a temporary file in '{parent}'.")


def atomic_write(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Write privately, durably and without silent overwrite."""
    path = validate_target_file(path, overwrite=overwrite)
    parent = validate_parent_directory(path)

    try:
        free_bytes = shutil.disk_usage(parent).free
    except OSError as exc:
        raise VaultError(f"Free disk space could not be determined: {exc}") from exc
    if free_bytes < len(data) + WRITE_SAFETY_MARGIN:
        raise VaultError("Not enough free disk space for a safe write.")

    temp_path: Path | None = None
    try:
        fd, temp_path = _open_private_temp(parent, f".{path.name}.")
        try:
            # Permissions are restricted before any data is written.
            secure_file_permissions(temp_path, fd=fd)
        except BaseException:
            # Windows refuses to unlink a file that still has an open handle,
            # so the descriptor must be closed before cleanup can succeed.
            os.close(fd)
            raise

        with os.fdopen(fd, "wb", closefd=True) as target:
            view = memoryview(data)
            while view:
                written = target.write(view[:65_536])
                if written is None or written <= 0:
                    raise OSError("incomplete write")
                view = view[written:]
            target.flush()
            os.fsync(target.fileno())

        _commit_temp_file(temp_path, path, overwrite=overwrite)
        temp_path = None
        secure_file_permissions(path)
        _fsync_directory(parent)
    except VaultError:
        raise
    except OSError as exc:
        raise VaultError(f"Cannot write '{path}' safely: {exc}") from exc
    finally:
        if temp_path is not None:
            try:
                temp_path.unlink()
                _fsync_directory(parent)
            except OSError:
                pass


def format_vault(vault: str) -> bytes:
    return (textwrap.fill(vault, width=80) + "\n").encode("utf-8")


def print_vault(vault: str) -> None:
    print("\nViking Vault:\n")
    print(textwrap.fill(vault, width=80))


def print_inspection(
    path: Path, report: VaultInspection, *, authenticated: bool = False
) -> None:
    profile = report.profile
    current = " (current)" if profile.version == CURRENT_FORMAT_VERSION else ""
    print(f"Vault:            {path}")
    print(f"Format version:   {profile.version}{current}")
    print(f"Key derivation:   {describe_kdf(profile)}")
    print(f"Cipher:           {describe_aead(profile)}")
    print(f"Rune characters:  {report.rune_characters:,}")
    print(f"Payload:          {report.payload_bytes:,} bytes")
    print(f"Plaintext size:   {report.plaintext_bytes:,} bytes")
    print()
    if authenticated:
        print("Authenticated: the tag validates under the password you supplied.")
        print(
            "That proves the vault is unmodified and was written by someone who\n"
            "knew this password. It says nothing about who, or when."
        )
    else:
        print("Structure is valid and the profile is approved.")
        print(
            "This does NOT verify authenticity: the GCM tag can only be checked\n"
            "with the key, which requires the password."
        )


def _password_delivery_args(
    parser: argparse.ArgumentParser, *, supply_flag: str
) -> None:
    """Ways to obtain the password for a vault being written.

    Supplying one and generating one are mutually exclusive: a supplied
    password has nothing to deliver.
    """
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--password-out",
        type=Path,
        metavar="FILE",
        help="Store a generated password in a private file.",
    )
    group.add_argument(
        "--show-password",
        action="store_true",
        help="Print a generated password explicitly to the terminal.",
    )
    group.add_argument(
        supply_flag,
        type=Path,
        metavar="FILE",
        help="Read the new password from a file instead of prompting.",
    )


def ask_new_password(
    *, password_out: Path | None, show_password: bool
) -> tuple[str, bool]:
    password = getpass(
        f"New password (min. {MIN_MANUAL_PASSWORD_CHARS} characters; "
        "empty = generate securely): "
    )
    if password:
        if password != getpass("Repeat password: "):
            raise VaultError("The passwords do not match.")
        validate_password(password, creating=True)
        return password, False

    if password_out is None and not show_password:
        raise VaultError(
            "Choose --password-out or --show-password when generating a password."
        )
    if show_password and not sys.stderr.isatty():
        raise VaultError("A password is not written to redirected terminal output.")
    return generate_password(), True


def deliver_generated_password(
    password: str,
    *,
    password_out: Path | None,
    show_password: bool,
    force: bool,
) -> None:
    if password_out is not None:
        atomic_write(password_out, (password + "\n").encode("utf-8"), overwrite=force)
        print(f"Password written securely to: {password_out}", file=sys.stderr)
    elif show_password:
        print(f"Password (shown once): {password}", file=sys.stderr)


def warn_orphaned_password(password_out: Path | None, *, generated: bool) -> None:
    """Report a keyfile that outlived the operation it was generated for.

    The password is deliberately written before the vault: the reverse order
    would risk a vault existing whose password was never delivered. The cost
    is that a failed operation can leave a keyfile behind, so say so instead
    of deleting a file the user may have pointed at something else.
    """
    if generated and password_out is not None:
        print(
            f"Warning: '{password_out}' holds the password for a vault that was "
            "not written. Delete this file before starting over.",
            file=sys.stderr,
        )


def encrypt_file(
    source: Path,
    target: Path,
    password: str,
    *,
    force: bool = False,
) -> tuple[int, int]:
    source = validate_source_file(source)
    target = target.expanduser()
    if paths_refer_to_same_file(source, target):
        raise VaultError("Source and target must not be the same file.")
    plaintext = read_bytes_limited(source, MAX_PLAINTEXT_BYTES)
    vault_bytes = format_vault(encrypt_bytes(plaintext, password))
    atomic_write(target, vault_bytes, overwrite=force)
    return len(plaintext), len(vault_bytes)


def decrypt_file(
    source: Path,
    target: Path,
    password: str,
    *,
    force: bool = False,
) -> tuple[int, int]:
    source = validate_source_file(source)
    target = target.expanduser()
    if paths_refer_to_same_file(source, target):
        raise VaultError("Source and target must not be the same file.")
    vault_text = read_vault(source)
    plaintext = decrypt_bytes(vault_text, password)
    atomic_write(target, plaintext, overwrite=force)
    return len(vault_text.encode("utf-8")), len(plaintext)


def check_file(source: Path) -> tuple[int, VaultInspection]:
    source = validate_source_file(source)
    vault_text = read_vault(source)
    return len(vault_text.encode("utf-8")), inspect_vault(vault_text)


def verify_file(source: Path, password: str) -> tuple[int, VaultInspection]:
    """Prove a vault authenticates, without the plaintext reaching disk.

    The decryption exists only to validate the GCM tag. The plaintext is
    discarded here and deliberately never returned, so no caller can log it,
    hold it, or write it out by accident.
    """
    source = validate_source_file(source)
    vault_text = read_vault(source)
    decrypt_bytes(vault_text, password)  # raises unless the tag validates
    return len(vault_text.encode("utf-8")), inspect_vault(vault_text)


def rotate_file(
    source: Path,
    target: Path,
    old_password: str,
    new_password: str,
    *,
    force: bool = False,
    in_place: bool = False,
) -> tuple[int, int]:
    source = validate_source_file(source)
    target = target.expanduser()
    same = paths_refer_to_same_file(source, target)
    if in_place and not same:
        raise VaultError("With --in-place the target must be the source.")
    if not in_place and same:
        raise VaultError("Use --in-place to replace a vault explicitly.")

    vault_text = read_vault(source)
    plaintext = decrypt_bytes(vault_text, old_password)
    new_vault = format_vault(encrypt_bytes(plaintext, new_password))
    atomic_write(target, new_vault, overwrite=(force or in_place))
    return len(vault_text.encode("utf-8")), len(new_vault)


def append_audit_event(
    path: Path | None,
    *,
    operation: str,
    success: bool,
    input_bytes: int | None = None,
    output_bytes: int | None = None,
    error_type: str | None = None,
) -> None:
    if path is None:
        return

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "application": APP_NAME,
        "application_version": APP_VERSION,
        "format_version": CURRENT_FORMAT_VERSION,
        "operation": operation,
        "success": success,
    }
    if input_bytes is not None:
        event["input_bytes"] = input_bytes
    if output_bytes is not None:
        event["output_bytes"] = output_bytes
    if error_type is not None:
        event["error_type"] = error_type

    line = (json.dumps(event, separators=(",", ":"), sort_keys=True) + "\n").encode(
        "utf-8"
    )
    path = validate_audit_path(path)
    parent = validate_parent_directory(path)

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = (
            _windows_open_private(path, append=True)
            if os.name == "nt"
            else os.open(path, flags, 0o600)
        )
        try:
            secure_file_permissions(path, fd=fd)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        secure_file_permissions(path)
        _fsync_directory(parent)
    except OSError as exc:
        raise VaultError(f"The audit log could not be written safely: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Encrypt small files with AES-256-GCM and rune output."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {APP_VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt = subparsers.add_parser("encrypt", help="Encrypt a file.")
    encrypt.add_argument("input", type=Path, help="Regular source file")
    encrypt.add_argument("output", type=Path, help="Target file with runes")
    encrypt.add_argument("--force", action="store_true", help="Overwrite the target explicitly.")
    encrypt.add_argument("--audit-log", type=Path, help="Append non-sensitive JSONL audit records.")
    _password_delivery_args(encrypt, supply_flag="--password-file")

    decrypt = subparsers.add_parser("decrypt", help="Decrypt a rune vault.")
    decrypt.add_argument("input", type=Path, help="Vault file with runes")
    decrypt.add_argument("output", type=Path, help="Target file for the plaintext")
    decrypt.add_argument("--force", action="store_true", help="Overwrite the target explicitly.")
    decrypt.add_argument("--audit-log", type=Path, help="Append non-sensitive JSONL audit records.")
    decrypt.add_argument(
        "--password-file",
        type=Path,
        metavar="FILE",
        help="Read the password from a file instead of prompting.",
    )

    rotate = subparsers.add_parser("rotate", help="Rotate the vault password.")
    rotate.add_argument("input", type=Path, help="Existing vault file")
    rotate.add_argument("output", type=Path, nargs="?", help="New vault file")
    rotate.add_argument(
        "--in-place",
        action="store_true",
        help="Replace the existing vault explicitly and atomically.",
    )
    rotate.add_argument("--force", action="store_true", help="Overwrite the target explicitly.")
    rotate.add_argument("--audit-log", type=Path, help="Append non-sensitive JSONL audit records.")
    rotate.add_argument(
        "--password-file",
        type=Path,
        metavar="FILE",
        help="Read the current password from a file instead of prompting.",
    )
    _password_delivery_args(rotate, supply_flag="--new-password-file")

    check = subparsers.add_parser(
        "check",
        help="Validate a vault's structure without the password.",
        description=(
            "Decode the runes and validate the header against an approved "
            "profile. No password is needed and no key is derived, so this "
            "confirms the vault is well-formed -- not that it is authentic."
        ),
    )
    check.add_argument("input", type=Path, help="Vault file with runes")
    check.add_argument("--audit-log", type=Path, help="Append non-sensitive JSONL audit records.")

    verify = subparsers.add_parser(
        "verify",
        help="Prove a vault authenticates, using the password, writing nothing.",
        description=(
            "Decrypt in memory purely to validate the authentication tag, then "
            "discard the result. Unlike check, this needs the password and "
            "costs one key derivation -- and unlike decrypt, it writes no "
            "plaintext anywhere."
        ),
    )
    verify.add_argument("input", type=Path, help="Vault file with runes")
    verify.add_argument(
        "--password-file",
        type=Path,
        metavar="FILE",
        help="Read the password from a file instead of prompting.",
    )
    verify.add_argument("--audit-log", type=Path, help="Append non-sensitive JSONL audit records.")

    subparsers.add_parser("self-test", help="Run fixed cryptographic regression tests.")
    return parser


def _resolve_rotate_target(args: argparse.Namespace) -> Path:
    if args.in_place:
        if args.output is not None:
            raise VaultError("Do not pass a separate target file with --in-place.")
        return args.input
    if args.output is None:
        raise VaultError("Provide a target file or use --in-place.")
    return args.output


def run_cli(argv: list[str]) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "self-test":
        run_self_test()
        return

    operation = args.command
    audit_log: Path | None = args.audit_log

    if args.command == "encrypt":
        preflight_encrypt_paths(
            args.input,
            args.output,
            password_out=args.password_out,
            password_file=args.password_file,
            audit_log=audit_log,
            force=args.force,
        )
    elif args.command == "decrypt":
        preflight_decrypt_paths(
            args.input,
            args.output,
            password_file=args.password_file,
            audit_log=audit_log,
            force=args.force,
        )
    elif args.command == "check":
        preflight_read_paths(args.input, audit_log=audit_log)
    elif args.command == "verify":
        preflight_read_paths(
            args.input, password_file=args.password_file, audit_log=audit_log
        )
    elif args.command == "rotate":
        target = _resolve_rotate_target(args)
        preflight_rotate_paths(
            args.input,
            target,
            password_out=args.password_out,
            password_file=args.password_file,
            new_password_file=args.new_password_file,
            audit_log=audit_log,
            force=args.force,
            in_place=args.in_place,
        )
    else:  # pragma: no cover - argparse prevents this.
        raise VaultError("Unknown command.")

    append_audit_event(audit_log, operation=operation, success=False, error_type="started")

    try:
        output_bytes: int | None = None

        if args.command == "encrypt":
            password, generated = resolve_new_password(
                password_file=args.password_file,
                password_out=args.password_out,
                show_password=args.show_password,
            )
            if generated:
                deliver_generated_password(
                    password,
                    password_out=args.password_out,
                    show_password=args.show_password,
                    force=args.force,
                )
            try:
                input_bytes, output_bytes = encrypt_file(
                    args.input, args.output, password, force=args.force
                )
            except BaseException:
                warn_orphaned_password(args.password_out, generated=generated)
                raise
            print(f"Vault written to: {args.output}")

        elif args.command == "decrypt":
            input_bytes, output_bytes = decrypt_file(
                args.input,
                args.output,
                resolve_existing_password("Password: ", args.password_file),
                force=args.force,
            )
            print(f"Decrypted content written to: {args.output}")

        elif args.command == "check":
            input_bytes, report = check_file(args.input)
            print_inspection(args.input, report)

        elif args.command == "verify":
            input_bytes, report = verify_file(
                args.input,
                resolve_existing_password("Password: ", args.password_file),
            )
            print_inspection(args.input, report, authenticated=True)

        else:  # rotate
            target = _resolve_rotate_target(args)
            old_password = resolve_existing_password(
                "Current password: ", args.password_file
            )
            new_password, generated = resolve_new_password(
                password_file=args.new_password_file,
                password_out=args.password_out,
                show_password=args.show_password,
            )
            if generated:
                deliver_generated_password(
                    new_password,
                    password_out=args.password_out,
                    show_password=args.show_password,
                    force=args.force,
                )
            try:
                input_bytes, output_bytes = rotate_file(
                    args.input,
                    target,
                    old_password,
                    new_password,
                    force=args.force,
                    in_place=args.in_place,
                )
            except BaseException:
                warn_orphaned_password(args.password_out, generated=generated)
                raise
            print(f"New vault written to: {target}")

    except Exception as exc:
        try:
            append_audit_event(
                audit_log,
                operation=operation,
                success=False,
                error_type=type(exc).__name__,
            )
        except VaultError as audit_error:
            # Never let a failing audit write replace the diagnosis the user
            # actually needs.
            print(
                f"Warning: the audit record could not be written: {audit_error}",
                file=sys.stderr,
            )
        raise

    # Reached only when the operation itself succeeded. The success record is
    # written outside the block above on purpose: if it were inside, a failing
    # write would be caught by the failure handler, which would then log the
    # operation as failed even though the file is on disk.
    try:
        append_audit_event(
            audit_log,
            operation=operation,
            success=True,
            input_bytes=input_bytes,
            output_bytes=output_bytes,
        )
    except VaultError as audit_error:
        # The work is done and on disk; say so, or the exit code reads as
        # though the whole operation failed.
        raise VaultError(
            f"The {operation} operation completed, but the audit record could "
            f"not be written: {audit_error}"
        ) from audit_error


def _ask_password_delivery(*, new: bool = False) -> list[str]:
    """Ask where a generated password should go, as the equivalent flags."""
    subject = "generated new password" if new else "generated password"
    answer = input(f"File for the {subject} (empty = show it explicitly): ").strip()
    return ["--password-out", answer] if answer else ["--show-password"]


def _encrypt_typed_text() -> None:
    """Encrypt a short piece of text typed at the prompt, and print the vault."""
    delivery = _ask_password_delivery()
    password_out = Path(delivery[1]) if delivery[0] == "--password-out" else None
    if password_out is not None:
        validate_target_file(password_out, overwrite=False)

    password, generated = ask_new_password(
        password_out=password_out, show_password=password_out is None
    )
    if generated:
        deliver_generated_password(
            password,
            password_out=password_out,
            show_password=password_out is None,
            force=False,
        )
    print_vault(encrypt_bytes(input("Text: ").encode("utf-8"), password))


def _decrypt_pasted_runes() -> None:
    """Decrypt runes pasted at the prompt, and print the text."""
    password = getpass("Password: ")
    plaintext = decrypt_bytes(input("Paste the runes: "), password)
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultError("The content is not UTF-8 text; use file mode.") from exc
    print("\nDecrypted text:\n")
    print(text)


def run_interactive() -> None:
    """Ask for what the flags would have said, then run the same code path.

    Everything file-based is handed to run_cli, so interactive mode cannot
    drift away from the command line in its checks, warnings or output. Only
    the two things the CLI has no equivalent for -- typing a short text, and
    pasting runes -- are handled here.

    Paths go after a "--" separator, so a filename that starts with a dash is
    not mistaken for an option.
    """
    mode = input(
        "[e]ncrypt, [d]ecrypt, [r]otate key, [c]heck or [v]erify a vault? "
    ).strip().lower()

    if mode == "e":
        source = input("Source file (empty = short text): ").strip()
        if not source:
            _encrypt_typed_text()
            return
        target = input("Target file for the vault: ").strip()
        run_cli(["encrypt", *_ask_password_delivery(), "--", source, target])

    elif mode == "d":
        source = input("Vault file (empty = paste runes): ").strip()
        if not source:
            _decrypt_pasted_runes()
            return
        target = input("Target file for the plaintext: ").strip()
        run_cli(["decrypt", "--", source, target])

    elif mode == "r":
        source = input("Current vault file: ").strip()
        in_place = input("Replace the existing vault atomically? [y/N]: ").strip().lower() == "y"
        options = _ask_password_delivery(new=True)
        if in_place:
            run_cli(["rotate", "--in-place", *options, "--", source])
        else:
            target = input("Target file for the new vault: ").strip()
            run_cli(["rotate", *options, "--", source, target])

    elif mode == "c":
        run_cli(["check", "--", input("Vault file: ").strip()])

    elif mode == "v":
        run_cli(["verify", "--", input("Vault file: ").strip()])

    else:
        raise VaultError("Choose e, d, r, c or v.")


def run_self_test() -> None:
    """Check every released profile, not just the current one.

    Older versions are exercised too, so a change that would silently make
    existing vaults undecryptable fails here instead of in the field.
    """
    password = "VikingVault-Test-Password-2026"
    plaintext = b"Viking Vault fixed profile test\x00\xff"

    missing = sorted(set(PROFILES) - set(SELF_TEST_VECTORS))
    if missing:
        raise VaultError(f"No fixed test vector for format version(s) {missing}.")

    for version in sorted(PROFILES):
        profile = PROFILES[version]
        salt = bytes(range(profile.salt_len))
        nonce = bytes(range(32, 32 + profile.nonce_len))

        vault = _encrypt_with_material(plaintext, password, profile, salt, nonce)
        actual_sha256 = hashlib.sha256(vault.encode("utf-8")).hexdigest()
        if actual_sha256 != SELF_TEST_VECTORS[version]:
            raise VaultError(
                f"Fixed test vector for format version {version} differs; the "
                "format or crypto of a released profile has changed."
            )
        if decrypt_bytes(vault, password) != plaintext:
            raise VaultError(f"Round-trip test for format version {version} failed.")

        # Tamper in the middle of the payload. Unlike the final character, a
        # middle one always carries significant bits, whatever the length is.
        tampered = list(vault)
        position = len(tampered) // 2
        tampered[position] = RUNES[(RUNES.index(tampered[position]) + 1) % len(RUNES)]
        try:
            decrypt_bytes("".join(tampered), password)
        except VaultError:
            pass
        else:
            raise VaultError(f"Tamper test for format version {version} failed.")

        inspection = inspect_vault(vault)
        if inspection.plaintext_bytes != len(plaintext):
            raise VaultError(f"Inspection for format version {version} failed.")

        current = " (current)" if version == CURRENT_FORMAT_VERSION else ""
        print(f"Format version {version}{current}: SHA-256 {actual_sha256}")

    print("Self-test passed.")


def _configure_stdio() -> None:
    """Runes must survive a legacy console codepage or a redirected stream.

    Without this, printing a vault to a piped stdout raises UnicodeEncodeError
    on Windows, where the default is the locale codepage rather than UTF-8.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            pass


def main() -> None:
    _configure_stdio()
    try:
        if len(sys.argv) > 1:
            run_cli(sys.argv[1:])
        else:
            run_interactive()
    except (VaultError, MemoryError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    except UnicodeEncodeError:
        print(
            "Error: this output stream cannot display runes. "
            "Write the vault to a file instead.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        raise SystemExit(130) from None


if __name__ == "__main__":
    main()
