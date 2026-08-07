#!/usr/bin/env python3
"""Tests for the parts of Viking Vault that self-test does not reach.

`viking.py self-test` covers the cryptographic core, which is the smallest and
most stable part of the tool. Everything around it -- path validation,
permissions, atomic writes, the preflight matrix, the CLI flow -- is where
every real defect has actually been found. That is what this suite covers.

Run with:

    python -m unittest discover -s tests -t .

Key derivation dominates the runtime, so most tests register a deliberately
cheap Argon2id profile. A handful deliberately use the real one, to prove the
shipped parameters work end to end.
"""

from __future__ import annotations

import contextlib
import dataclasses
import importlib.util
import io
import json
import math
import os
import stat
import string
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location("viking", ROOT / "viking.py")
viking = importlib.util.module_from_spec(_spec)
sys.modules["viking"] = viking
_spec.loader.exec_module(viking)

POSIX = os.name == "posix"

PASSWORD = "a-test-password-of-ample-length"
FAST_VERSION = 99
FAST_PROFILE = viking.CryptoProfile(
    version=FAST_VERSION,
    kdf_id=viking.KDF_ARGON2ID,
    aead_id=viking.AEAD_AES256_GCM,
    argon2_iterations=1,
    argon2_memory_kib=8192,  # 8 MiB: ~35x faster than the shipped profile
    argon2_lanes=1,
    salt_len=16,
    nonce_len=12,
)


class VaultTestCase(unittest.TestCase):
    """A temporary directory, and a cheap KDF unless a test says otherwise."""

    fast_kdf = True

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.tmp = Path(directory.name)

        if not self.fast_kdf:
            return

        viking.PROFILES[FAST_VERSION] = FAST_PROFILE
        self.addCleanup(viking.PROFILES.pop, FAST_VERSION, None)

        # encrypt_bytes binds CURRENT_FORMAT_VERSION as a default argument, so
        # rebinding the constant alone would not reach it.
        original = viking.encrypt_bytes

        def encrypt_fast(plaintext, password, *, version=FAST_VERSION):
            return original(plaintext, password, version=version)

        viking.encrypt_bytes = encrypt_fast
        self.addCleanup(setattr, viking, "encrypt_bytes", original)

    def write(self, name: str, data: bytes | str = b"payload") -> Path:
        path = self.tmp / name
        if isinstance(data, str):
            # newline="" disables translation: on Windows the default would
            # turn "\n" into "\r\n" and silently change what is under test.
            path.write_text(data, encoding="utf-8", newline="")
        else:
            path.write_bytes(data)
        return path

    @contextlib.contextmanager
    def quiet(self):
        """Suppress output from code under test, so the report stays readable.

        StringIO rather than os.devnull: on Windows NUL is a character device
        and reports isatty() as True, which would hide the guard that refuses
        to print a password to a redirected stream.
        """
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            yield

    def run_quietly(self, argv: list[str]) -> None:
        with self.quiet():
            viking.run_cli(argv)

    def keyfile(self, name: str = "key.txt", password: str = PASSWORD) -> Path:
        return self.write(name, password + "\n")


class RuneCodecTests(VaultTestCase):
    fast_kdf = False

    def test_round_trip_covers_every_alphabet_position(self) -> None:
        for size in (1, 2, 3, 255, 1024):
            data = bytes(range(256)) * (size // 256) + bytes(range(size % 256))
            self.assertEqual(viking.rune_decode(viking.rune_encode(data)), data)

    def test_output_contains_only_runes(self) -> None:
        encoded = viking.rune_encode(bytes(range(256)))
        self.assertTrue(set(encoded) <= viking.RUNE_SET)

    def test_whitespace_is_ignored(self) -> None:
        encoded = viking.rune_encode(b"wrapped across lines")
        wrapped = "\n".join(encoded[i : i + 7] for i in range(0, len(encoded), 7))
        self.assertEqual(viking.rune_decode(wrapped), b"wrapped across lines")

    def test_leading_byte_order_mark_is_tolerated(self) -> None:
        # Notepad adds one on save; it is not a rune, but the vault is intact.
        encoded = viking.rune_encode(b"saved by an editor")
        self.assertEqual(viking.rune_decode(viking.BOM + encoded), b"saved by an editor")

    def test_rejects_non_rune_characters(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "invalid runes"):
            viking.rune_decode("plain text")

    def test_rejects_empty_input(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "invalid length"):
            viking.rune_decode("   \n  ")

    def test_rejects_input_beyond_the_maximum(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "too large"):
            viking.rune_decode(viking.RUNES[0] * (viking.max_rune_characters() * 2 + 1))

    def test_rejects_malformed_base64(self) -> None:
        # A single trailing character cannot complete a base64 quantum.
        with self.assertRaisesRegex(viking.VaultError, "malformed"):
            viking.rune_decode(viking.RUNES[0] * 5)


class SizeLimitTests(VaultTestCase):
    """max_payload_bytes() and max_rune_characters() against the documented figures."""

    def test_max_payload_bytes_matches_the_documented_value(self) -> None:
        self.assertEqual(viking.max_payload_bytes(), 1_000_057)

    def test_max_payload_bytes_is_header_salt_nonce_plaintext_and_tag(self) -> None:
        profile = viking.PROFILES[1]
        expected = (
            viking.HEADER_LEN
            + profile.salt_len
            + profile.nonce_len
            + viking.MAX_PLAINTEXT_BYTES
            + viking.TAG_LEN
        )
        self.assertEqual(viking.max_payload_bytes(), expected)

        # setUp (fast_kdf defaults to True) also registers FAST_PROFILE, and
        # max_payload_bytes() takes a max across every registered profile.
        # It does not change the value above because FAST_PROFILE shares
        # profile 1's salt_len and nonce_len -- checked here rather than
        # assumed.
        self.assertEqual(
            (FAST_PROFILE.salt_len, FAST_PROFILE.nonce_len),
            (profile.salt_len, profile.nonce_len),
        )

    def test_max_rune_characters_matches_the_documented_value(self) -> None:
        self.assertEqual(viking.max_rune_characters(), 1_333_410)

    def test_max_rune_characters_is_the_base64_expansion_of_the_payload(self) -> None:
        payload = viking.max_payload_bytes()
        self.assertEqual(viking.max_rune_characters(), math.ceil(payload * 4 / 3))


class HeaderTests(VaultTestCase):
    fast_kdf = False

    def test_round_trip(self) -> None:
        profile = viking.PROFILES[viking.CURRENT_FORMAT_VERSION]
        self.assertEqual(viking.parse_header(viking.build_header(profile)), profile)

    def test_header_length_matches_the_format(self) -> None:
        profile = viking.PROFILES[viking.CURRENT_FORMAT_VERSION]
        self.assertEqual(len(viking.build_header(profile)), viking.HEADER_LEN)

    def test_rejects_wrong_length(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "Invalid Viking Vault header"):
            viking.parse_header(b"VV")

    def test_rejects_foreign_magic(self) -> None:
        header = bytearray(viking.build_header(viking.PROFILES[1]))
        header[0:2] = b"XX"
        with self.assertRaisesRegex(viking.VaultError, "not a Viking Vault file"):
            viking.parse_header(bytes(header))

    def test_rejects_unknown_version(self) -> None:
        header = bytearray(viking.build_header(viking.PROFILES[1]))
        header[2] = 200
        with self.assertRaisesRegex(viking.VaultError, "version 200 is not supported"):
            viking.parse_header(bytes(header))

    def test_rejects_weakened_parameters(self) -> None:
        # The downgrade attack: claim a cheaper KDF and hope it is believed.
        header = bytearray(viking.build_header(viking.PROFILES[1]))
        header[5] = 1  # Argon2 iterations
        with self.assertRaisesRegex(viking.VaultError, "unsupported cryptographic"):
            viking.parse_header(bytes(header))


class PasswordTests(VaultTestCase):
    fast_kdf = False

    def test_generated_password_shape(self) -> None:
        password = viking.generate_password()
        self.assertEqual(len(password), viking.GENERATED_PASSWORD_LENGTH)
        self.assertTrue(password.isalnum())

    def test_generated_passwords_differ(self) -> None:
        self.assertNotEqual(viking.generate_password(), viking.generate_password())

    def test_explicit_length_is_honoured(self) -> None:
        password = viking.generate_password(12)
        self.assertEqual(len(password), 12)
        self.assertTrue(password.isalnum())

    def test_length_one(self) -> None:
        password = viking.generate_password(1)
        self.assertEqual(len(password), 1)
        self.assertIn(password, string.ascii_letters + string.digits)

    def test_length_zero(self) -> None:
        # Surprising, not fixed here (see issue #4): generate_password(0)
        # silently returns "" instead of rejecting the length, and "" is
        # not itself alnum, so the alphabet is checked via containment
        # rather than str.isalnum().
        password = viking.generate_password(0)
        self.assertEqual(password, "")
        self.assertTrue(set(password) <= set(string.ascii_letters + string.digits))

    def test_generated_password_with_explicit_lengths(self) -> None:
        alphabet = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        for length in (0, 1, 17):
            password = viking.generate_password(length)
            self.assertEqual(len(password), length)
            self.assertTrue(set(password) <= alphabet)

    def test_rejects_empty(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "must not be empty"):
            viking.validate_password("", creating=False)

    def test_rejects_overlong(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "too long"):
            viking.validate_password("x" * (viking.MAX_PASSWORD_BYTES + 1), creating=True)

    def test_minimum_applies_only_when_creating(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "at least"):
            viking.validate_password("short", creating=True)
        self.assertEqual(viking.validate_password("short", creating=False), b"short")

    def test_length_is_measured_in_characters_not_bytes(self) -> None:
        # 20 characters that encode to more than 20 bytes must still pass.
        viking.validate_password("é" * viking.MIN_MANUAL_PASSWORD_CHARS, creating=True)


class PasswordFileTests(VaultTestCase):
    fast_kdf = False

    def test_strips_one_trailing_newline(self) -> None:
        for suffix in ("", "\n", "\r\n"):
            path = self.write("pw.txt", "secret-password" + suffix)
            self.assertEqual(viking.read_password_file(path), "secret-password")

    def test_preserves_other_whitespace(self) -> None:
        path = self.write("pw.txt", "  padded secret  \n")
        self.assertEqual(viking.read_password_file(path), "  padded secret  ")

    def test_rejects_empty_file(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "is empty"):
            viking.read_password_file(self.write("pw.txt", "\n"))

    def test_rejects_multiple_lines(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "single line"):
            viking.read_password_file(self.write("pw.txt", "one\ntwo\n"))

    def test_rejects_non_utf8(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "not valid UTF-8"):
            viking.read_password_file(self.write("pw.txt", b"\xff\xfe\x00"))

    def test_rejects_oversized_file(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "larger than the allowed limit"):
            viking.read_password_file(
                self.write("pw.txt", b"x" * (viking.MAX_PASSWORD_BYTES + 8))
            )

    def test_rejects_missing_file(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "does not exist"):
            viking.read_password_file(self.tmp / "absent.txt")

    def test_keyfile_written_by_password_out_reads_back(self) -> None:
        password = viking.generate_password()
        target = self.tmp / "generated.txt"
        with self.quiet():
            viking.deliver_generated_password(
                password, password_out=target, show_password=False, force=False
            )
        self.assertEqual(viking.read_password_file(target), password)


class NewPasswordPromptTests(VaultTestCase):
    fast_kdf = False

    def prompts(self, *replies: str) -> None:
        stream = iter(replies)
        original = viking.getpass
        viking.getpass = lambda prompt="": next(stream)
        self.addCleanup(setattr, viking, "getpass", original)

    def test_typed_password_must_be_repeated_identically(self) -> None:
        self.prompts(PASSWORD, PASSWORD + "-typo")
        with self.assertRaisesRegex(viking.VaultError, "do not match"):
            viking.ask_new_password(password_out=None, show_password=False)

    def test_typed_password_is_used_as_is(self) -> None:
        self.prompts(PASSWORD, PASSWORD)
        password, generated = viking.ask_new_password(password_out=None, show_password=False)
        self.assertEqual(password, PASSWORD)
        self.assertFalse(generated)

    def test_typed_password_must_meet_the_minimum(self) -> None:
        self.prompts("tooshort", "tooshort")
        with self.assertRaisesRegex(viking.VaultError, "at least"):
            viking.ask_new_password(password_out=None, show_password=False)

    def test_empty_prompt_generates_when_delivery_is_chosen(self) -> None:
        self.prompts("")
        password, generated = viking.ask_new_password(
            password_out=self.tmp / "key.txt", show_password=False
        )
        self.assertTrue(generated)
        self.assertEqual(len(password), viking.GENERATED_PASSWORD_LENGTH)

    def test_empty_prompt_without_delivery_is_refused(self) -> None:
        self.prompts("")
        with self.assertRaisesRegex(viking.VaultError, "--password-out or --show-password"):
            viking.ask_new_password(password_out=None, show_password=False)

    def test_show_password_is_refused_when_stderr_is_redirected(self) -> None:
        self.prompts("")
        with self.quiet():
            with self.assertRaisesRegex(viking.VaultError, "redirected terminal output"):
                viking.ask_new_password(password_out=None, show_password=True)


class PathValidationTests(VaultTestCase):
    fast_kdf = False

    def test_source_must_exist(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "does not exist"):
            viking.validate_source_file(self.tmp / "absent")

    def test_source_must_be_a_regular_file(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "not a regular file"):
            viking.validate_source_file(self.tmp)

    def test_parent_must_exist(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "does not exist"):
            viking.validate_target_file(self.tmp / "absent" / "x", overwrite=False)

    def test_target_refuses_silent_overwrite(self) -> None:
        existing = self.write("out")
        with self.assertRaisesRegex(viking.VaultError, "already exists"):
            viking.validate_target_file(existing, overwrite=False)
        self.assertEqual(viking.validate_target_file(existing, overwrite=True), existing)

    def test_target_must_be_a_regular_file(self) -> None:
        (self.tmp / "adir").mkdir()
        with self.assertRaisesRegex(viking.VaultError, "not a regular file"):
            viking.validate_target_file(self.tmp / "adir", overwrite=True)

    @unittest.skipUnless(POSIX, "symlink creation needs privileges on Windows")
    def test_rejects_symlinked_source(self) -> None:
        target = self.write("real")
        link = self.tmp / "link"
        link.symlink_to(target)
        with self.assertRaisesRegex(viking.VaultError, "Symlinks"):
            viking.validate_source_file(link)

    def test_same_file_detected_through_relative_paths(self) -> None:
        self.write("same")
        self.assertTrue(
            viking.paths_refer_to_same_file(self.tmp / "same", self.tmp / "." / "same")
        )

    def test_home_relative_paths_are_expanded_before_comparison(self) -> None:
        # A '~' path compared against an expanded one used to slip through.
        os.environ["HOME"] = str(self.tmp)
        os.environ["USERPROFILE"] = str(self.tmp)
        self.write("note.txt")
        with self.assertRaisesRegex(viking.VaultError, "must not be the same file"):
            viking.encrypt_file(Path("~/note.txt"), Path("~/note.txt"), PASSWORD)


class PreflightTests(VaultTestCase):
    fast_kdf = False

    def setUp(self) -> None:
        super().setUp()
        self.source = self.write("in.txt")
        self.target = self.tmp / "out.vault"
        self.log = self.tmp / "audit.jsonl"

    def test_encrypt_rejects_shared_roles(self) -> None:
        cases = [
            (self.source, "must not be the same file"),
            (self.target, "Vault and password file"),
        ]
        for password_out, message in cases:
            with self.subTest(password_out=password_out):
                with self.assertRaisesRegex(viking.VaultError, message):
                    viking.preflight_encrypt_paths(
                        self.source,
                        self.source if password_out is self.source else self.target,
                        password_out=password_out,
                        password_file=None,
                        audit_log=None,
                        force=True,
                    )

    def test_encrypt_rejects_password_file_as_source(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "must not be the source file"):
            viking.preflight_encrypt_paths(
                self.source,
                self.target,
                password_out=None,
                password_file=self.source,
                audit_log=None,
                force=False,
            )

    def test_audit_log_must_be_distinct(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "audit log must not be the source"):
            viking.preflight_encrypt_paths(
                self.source,
                self.target,
                password_out=None,
                password_file=None,
                audit_log=self.source,
                force=False,
            )

    def test_rotate_requires_in_place_for_identical_paths(self) -> None:
        vault = self.write("v.vault")
        with self.assertRaisesRegex(viking.VaultError, "Use --in-place"):
            viking.preflight_rotate_paths(
                vault,
                vault,
                password_out=None,
                password_file=None,
                new_password_file=None,
                audit_log=None,
                force=False,
                in_place=False,
            )

    def test_rotate_in_place_requires_identical_paths(self) -> None:
        vault = self.write("v.vault")
        with self.assertRaisesRegex(viking.VaultError, "target must be the source"):
            viking.preflight_rotate_paths(
                vault,
                self.tmp / "other.vault",
                password_out=None,
                password_file=None,
                new_password_file=None,
                audit_log=None,
                force=False,
                in_place=True,
            )

    def test_rotate_rejects_one_file_for_both_passwords(self) -> None:
        vault = self.write("v.vault")
        shared = self.keyfile()
        with self.assertRaisesRegex(viking.VaultError, "current and new password files"):
            viking.preflight_rotate_paths(
                vault,
                self.tmp / "new.vault",
                password_out=None,
                password_file=shared,
                new_password_file=shared,
                audit_log=None,
                force=False,
                in_place=False,
            )


WINDOWS = os.name == "nt"


@unittest.skipUnless(WINDOWS, "Windows security descriptors")
class WindowsPrivateFileTests(VaultTestCase):
    """Files must be private from the instant they exist.

    The previous implementation shelled out to icacls after creating the file,
    which needed WRITE_DAC it had never requested and left a window where the
    file carried inherited permissions.
    """

    fast_kdf = False

    def test_created_file_is_private_immediately(self) -> None:
        target = self.tmp / "private.bin"
        fd = viking._windows_open_private(target)
        try:
            # Raises unless the DACL holds exactly one entry and blocks
            # inheritance -- checked on the handle, before anything is written.
            viking._windows_assert_private(handle=viking.msvcrt.get_osfhandle(fd))
        finally:
            os.close(fd)
        viking._windows_assert_private(path=target)

    def test_survives_the_whole_file_lifecycle(self) -> None:
        """Creating a private file is not enough; it must stay usable.

        Granting only the token user produced files their own creator could
        not reopen or delete wherever that SID is present for deny purposes
        only. Creation alone would not have caught it.
        """
        target = self.tmp / "lifecycle.bin"
        fd = viking._windows_open_private(target)
        try:
            os.write(fd, b"payload")
        finally:
            os.close(fd)

        self.assertEqual(target.read_bytes(), b"payload")
        target.write_bytes(b"rewritten")

        appended = os.open(target, os.O_WRONLY | os.O_APPEND)
        os.close(appended)

        moved = self.tmp / "moved.bin"
        os.replace(target, moved)
        os.replace(moved, target)

        replacement = self.tmp / "replacement.bin"
        replacement.write_bytes(b"newer")
        os.replace(replacement, target)

        target.unlink()
        self.assertFalse(target.exists())

    def test_no_world_group_can_reach_the_file(self) -> None:
        target = self.tmp / "granted.bin"
        fd = viking._windows_open_private(target)
        os.close(fd)
        # Raises if any entry names Everyone, Users, Authenticated Users, ...
        viking._windows_assert_private(path=target)

    def _sids(self, acl):
        import ctypes
        from ctypes import wintypes

        count = ctypes.cast(acl, ctypes.POINTER(wintypes.WORD))[2]
        found = []
        for index in range(count):
            ace = ctypes.c_void_p()
            viking._advapi32.GetAce(acl, index, ctypes.byref(ace))
            found.append(viking._windows_sid_string(ctypes.c_void_p(ace.value + 8)))
        return found

    def test_world_groups_are_filtered_out_of_the_token_dacl(self) -> None:
        """A token's default DACL is not automatically private.

        On some machines it carries Everyone. Taking it verbatim produced
        files the tool then refused as world-readable -- correctly, but far
        too late.
        """
        default = self._sids(viking._windows_default_dacl())
        private = self._sids(viking._windows_private_acl())

        self.assertTrue(private, "filtering must not empty the permissions")
        for sid in private:
            self.assertNotIn(sid, viking.WORLD_SIDS)
        for sid in default:
            if sid not in viking.WORLD_SIDS:
                self.assertIn(sid, private, "a private account was dropped")

    def test_a_world_readable_file_is_refused(self) -> None:
        import ctypes
        from ctypes import wintypes

        # WinWorldSid == 1 produces S-1-1-0, Everyone. A file carrying it
        # must never be accepted.
        everyone = ctypes.create_string_buffer(68)
        size = wintypes.DWORD(68)
        viking._advapi32.CreateWellKnownSid.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)
        ]
        if not viking._advapi32.CreateWellKnownSid(1, None, everyone, ctypes.byref(size)):
            self.skipTest("CreateWellKnownSid unavailable")

        acl_size = 8 + 8 + viking._advapi32.GetLengthSid(everyone) + 16
        acl = ctypes.create_string_buffer(acl_size)
        viking._advapi32.InitializeAcl(acl, acl_size, viking.ACL_REVISION)
        viking._advapi32.AddAccessAllowedAce(
            acl, viking.ACL_REVISION, viking.FILE_ALL_ACCESS, everyone
        )

        target = self.write("world.bin", b"exposed")
        status = viking._advapi32.SetNamedSecurityInfoW(
            str(target), viking.SE_FILE_OBJECT,
            viking.DACL_SECURITY_INFORMATION | viking.PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, acl, None,
        )
        if status != 0:
            self.skipTest(f"cannot set a test DACL here (error {status})")

        with self.assertRaisesRegex(viking.VaultError, "reachable by other accounts"):
            viking._windows_assert_private(path=target)

    def test_a_refused_file_is_not_left_behind(self) -> None:
        target = self.tmp / "refused.bin"
        original = viking._windows_assert_private
        viking._windows_assert_private = lambda **kwargs: (_ for _ in ()).throw(
            viking.VaultError("simulated refusal")
        )
        self.addCleanup(setattr, viking, "_windows_assert_private", original)

        with self.assertRaisesRegex(viking.VaultError, "simulated refusal"):
            viking._windows_open_private(target)
        self.assertFalse(target.exists(), "a refused write must leave nothing behind")

    def test_refuses_a_file_with_inherited_permissions(self) -> None:
        ordinary = self.write("ordinary.txt", b"not private")
        with self.assertRaisesRegex(viking.VaultError, "could not be confirmed"):
            viking._windows_assert_private(path=ordinary)

    def test_refuses_to_overwrite_an_existing_file(self) -> None:
        target = self.write("taken.bin")
        with self.assertRaises(FileExistsError):
            viking._windows_open_private(target)

    def test_append_mode_opens_an_existing_file(self) -> None:
        target = self.tmp / "log.jsonl"
        for chunk in (b"first record ", b"second record"):
            fd = viking._windows_open_private(target, append=True)
            try:
                os.write(fd, chunk)
            finally:
                os.close(fd)
        self.assertEqual(target.read_bytes(), b"first record second record")
        viking._windows_assert_private(path=target)


class PrivateTempFileTests(VaultTestCase):
    """The same guarantee, through the platform-independent entry point."""

    fast_kdf = False

    def test_temp_file_is_created_private(self) -> None:
        fd, path = viking._open_private_temp(self.tmp, ".probe.")
        try:
            self.assertTrue(path.exists())
            self.assertEqual(path.parent, self.tmp)
            if WINDOWS:
                viking._windows_assert_private(path=path)
            else:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)
        finally:
            os.close(fd)
            path.unlink()

    def test_names_do_not_collide(self) -> None:
        first = viking._open_private_temp(self.tmp, ".probe.")
        second = viking._open_private_temp(self.tmp, ".probe.")
        try:
            self.assertNotEqual(first[1], second[1])
        finally:
            for fd, path in (first, second):
                os.close(fd)
                path.unlink()


class AtomicWriteTests(VaultTestCase):
    fast_kdf = False

    def test_writes_content(self) -> None:
        target = self.tmp / "out"
        viking.atomic_write(target, b"content")
        self.assertEqual(target.read_bytes(), b"content")

    def test_refuses_overwrite_without_force(self) -> None:
        target = self.write("out", b"original")
        with self.assertRaisesRegex(viking.VaultError, "already exists"):
            viking.atomic_write(target, b"replacement")
        self.assertEqual(target.read_bytes(), b"original")

    def test_overwrites_with_force(self) -> None:
        target = self.write("out", b"original")
        viking.atomic_write(target, b"replacement", overwrite=True)
        self.assertEqual(target.read_bytes(), b"replacement")

    def test_no_temporary_file_survives_a_failure(self) -> None:
        # A failure while restricting permissions once left the descriptor open,
        # so Windows refused to unlink the temporary file.
        def explode(path, *, fd=None):
            raise viking.VaultError("simulated permission failure")

        original = viking.secure_file_permissions
        viking.secure_file_permissions = explode
        self.addCleanup(setattr, viking, "secure_file_permissions", original)

        with self.assertRaises(viking.VaultError):
            viking.atomic_write(self.tmp / "out", b"secret")
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_original_survives_a_failure_mid_write(self) -> None:
        target = self.write("out", b"original")

        original = viking.secure_file_permissions
        viking.secure_file_permissions = lambda path, *, fd=None: (_ for _ in ()).throw(
            viking.VaultError("simulated")
        )
        self.addCleanup(setattr, viking, "secure_file_permissions", original)

        with self.assertRaises(viking.VaultError):
            viking.atomic_write(target, b"replacement", overwrite=True)
        self.assertEqual(target.read_bytes(), b"original")

    def test_refuses_when_disk_space_is_short(self) -> None:
        original = viking.shutil.disk_usage
        viking.shutil.disk_usage = lambda path: os.terminal_size((0, 0)) and type(
            "Usage", (), {"free": 0, "total": 0, "used": 0}
        )()
        self.addCleanup(setattr, viking.shutil, "disk_usage", original)

        with self.assertRaisesRegex(viking.VaultError, "free disk space"):
            viking.atomic_write(self.tmp / "out", b"content")

    @unittest.skipUnless(POSIX, "POSIX permission bits")
    def test_written_file_is_private(self) -> None:
        target = self.tmp / "out"
        viking.atomic_write(target, b"secret")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode) & 0o077, 0)


class FileOperationTests(VaultTestCase):
    def test_encrypt_decrypt_round_trip(self) -> None:
        source = self.write("in.txt", b"the original bytes\x00\xff")
        vault = self.tmp / "out.vault"
        recovered = self.tmp / "back.txt"

        viking.encrypt_file(source, vault, PASSWORD)
        viking.decrypt_file(vault, recovered, PASSWORD)
        self.assertEqual(recovered.read_bytes(), source.read_bytes())

    def test_vault_is_wrapped_rune_text(self) -> None:
        source = self.write("in.txt", b"x" * 500)
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        text = vault.read_text(encoding="utf-8")
        self.assertTrue(all(len(line) <= 80 for line in text.splitlines()))
        self.assertTrue(set(text.replace("\n", "")) <= viking.RUNE_SET)

    def test_same_plaintext_encrypts_differently(self) -> None:
        source = self.write("in.txt", b"repeatable")
        first, second = self.tmp / "a.vault", self.tmp / "b.vault"
        viking.encrypt_file(source, first, PASSWORD)
        viking.encrypt_file(source, second, PASSWORD)
        self.assertNotEqual(first.read_bytes(), second.read_bytes())

    def test_wrong_password_is_rejected(self) -> None:
        source = self.write("in.txt")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)
        with self.assertRaisesRegex(viking.VaultError, "Wrong password"):
            viking.decrypt_file(vault, self.tmp / "back.txt", "another-password-entirely")

    def test_tampered_ciphertext_is_rejected(self) -> None:
        source = self.write("in.txt")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        text = vault.read_text(encoding="utf-8")
        position = len(text) // 2
        swapped = viking.RUNES[(viking.RUNES.index(text[position]) + 1) % 64]
        vault.write_text(text[:position] + swapped + text[position + 1 :], encoding="utf-8")

        with self.assertRaisesRegex(viking.VaultError, "Wrong password"):
            viking.decrypt_file(vault, self.tmp / "back.txt", PASSWORD)

    def test_plaintext_over_the_limit_is_refused(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "larger than"):
            viking.encrypt_bytes(b"x" * (viking.MAX_PLAINTEXT_BYTES + 1), PASSWORD)

    def test_rotate_to_a_new_file(self) -> None:
        source = self.write("in.txt", b"rotate me")
        vault, rotated = self.tmp / "a.vault", self.tmp / "b.vault"
        viking.encrypt_file(source, vault, PASSWORD)
        viking.rotate_file(vault, rotated, PASSWORD, "a-second-password-of-length")

        self.assertEqual(
            viking.decrypt_bytes(viking.read_vault(rotated), "a-second-password-of-length"),
            b"rotate me",
        )
        # The original still opens with the original password.
        self.assertEqual(viking.decrypt_bytes(viking.read_vault(vault), PASSWORD), b"rotate me")

    def test_rotate_in_place(self) -> None:
        source = self.write("in.txt", b"rotate me")
        vault = self.tmp / "a.vault"
        viking.encrypt_file(source, vault, PASSWORD)
        viking.rotate_file(vault, vault, PASSWORD, "a-second-password-of-length", in_place=True)

        self.assertEqual(
            viking.decrypt_bytes(viking.read_vault(vault), "a-second-password-of-length"),
            b"rotate me",
        )

    def test_vault_file_must_be_utf8(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "not valid UTF-8 rune text"):
            viking.read_vault(self.write("bad.vault", b"\xff\xfe\x00"))


class InspectionTests(VaultTestCase):
    def test_reported_sizes_follow_the_arithmetic(self) -> None:
        profile = FAST_PROFILE
        for size in (0, 1, 28, 500):
            with self.subTest(size=size):
                vault = viking.encrypt_bytes(b"x" * size, PASSWORD)
                report = viking.inspect_vault(vault)
                overhead = (
                    viking.HEADER_LEN + profile.salt_len + profile.nonce_len + viking.TAG_LEN
                )
                self.assertEqual(report.plaintext_bytes, size)
                self.assertEqual(report.payload_bytes, size + overhead)
                self.assertEqual(
                    report.rune_characters, (report.payload_bytes * 4 + 2) // 3
                )

    def test_inspection_does_not_detect_tampering(self) -> None:
        # Documented behaviour: check proves well-formed, never unmodified.
        vault = viking.encrypt_bytes(b"payload", PASSWORD)
        position = len(vault) // 2
        swapped = viking.RUNES[(viking.RUNES.index(vault[position]) + 1) % 64]
        tampered = vault[:position] + swapped + vault[position + 1 :]

        viking.inspect_vault(tampered)  # passes
        with self.assertRaises(viking.VaultError):
            viking.decrypt_bytes(tampered, PASSWORD)

    def test_truncated_payload_is_rejected(self) -> None:
        vault = viking.encrypt_bytes(b"payload", PASSWORD)
        with self.assertRaisesRegex(viking.VaultError, "invalid length"):
            viking.inspect_vault(vault[:20])


class VerifyTests(VaultTestCase):
    """verify proves authentication without the plaintext reaching disk."""

    def setUp(self) -> None:
        super().setUp()
        self.source = self.write("in.txt", b"authentic content")
        self.vault = self.tmp / "out.vault"
        viking.encrypt_file(self.source, self.vault, PASSWORD)
        self.key = self.keyfile()

    def test_authentic_vault_passes(self) -> None:
        read_bytes, report = viking.verify_file(self.vault, PASSWORD)
        self.assertEqual(report.plaintext_bytes, len(b"authentic content"))
        self.assertEqual(read_bytes, len(self.vault.read_bytes()))

    def test_returns_no_plaintext(self) -> None:
        # The API must not hand back what it decrypted, or a caller could log
        # it, hold it, or write it out by accident.
        result = viking.verify_file(self.vault, PASSWORD)
        self.assertEqual(len(result), 2)
        self.assertIsInstance(result[0], int)
        self.assertIsInstance(result[1], viking.VaultInspection)
        self.assertNotIn(b"authentic", repr(result).encode())

    def test_wrong_password_fails(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "Wrong password"):
            viking.verify_file(self.vault, "a-completely-different-password")

    def test_tampered_vault_fails_where_check_passes(self) -> None:
        text = self.vault.read_text(encoding="utf-8")
        position = len(text) // 2
        swapped = viking.RUNES[(viking.RUNES.index(text[position]) + 1) % 64]
        tampered = self.tmp / "tampered.vault"
        tampered.write_text(
            text[:position] + swapped + text[position + 1 :], encoding="utf-8"
        )

        viking.check_file(tampered)  # structure is still fine
        with self.assertRaisesRegex(viking.VaultError, "Wrong password"):
            viking.verify_file(tampered, PASSWORD)

    def test_writes_nothing_without_an_audit_log(self) -> None:
        before = sorted(p.name for p in self.tmp.iterdir())
        self.run_quietly(
            ["verify", str(self.vault), "--password-file", str(self.key)]
        )
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), before)

    def test_creates_only_the_audit_log_when_asked(self) -> None:
        # With --audit-log exactly one new file is expected: the log itself.
        before = {p.name for p in self.tmp.iterdir()}
        log = self.tmp / "audit.jsonl"
        self.run_quietly(
            [
                "verify",
                str(self.vault),
                "--password-file",
                str(self.key),
                "--audit-log",
                str(log),
            ]
        )
        created = {p.name for p in self.tmp.iterdir()} - before
        self.assertEqual(created, {"audit.jsonl"})

    def test_audit_record_has_no_output_bytes(self) -> None:
        log = self.tmp / "audit.jsonl"
        self.run_quietly(
            [
                "verify",
                str(self.vault),
                "--password-file",
                str(self.key),
                "--audit-log",
                str(log),
            ]
        )
        outcome = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(outcome["operation"], "verify")
        self.assertTrue(outcome["success"])
        self.assertNotIn("output_bytes", outcome)

    def test_password_file_may_not_be_the_vault(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "must not be the vault"):
            viking.preflight_read_paths(
                self.vault, password_file=self.vault, audit_log=None
            )


class AuditLogTests(VaultTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.log = self.tmp / "audit.jsonl"

    def records(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_writes_a_start_and_an_outcome_record(self) -> None:
        source = self.write("in.txt", b"logged")
        self.run_quietly(
            [
                "encrypt",
                str(source),
                str(self.tmp / "out.vault"),
                "--password-file",
                str(self.keyfile()),
                "--audit-log",
                str(self.log),
            ]
        )
        records = self.records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["error_type"], "started")
        self.assertFalse(records[0]["success"])
        self.assertTrue(records[1]["success"])
        self.assertEqual(records[1]["input_bytes"], 6)

    def test_records_never_contain_the_password_or_plaintext(self) -> None:
        source = self.write("in.txt", b"a distinctive plaintext")
        self.run_quietly(
            [
                "encrypt",
                str(source),
                str(self.tmp / "out.vault"),
                "--password-file",
                str(self.keyfile()),
                "--audit-log",
                str(self.log),
            ]
        )
        text = self.log.read_text(encoding="utf-8")
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn("distinctive", text)
        self.assertNotIn("in.txt", text)

    def test_failure_records_the_exception_type_only(self) -> None:
        source = self.write("in.txt", b"logged")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        with self.assertRaises(viking.VaultError):
            self.run_quietly(
                [
                    "decrypt",
                    str(vault),
                    str(self.tmp / "back.txt"),
                    "--password-file",
                    str(self.keyfile("wrong.txt", "a-completely-different-password")),
                    "--audit-log",
                    str(self.log),
                ]
            )
        self.assertEqual(self.records()[-1]["error_type"], "VaultError")

    def test_a_failing_success_record_is_not_logged_as_a_failure(self) -> None:
        # The vault is on disk. Recording it as failed would make the log lie.
        source = self.write("in.txt", b"logged")
        real = viking.append_audit_event

        def fail_success_records(path, **kwargs):
            if kwargs.get("success") is True:
                raise viking.VaultError("simulated audit failure")
            return real(path, **kwargs)

        viking.append_audit_event = fail_success_records
        self.addCleanup(setattr, viking, "append_audit_event", real)

        vault = self.tmp / "out.vault"
        with self.assertRaisesRegex(viking.VaultError, "operation completed"):
            self.run_quietly(
                [
                    "encrypt",
                    str(source),
                    str(vault),
                    "--password-file",
                    str(self.keyfile()),
                    "--audit-log",
                    str(self.log),
                ]
            )

        self.assertTrue(vault.exists())
        outcomes = [r for r in self.records() if r.get("error_type") != "started"]
        self.assertEqual(outcomes, [], "no outcome record may claim the operation failed")

    def test_a_failing_audit_write_does_not_mask_the_real_error(self) -> None:
        source = self.write("in.txt", b"logged")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        real = viking.append_audit_event
        calls = {"n": 0}

        def flaky(path, **kwargs):
            calls["n"] += 1
            if calls["n"] > 1:
                raise viking.VaultError("simulated audit failure")
            return real(path, **kwargs)

        viking.append_audit_event = flaky
        self.addCleanup(setattr, viking, "append_audit_event", real)

        with self.assertRaisesRegex(viking.VaultError, "Wrong password"):
            self.run_quietly(
                [
                    "decrypt",
                    str(vault),
                    str(self.tmp / "back.txt"),
                    "--password-file",
                    str(self.keyfile("wrong.txt", "a-completely-different-password")),
                    "--audit-log",
                    str(self.log),
                ]
            )


class CliTests(VaultTestCase):
    def test_unattended_round_trip(self) -> None:
        source = self.write("in.txt", b"unattended")
        vault = self.tmp / "out.vault"
        recovered = self.tmp / "back.txt"
        key = self.keyfile()

        self.run_quietly(["encrypt", str(source), str(vault), "--password-file", str(key)])
        self.run_quietly(["check", str(vault)])
        self.run_quietly(["decrypt", str(vault), str(recovered), "--password-file", str(key)])
        self.assertEqual(recovered.read_bytes(), b"unattended")

    def test_unattended_rotate_needs_two_files(self) -> None:
        source = self.write("in.txt", b"rotate")
        vault = self.tmp / "out.vault"
        old, new = self.keyfile("old.txt"), self.keyfile("new.txt", "the-next-password-here")

        self.run_quietly(["encrypt", str(source), str(vault), "--password-file", str(old)])
        self.run_quietly(
            [
                "rotate",
                str(vault),
                "--in-place",
                "--password-file",
                str(old),
                "--new-password-file",
                str(new),
            ]
        )
        recovered = self.tmp / "back.txt"
        self.run_quietly(["decrypt", str(vault), str(recovered), "--password-file", str(new)])
        self.assertEqual(recovered.read_bytes(), b"rotate")

    def test_supplied_password_still_meets_the_minimum(self) -> None:
        source = self.write("in.txt")
        with self.assertRaisesRegex(viking.VaultError, "at least"):
            self.run_quietly(
                [
                    "encrypt",
                    str(source),
                    str(self.tmp / "out.vault"),
                    "--password-file",
                    str(self.keyfile("short.txt", "tooshort")),
                ]
            )

    def test_password_delivery_flags_are_mutually_exclusive(self) -> None:
        argv = [
            "encrypt",
            "a",
            "b",
            "--password-file",
            "c",
            "--password-out",
            "d",
        ]
        with self.quiet(), self.assertRaises(SystemExit) as raised:
            viking.build_parser().parse_args(argv)
        self.assertEqual(raised.exception.code, 2)

    def test_rotate_rejects_a_target_with_in_place(self) -> None:
        namespace = viking.build_parser().parse_args(
            ["rotate", "a.vault", "b.vault", "--in-place"]
        )
        with self.assertRaisesRegex(viking.VaultError, "separate target file"):
            viking._resolve_rotate_target(namespace)

    def test_rotate_requires_a_target_or_in_place(self) -> None:
        namespace = viking.build_parser().parse_args(["rotate", "a.vault"])
        with self.assertRaisesRegex(viking.VaultError, "Provide a target file"):
            viking._resolve_rotate_target(namespace)

    def test_expected_failures_exit_with_code_one(self) -> None:
        original = sys.argv
        sys.argv = ["viking.py", "check", str(self.tmp / "absent.vault")]
        self.addCleanup(setattr, sys, "argv", original)

        with self.quiet(), self.assertRaises(SystemExit) as raised:
            viking.main()
        self.assertEqual(raised.exception.code, 1)


class InteractiveTests(VaultTestCase):
    """Interactive mode delegates to run_cli, so it cannot drift from the CLI."""

    def answer(self, *replies: str) -> None:
        stream = iter(replies)
        viking.input = lambda prompt="": next(stream)
        self.addCleanup(lambda: viking.__dict__.pop("input", None))

    def use_password(self, password: str = PASSWORD) -> None:
        original = viking.getpass
        viking.getpass = lambda prompt="": password
        self.addCleanup(setattr, viking, "getpass", original)

    def test_encrypt_then_decrypt_a_file(self) -> None:
        source = self.write("in.txt", b"interactive")
        vault = self.tmp / "out.vault"
        key = self.tmp / "key.txt"

        self.answer("e", str(source), str(vault), str(key))
        self.use_password("")  # empty prompt: generate a password
        with self.quiet():
            viking.run_interactive()
        self.assertTrue(vault.exists())

        recovered = self.tmp / "back.txt"
        self.answer("d", str(vault), str(recovered))
        self.use_password(key.read_text(encoding="utf-8").strip())
        with self.quiet():
            viking.run_interactive()
        self.assertEqual(recovered.read_bytes(), b"interactive")

    def test_verify_mode_authenticates(self) -> None:
        source = self.write("in.txt", b"verify me")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        self.answer("v", str(vault))
        self.use_password(PASSWORD)
        with self.quiet():
            viking.run_interactive()

    def test_check_reports_without_a_password(self) -> None:
        source = self.write("in.txt", b"inspect me")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)

        self.answer("c", str(vault))
        with self.quiet():
            viking.run_interactive()  # must not prompt for a password

    def test_rotate_in_place(self) -> None:
        source = self.write("in.txt", b"rotate me")
        vault = self.tmp / "out.vault"
        viking.encrypt_file(source, vault, PASSWORD)
        key = self.tmp / "new-key.txt"

        replies = iter(["r", str(vault), "y", str(key)])
        viking.input = lambda prompt="": next(replies)
        self.addCleanup(lambda: viking.__dict__.pop("input", None))

        original = viking.getpass
        viking.getpass = lambda prompt="": PASSWORD if "Current" in prompt else ""
        self.addCleanup(setattr, viking, "getpass", original)

        with self.quiet():
            viking.run_interactive()
        self.assertEqual(
            viking.decrypt_bytes(
                viking.read_vault(vault), key.read_text(encoding="utf-8").strip()
            ),
            b"rotate me",
        )

    def test_encrypt_typed_text_and_paste_it_back(self) -> None:
        key = self.tmp / "key.txt"
        self.answer("e", "", str(key), "a line of typed text")
        self.use_password("")

        printed: list[str] = []
        original = viking.print_vault
        viking.print_vault = lambda vault: printed.append(vault)
        self.addCleanup(setattr, viking, "print_vault", original)

        with self.quiet():
            viking.run_interactive()

        self.answer("d", "", printed[0])
        self.use_password(key.read_text(encoding="utf-8").strip())
        with self.quiet():
            viking.run_interactive()

    def test_pasted_runes_holding_binary_are_refused(self) -> None:
        vault = viking.encrypt_bytes(b"\xff\xfe not text", PASSWORD)
        self.answer("d", "", vault)
        self.use_password(PASSWORD)
        with self.quiet(), self.assertRaisesRegex(viking.VaultError, "not UTF-8 text"):
            viking.run_interactive()

    def test_rejects_an_unknown_mode(self) -> None:
        self.answer("x")
        with self.assertRaisesRegex(viking.VaultError, "Choose e, d, r, c or v"):
            viking.run_interactive()

    def test_never_overwrites_without_force(self) -> None:
        source = self.write("in.txt", b"interactive")
        existing = self.write("out.vault", b"do not clobber")

        self.answer("e", str(source), str(existing), str(self.tmp / "key.txt"))
        self.use_password("")
        with self.quiet(), self.assertRaisesRegex(viking.VaultError, "already exists"):
            viking.run_interactive()
        self.assertEqual(existing.read_bytes(), b"do not clobber")


class EntryPointTests(VaultTestCase):
    """main() turns expected failures into exit codes, never tracebacks."""

    fast_kdf = False

    def run_main(self, *argv: str) -> int:
        original = sys.argv
        sys.argv = ["viking.py", *argv]
        self.addCleanup(setattr, sys, "argv", original)
        with self.quiet(), self.assertRaises(SystemExit) as raised:
            viking.main()
        return raised.exception.code

    def test_interrupt_exits_with_130(self) -> None:
        original = viking.run_cli
        viking.run_cli = lambda argv: (_ for _ in ()).throw(KeyboardInterrupt())
        self.addCleanup(setattr, viking, "run_cli", original)
        self.assertEqual(self.run_main("check", "x.vault"), 130)

    def test_unprintable_output_exits_with_1(self) -> None:
        original = viking.run_cli
        viking.run_cli = lambda argv: "runes".encode("cp1252").decode("ascii")
        self.addCleanup(setattr, viking, "run_cli", original)
        # A stream that cannot render runes must produce a message, not a trace.
        viking.run_cli = lambda argv: (_ for _ in ()).throw(
            UnicodeEncodeError("charmap", "ᚠ", 0, 1, "unmappable")
        )
        self.assertEqual(self.run_main("check", "x.vault"), 1)

    def test_memory_exhaustion_is_reported_not_raised(self) -> None:
        original = viking.run_cli
        viking.run_cli = lambda argv: (_ for _ in ()).throw(MemoryError())
        self.addCleanup(setattr, viking, "run_cli", original)
        self.assertEqual(self.run_main("check", "x.vault"), 1)

    def test_no_arguments_enters_interactive_mode(self) -> None:
        entered: list[bool] = []
        original = viking.run_interactive
        viking.run_interactive = lambda: entered.append(True)
        self.addCleanup(setattr, viking, "run_interactive", original)

        argv = sys.argv
        sys.argv = ["viking.py"]
        self.addCleanup(setattr, sys, "argv", argv)
        with self.quiet():
            viking.main()
        self.assertEqual(entered, [True])


class RotatePreflightTests(VaultTestCase):
    """The rotate path has the widest set of role conflicts to reject."""

    fast_kdf = False

    def setUp(self) -> None:
        super().setUp()
        self.vault = self.write("a.vault")
        self.target = self.tmp / "b.vault"
        self.log = self.tmp / "audit.jsonl"

    def preflight(self, **overrides) -> None:
        arguments = dict(
            password_out=None, password_file=None, new_password_file=None,
            audit_log=None, force=False, in_place=False,
        )
        arguments.update(overrides)
        viking.preflight_rotate_paths(self.vault, self.target, **arguments)

    def test_password_out_may_not_be_the_vault(self) -> None:
        # force=True gets past the overwrite guard, which fires first, so the
        # role conflict itself is what this asserts.
        with self.assertRaisesRegex(viking.VaultError, "must not be the vault"):
            self.preflight(password_out=self.vault, force=True)

    def test_password_out_over_an_existing_file_needs_force(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "already exists"):
            self.preflight(password_out=self.write("taken.txt"))

    def test_password_out_may_not_be_the_new_vault(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "Vault and password file"):
            self.preflight(password_out=self.target)

    def test_audit_log_may_not_be_the_new_vault(self) -> None:
        with self.assertRaisesRegex(viking.VaultError, "New vault and audit log"):
            self.preflight(audit_log=self.target)

    def test_audit_log_may_not_be_the_password_file(self) -> None:
        shared = self.keyfile("shared.txt")
        with self.assertRaisesRegex(viking.VaultError, "Password file and audit log"):
            self.preflight(password_out=shared, audit_log=shared, force=True)

    def test_a_clean_combination_is_accepted(self) -> None:
        self.preflight(password_out=self.tmp / "new-key.txt", audit_log=self.log)


class ShippedProfileTests(VaultTestCase):
    """A few tests on the real profile, so the shipped parameters are proven."""

    fast_kdf = False

    def test_round_trip_with_the_shipped_parameters(self) -> None:
        vault = viking.encrypt_bytes(b"the shipped profile", PASSWORD)
        self.assertEqual(viking.decrypt_bytes(vault, PASSWORD), b"the shipped profile")

    def test_current_version_has_a_self_test_vector(self) -> None:
        self.assertIn(viking.CURRENT_FORMAT_VERSION, viking.SELF_TEST_VECTORS)
        self.assertEqual(set(viking.PROFILES) - set(viking.SELF_TEST_VECTORS), set())

    def test_profile_keys_match_their_version_field(self) -> None:
        for version, profile in viking.PROFILES.items():
            self.assertEqual(version, profile.version)

    def test_every_profile_fits_the_header_format(self) -> None:
        for profile in viking.PROFILES.values():
            self.assertEqual(len(viking.build_header(profile)), viking.HEADER_LEN)


class SelfTestGuardTests(VaultTestCase):
    """run_self_test() must refuse to run if a profile has no fixed vector."""

    def test_refuses_a_profile_with_no_test_vector(self) -> None:
        # setUp (fast_kdf defaults to True) registers FAST_PROFILE as version
        # 99 without adding a matching SELF_TEST_VECTORS entry, so the guard
        # should trip on it directly -- no extra setup needed.
        self.assertNotIn(FAST_VERSION, viking.SELF_TEST_VECTORS)
        with self.assertRaisesRegex(viking.VaultError, r"\[99\]"):
            viking.run_self_test()


class DescriptionTests(unittest.TestCase):
    """Tests for algorithm description fallbacks when unknown IDs are supplied."""

    def test_describe_kdf_unknown_id(self) -> None:
        profile = dataclasses.replace(viking.PROFILES[1], kdf_id=99)
        self.assertEqual(viking.describe_kdf(profile), "unknown KDF id 99")

    def test_describe_aead_unknown_id(self) -> None:
        profile = dataclasses.replace(viking.PROFILES[1], aead_id=99)
        self.assertEqual(viking.describe_aead(profile), "unknown AEAD id 99")


if __name__ == "__main__":
    unittest.main()
