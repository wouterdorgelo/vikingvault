#!/usr/bin/env python3
"""Tests for tools/check_docs.py -- the gate that guards everything else.

631 lines decide whether a change may be committed, and until now nothing
decided whether those 631 lines still work. A checker that quietly stops
checking is worse than no checker: it reports green while guarding nothing.

Line coverage would not settle that. Executing a check proves it ran, not that
it detects anything. So the binding test here is mutation: break one thing,
and assert that the check named for it fails. A coverage map then closes the
set, so a new check cannot be added without a deliberate decision about how it
is proven.

Run with the rest of the suite:

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location("check_docs", ROOT / "tools" / "check_docs.py")
check_docs = importlib.util.module_from_spec(_spec)
sys.modules["check_docs"] = check_docs
_spec.loader.exec_module(check_docs)

COPY_IGNORE = shutil.ignore_patterns(
    ".git", "__pycache__", "*.pyc", ".coverage", ".cov.json",
    ".venv", "venv", "env",  # a populated venv triples the suite's runtime
)


# --------------------------------------------------------------------------
# Layer A: the parsing helpers, in-process and fast.
# --------------------------------------------------------------------------


class SlugTests(unittest.TestCase):
    def test_lowercases_and_hyphenates(self) -> None:
        self.assertEqual(check_docs.slug("How-to guides"), "how-to-guides")

    def test_drops_markdown_emphasis(self) -> None:
        self.assertEqual(check_docs.slug("`verify` **now**"), "verify-now")

    def test_drops_punctuation(self) -> None:
        self.assertEqual(check_docs.slug("Why icacls fails?"), "why-icacls-fails")


class TableRowTests(unittest.TestCase):
    def test_splits_cells_and_skips_the_separator(self) -> None:
        rows = check_docs.table_rows(
            "| Message | Meaning |\n| --- | --- |\n| `a` | means a |\n"
        )
        self.assertEqual(rows, [["Message", "Meaning"], ["`a`", "means a"]])

    def test_ignores_prose(self) -> None:
        self.assertEqual(check_docs.table_rows("just a sentence\n"), [])

    def test_keeps_empty_cells(self) -> None:
        rows = check_docs.table_rows("| a |  | c |\n")
        self.assertEqual(rows, [["a", "", "c"]])


class SectionTests(unittest.TestCase):
    def test_keys_by_heading_and_strips_backticks(self) -> None:
        sections = check_docs._sections("## `verify`\nbody text\n## Limits\nmore\n")
        self.assertEqual(sorted(sections), ["Limits", "verify"])
        self.assertIn("body text", sections["verify"])

    def test_ignores_other_heading_levels(self) -> None:
        self.assertEqual(check_docs._sections("# Title\n### Deep\n"), {})


class ErrorFragmentTests(unittest.TestCase):
    def test_finds_every_message_in_the_source(self) -> None:
        fragments = check_docs.collect_error_fragments()
        self.assertGreater(len(fragments), 50)
        self.assertIn("Wrong password, or the vault has been modified.", fragments)

    def test_takes_the_longest_literal_run_of_an_f_string(self) -> None:
        import ast

        node = ast.parse('f"prefix {x} the longer trailing part"').body[0].value
        self.assertEqual(
            check_docs._literal_parts(node), ["prefix ", " the longer trailing part"]
        )


# --------------------------------------------------------------------------
# Layer B: mutation tests, end to end against the real entry point.
# --------------------------------------------------------------------------


def _edit(relative: str, old: str, new: str):
    """A mutation that rewrites one fragment of one file."""

    def mutate(root: Path) -> None:
        path = root / relative
        text = path.read_text(encoding="utf-8")
        if old not in text:
            raise AssertionError(f"{relative} no longer contains {old!r}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    return mutate


def _create(relative: str, content: str = "leaked\n"):
    def mutate(root: Path) -> None:
        (root / relative).write_text(content, encoding="utf-8")

    return mutate


def _commit_secret(root: Path) -> None:
    (root / "challenge.txt").write_text("leaked\n", encoding="utf-8")
    subprocess.run(["git", "add", "-f", "challenge.txt"], cwd=root, capture_output=True)
    subprocess.run(
        ["git", "commit", "-q", "-m", "leak"], cwd=root, capture_output=True
    )


# One mutation per check family. The label is the assertion: a non-zero exit
# alone would let a check fail for entirely the wrong reason.
MUTATIONS: list[tuple[str, object, str]] = [
    ("constant drift", _edit("viking.py", "MIN_MANUAL_PASSWORD_CHARS: Final = 20",
                             "MIN_MANUAL_PASSWORD_CHARS: Final = 21"), "min typed password"),
    ("stale KDF anywhere", _edit("docs/reference/audit-log.md", "# Audit log",
                                 "# Audit log\n\nArgon2id (t=9, m=1 MiB, p=1)"),
     "every KDF description is current"),
    ("unknown digest", _edit("docs/reference/audit-log.md", "# Audit log",
                             "# Audit log\n\n" + "a" * 64),
     "every SHA-256 is a known test vector"),
    ("stale version", _edit("viking.py", 'APP_VERSION: Final = "1.0.0"',
                            'APP_VERSION: Final = "9.9.9"'),
     "every application version is current"),
    ("undocumented subcommand", _edit(
        "viking.py", 'subparsers.add_parser("self-test"',
        'subparsers.add_parser("ghost", help="Undocumented.")\n    subparsers.add_parser("self-test"'),
     "subcommands documented"),
    ("undocumented option", _edit(
        "viking.py", 'check.add_argument("input", type=Path, help="Vault file with runes")',
        'check.add_argument("input", type=Path, help="Vault file with runes")\n'
        '    check.add_argument("--ghost", action="store_true", help="Undocumented.")'),
     "command arguments documented"),
    ("mutual exclusion undocumented", _edit(
        "docs/reference/cli.md",
        "`--password-out`, `--show-password` and `--password-file` are mutually exclusive.",
        "These flags do different things."),
     "mutually exclusive groups documented"),
    ("stale usage block", _edit("docs/reference/cli.md", "check,verify,self-test", "check,self-test"),
     "quoted usage names every subcommand"),
    ("missing exit code", _edit("docs/reference/cli.md", "| `130` | Interrupted with Ctrl+C |", "")
     , "exit codes documented"),
    ("undocumented error", _edit(
        "viking.py", 'class VaultError(ValueError):\n    """Expected user-facing failure."""',
        'class VaultError(ValueError):\n    """Expected user-facing failure."""\n\n\n'
        'def _ghost() -> None:\n    raise VaultError("An undocumented ghost appeared.")'),
     "error messages have a catalogue row"),
    ("catalogue row without a remedy", _edit(
        "docs/reference/errors.md",
        "| `Unknown command.` | An unrecognised subcommand reached the dispatcher. | "
        "Not reachable through the CLI; report it as a bug. |",
        "| `Unknown command.` | An unrecognised subcommand reached the dispatcher. |  |"),
     "every catalogue row states meaning and remedy"),
    ("broken link", _edit("docs/README.md", "tutorials/your-first-vault.md", "tutorials/gone.md"),
     "links resolve"),
    ("broken anchor", _edit("README.md", "docs/README.md#how-to-guides", "docs/README.md#gone"),
     "all link anchors exist"),
    ("bare code fence", _edit("docs/reference/audit-log.md", "```json", "```"),
     "every code fence declares a language"),
    # Insert a heading directly above the fence rather than deleting prose:
    # removing one paragraph can leave another above it, and the check would
    # then be right to pass.
    ("mermaid without a summary", _edit(
        "docs/README.md", "```mermaid", "## Orientation\n\n```mermaid"),
     "Mermaid diagram has a text summary"),
    ("example size drift", _edit(
        "docs/tutorials/your-first-vault.md",
        "printf 'Odin gave an eye for wisdom.' > notes.txt",
        "printf 'Odin gave an eye for wisdom!!' > notes.txt"),
     "example rune count"),
    ("vault not marked binary", _edit(".gitattributes", "*.vault -text", ""),
     "vaults are marked binary"),
    ("external command reintroduced", _edit(
        "viking.py", "import struct", "import struct" + chr(10) + "import subprocess"),
     "no external commands are spawned"),
    ("dependency pins drift apart", _edit(
        "requirements-dev.txt", "cryptography==46.0.4", "cryptography==45.0.0"),
     "dependency pins agree"),
    ("secret in the tree", _create("challenge-key.txt"),
     "no secret files anywhere in the working tree"),
    ("secret nested in the tree", _create("docs/challenge.txt"),
     "no secret files anywhere in the working tree"),
    ("secret not ignored", _edit(".gitignore", "challenge-key.txt\n", ""),
     "secrets are gitignored"),
    ("secret committed", _commit_secret, "no secret in any commit"),
]


class CheckerRunner(unittest.TestCase):
    """Copies the project, mutates it, and runs the real checker over it."""

    def project_copy(self, *mutations) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        destination = Path(directory.name) / "project"
        shutil.copytree(ROOT, destination, ignore=COPY_IGNORE)

        subprocess.run(["git", "init", "-q"], cwd=destination, check=True)
        # Local identity: a machine without a global one cannot commit.
        for key, value in (("user.name", "Test"), ("user.email", "test@example.invalid")):
            subprocess.run(["git", "config", key, value], cwd=destination, check=True)

        for mutate in mutations:
            mutate(destination)
        return destination

    def run_checker(self, root: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "tools/check_docs.py"],
            cwd=root,
            capture_output=True,
            text=True,
        )


class BaselineTests(CheckerRunner):
    def test_an_untouched_copy_passes(self) -> None:
        result = self.run_checker(self.project_copy())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Docs match the code.", result.stdout)


class MutationTests(CheckerRunner):
    """One project copy for the whole table, restored between mutations.

    Copying the tree and running git init for each of the twenty-odd
    mutations dominated the suite's runtime. Each mutation touches one file,
    so the copy is made once and the tree put back afterwards.
    """

    def setUp(self) -> None:
        super().setUp()
        self.shared = self.project_copy()

    @staticmethod
    def _snapshot(root: Path) -> dict:
        return {
            path: path.read_bytes()
            for path in root.rglob("*")
            if path.is_file() and ".git" not in path.parts
        }

    @staticmethod
    def _restore(root: Path, snapshot: dict) -> None:
        for path, data in snapshot.items():
            if not path.exists() or path.read_bytes() != data:
                path.write_bytes(data)
        for path in list(root.rglob("*")):
            if path.is_file() and ".git" not in path.parts and path not in snapshot:
                path.unlink()

    def test_every_mutation_fails_its_own_check(self) -> None:
        for name, mutate, label in MUTATIONS:
            with self.subTest(mutation=name):
                # A commit cannot be undone by putting files back, so that one
                # mutation gets a copy of its own.
                own_copy = name == "secret committed"
                root = self.project_copy() if own_copy else self.shared
                snapshot = None if own_copy else self._snapshot(root)
                try:
                    mutate(root)
                    result = self.run_checker(root)
                    self.assertEqual(
                        result.returncode, 1,
                        f"{name} did not fail the run:" + chr(10) + result.stdout,
                    )
                    failed = [
                        line[6:]
                        for line in result.stdout.splitlines()
                        if line.startswith("FAIL  ")
                    ]
                    self.assertTrue(
                        any(label in line for line in failed),
                        f"{name}: expected a check containing {label!r}, got {failed}",
                    )
                finally:
                    if snapshot is not None:
                        self._restore(root, snapshot)


# --------------------------------------------------------------------------
# Layer C: completeness, so a new check cannot arrive untested.
# --------------------------------------------------------------------------

# Labels carry counts that grow with the project, so they are matched with the
# digits removed. Every emitted check must appear here: either a mutation
# proves it, or it is deliberately covered by another one.
COVERED_BY_FAMILY = {
    # One constant mutation stands for the whole family; they share a code path.
    "header length": "constant drift",
    "salt length": "constant drift",
    "nonce length": "constant drift",
    "tag length": "constant drift",
    "max plaintext": "constant drift",
    "max password": "constant drift",
    "generated password length": "constant drift",
    "max rune characters": "constant drift",
    "application version": "constant drift",
    "KDF description": "constant drift",
    "AEAD description": "constant drift",
    "rune block start": "constant drift",
    "rune block end": "constant drift",
    "self-test vector vN": "constant drift",
    "self-test output vN": "constant drift",
    "example payload size": "example size drift",
    "example plaintext size": "example size drift",
    # Introspection guards: they fail only if argparse internals change, which
    # no edit to this project can simulate.
    "subcommands discovered": "argparse internals; not reproducible by mutation",
    "argument introspection returned something": "argparse internals",
    "group introspection returned something": "argparse internals",
    # Git-state guards proven by the tracked/committed mutations.
    "git enforces the ignore rules at any depth": "secret not ignored",
    "no secret is tracked by git": "secret committed",
}


def _normalise(label: str) -> str:
    return re.sub(r"\d+", "N", label)


class CoverageMapTests(CheckerRunner):
    def test_every_emitted_check_is_accounted_for(self) -> None:
        result = self.run_checker(self.project_copy())
        emitted = {
            _normalise(line[6:])
            for line in result.stdout.splitlines()
            if line.startswith(("OK    ", "FAIL  "))
        }
        self.assertGreater(len(emitted), 30, "the checker emitted almost nothing")

        proven = {_normalise(label) for _, _, label in MUTATIONS}
        declared = {_normalise(label) for label in COVERED_BY_FAMILY}

        unaccounted = sorted(
            label
            for label in emitted
            if label not in declared
            and not any(proof in label for proof in proven)
        )
        self.assertEqual(
            unaccounted,
            [],
            "checks with neither a mutation nor an entry in COVERED_BY_FAMILY:\n  "
            + "\n  ".join(unaccounted),
        )


class SurfaceTests(unittest.TestCase):
    """Pin the command names; leave the counts free to grow."""

    def test_expected_commands_are_discovered(self) -> None:
        import argparse

        viking = check_docs.load_viking()
        parser = viking.build_parser()
        subparsers = next(
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        self.assertEqual(
            sorted(subparsers.choices),
            ["check", "decrypt", "encrypt", "rotate", "self-test", "verify"],
        )

    def test_introspection_returns_arguments_and_groups(self) -> None:
        import argparse

        viking = check_docs.load_viking()
        parser = viking.build_parser()
        subparsers = next(
            action
            for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)
        )
        arguments = sum(len(sub._actions) for sub in subparsers.choices.values())
        groups = sum(
            len(sub._mutually_exclusive_groups) for sub in subparsers.choices.values()
        )
        self.assertGreater(arguments, 0)
        self.assertGreater(groups, 0)


if __name__ == "__main__":
    unittest.main()
