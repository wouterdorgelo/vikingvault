#!/usr/bin/env python3
"""Verify that the documentation still matches viking.py.

The README once drifted out of sync with the code -- wrong KDF parameters, a
wrong filename, a wrong description of the password prompt -- and nothing
noticed. This script turns that class of mistake into a failing build.

It checks nine things:

1. Constants     -- values derived from the code appear verbatim in the docs.
2. Stale values  -- no document anywhere quotes an outdated KDF setting, hash
                    or application version.
3. CLI surface   -- every subcommand, option, argument, mutually exclusive
                    group and exit code is documented in its own section.
4. Error catalog -- every message the code can raise has its own catalogue row,
                    complete with a meaning and a remedy.
5. Links         -- every relative link and heading anchor resolves.
6. Conventions   -- every code fence declares a language, and every Mermaid
                    diagram is preceded by a prose summary.
7. Example sizes -- the numbers shown in example output are arithmetically right.
8. Repository    -- one dependency pin everywhere, and vault files marked
                    binary so git never rewrites them.
9. Secrets       -- the challenge plaintext and password are absent from the
                    whole working tree at any depth, ignored by git, untracked
                    and not in history.

Run it before committing any change to the code or the docs:

    python tools/check_docs.py
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "viking.py"

CLI = "docs/reference/cli.md"
FORMAT = "docs/reference/vault-format.md"
ERRORS = "docs/reference/errors.md"
TUTORIAL = "docs/tutorials/your-first-vault.md"
VERIFY = "docs/how-to/verify-a-vault.md"


class Report:
    """Collects results and prints one line per check."""

    def __init__(self) -> None:
        self.failures: list[str] = []

    def check(self, label: str, ok: bool, detail: str = "") -> None:
        print(f"{'OK  ' if ok else 'FAIL'}  {label}")
        if not ok:
            self.failures.append(label)
            for line in detail.splitlines():
                print(f"        {line}")

    def contains(self, label: str, needle: str, *docs: str) -> None:
        missing = [doc for doc in docs if needle not in read(doc)]
        self.contains_detail(label, missing, needle)

    def contains_detail(self, label: str, missing: list[str], needle: str) -> None:
        self.check(
            label,
            not missing,
            f"expected: {needle!r}\nmissing from: {', '.join(missing)}",
        )


# Directories that are not the project: a virtual environment can hold
# thousands of files, including markdown shipped by packages.
EXCLUDED_DIRS = frozenset({".git", ".venv", "venv", "env", "__pycache__", "node_modules"})


def project_files(pattern: str):
    """Every project file matching a glob, skipping vendored directories."""
    for path in sorted(ROOT.rglob(pattern)):
        if EXCLUDED_DIRS.isdisjoint(path.parts):
            yield path


_cache: dict[str, str] = {}


def read(relative: str) -> str:
    if relative not in _cache:
        _cache[relative] = (ROOT / relative).read_text(encoding="utf-8")
    return _cache[relative]


def load_viking():
    spec = importlib.util.spec_from_file_location("viking", SOURCE)
    module = importlib.util.module_from_spec(spec)
    sys.modules["viking"] = module
    spec.loader.exec_module(module)
    return module


def check_constants(report: Report, viking) -> None:
    """Values the docs quote must come from the code."""
    profile = viking.PROFILES[viking.CURRENT_FORMAT_VERSION]

    report.contains("header length", f"{viking.HEADER_LEN} bytes", FORMAT)
    report.contains("salt length", f"{profile.salt_len} bytes", FORMAT)
    report.contains("nonce length", f"{profile.nonce_len} bytes", FORMAT)
    report.contains("tag length", f"{viking.TAG_LEN} bytes", FORMAT)
    report.contains(
        "max plaintext", f"{viking.MAX_PLAINTEXT_BYTES:,} bytes", CLI, FORMAT
    )
    report.contains("max password", f"{viking.MAX_PASSWORD_BYTES:,} bytes", CLI)
    report.contains(
        "min typed password", f"{viking.MIN_MANUAL_PASSWORD_CHARS} characters", CLI
    )
    report.contains(
        "generated password length",
        f"{viking.GENERATED_PASSWORD_LENGTH} characters",
        CLI,
    )
    report.contains("max rune characters", f"{viking.max_rune_characters():,}", CLI, FORMAT)
    report.contains("application version", viking.APP_VERSION, CLI)
    report.contains(
        "KDF description", viking.describe_kdf(profile), CLI, FORMAT, TUTORIAL
    )
    report.contains("AEAD description", viking.describe_aead(profile), CLI, FORMAT)
    report.contains(
        "rune block start", f"U+{ord(viking.RUNES[0]):04X}", FORMAT
    )
    report.contains("rune block end", f"U+{ord(viking.RUNES[-1]):04X}", FORMAT)

    for version, digest in sorted(viking.SELF_TEST_VECTORS.items()):
        report.contains(f"self-test vector v{version}", digest, FORMAT)

    # The self-test prints one line per version; the docs quote it verbatim.
    for version in sorted(viking.PROFILES):
        current = " (current)" if version == viking.CURRENT_FORMAT_VERSION else ""
        line = (
            f"Format version {version}{current}: "
            f"SHA-256 {viking.SELF_TEST_VECTORS[version]}"
        )
        report.contains(f"self-test output v{version}", line, CLI, TUTORIAL)


KDF_PATTERN = re.compile(r"Argon2id \(t=\d+, m=\d+ MiB, p=\d+\)")
DIGEST_PATTERN = re.compile(r"\b[0-9a-f]{64}\b")
VERSION_PATTERNS = (
    re.compile(r'"application_version":"([^"]+)"'),
    re.compile(r"viking\.py (\d+\.\d+\.\d+)"),
    re.compile(r"currently `(\d+\.\d+\.\d+)`"),
)


def check_stale_values_anywhere(report: Report, viking) -> None:
    """Scan every document, not a hand-maintained list of them.

    A per-file list is itself a drift risk: a value copied into a new page
    would go unguarded. These checks find the value wherever it appears.
    """
    profile = viking.PROFILES[viking.CURRENT_FORMAT_VERSION]
    expected_kdf = viking.describe_kdf(profile)
    known_digests = set(viking.SELF_TEST_VECTORS.values())

    stale_kdf: list[str] = []
    stale_digest: list[str] = []
    stale_version: list[str] = []

    for path in project_files("*.md"):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(ROOT)
        for found in KDF_PATTERN.findall(text):
            if found != expected_kdf:
                stale_kdf.append(f"{name}: {found}")
        for found in DIGEST_PATTERN.findall(text):
            if found not in known_digests:
                stale_digest.append(f"{name}: {found}")
        for pattern in VERSION_PATTERNS:
            for found in pattern.findall(text):
                if found != viking.APP_VERSION:
                    stale_version.append(f"{name}: {found}")

    report.check(
        "every KDF description is current",
        not stale_kdf,
        f"expected {expected_kdf!r}, found:\n" + "\n".join(stale_kdf),
    )
    report.check(
        "every SHA-256 is a known test vector",
        not stale_digest,
        "not in SELF_TEST_VECTORS:\n" + "\n".join(stale_digest),
    )
    report.check(
        "every application version is current",
        not stale_version,
        f"expected {viking.APP_VERSION!r}, found:\n" + "\n".join(stale_version),
    )


def _sections(doc: str) -> dict[str, str]:
    """Split a document into its level-2 sections, keyed by heading text."""
    parts = re.split(r"(?m)^## +(.*?) *$", doc)
    return {
        re.sub(r"[`*]", "", parts[i]).strip(): parts[i + 1]
        for i in range(1, len(parts) - 1, 2)
    }


def check_cli_surface(report: Report, viking) -> None:
    """Every command, option, argument and exit code must be documented.

    Checking only that a heading exists would let a new flag ship
    undocumented, which is exactly how --password-file could have slipped
    through.
    """
    parser = viking.build_parser()
    subparsers = None
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            subparsers = action

    report.check("subcommands discovered", subparsers is not None, "no subparsers found")
    if subparsers is None:
        return

    doc = read(CLI)
    sections = _sections(doc)
    commands = list(subparsers.choices)

    # The quoted usage block sits inside a code fence, so the section and
    # option checks below cannot see it going stale. Compare it to the parser.
    usage = parser.format_usage().strip().splitlines()
    subcommand_line = next(
        (line.strip() for line in usage if "{" in line), ""
    ) or usage[-1].strip()
    report.check(
        "quoted usage names every subcommand",
        subcommand_line in doc,
        f"docs/reference/cli.md does not quote: {subcommand_line!r}",
    )

    missing_sections = [name for name in commands if name not in sections]
    report.check(
        f"all {len(commands)} subcommands documented",
        not missing_sections,
        f"no '## `<name>`' section in {CLI} for: {', '.join(missing_sections)}",
    )

    # Options and positionals, per command, inside that command's own section.
    undocumented: list[str] = []
    total = 0
    for name, sub in subparsers.choices.items():
        section = sections.get(name)
        if section is None:
            continue
        for action in sub._actions:
            if action.dest in ("help", "version"):
                continue
            names = action.option_strings or [action.dest]
            total += 1
            if not any(f"`{n}" in section for n in names):
                undocumented.append(f"{name}: {'/'.join(names)}")

    # Fail loudly rather than silently: this walks argparse internals, and a
    # future release could return nothing at all. A checker that quietly stops
    # checking is worse than one that breaks.
    report.check(
        "argument introspection returned something",
        total > 0,
        "no arguments discovered -- argparse internals may have changed",
    )
    report.check(
        f"all {total} command arguments documented",
        not undocumented,
        "not mentioned in their command's section:\n"
        + "\n".join(f"  {item}" for item in undocumented),
    )

    # Mutually exclusive groups must be called out, not silently discovered.
    unmentioned: list[str] = []
    groups_found = 0
    for name, sub in subparsers.choices.items():
        section = sections.get(name, "")
        for group in sub._mutually_exclusive_groups:
            flags = [a.option_strings[0] for a in group._group_actions if a.option_strings]
            if len(flags) < 2:
                continue
            groups_found += 1
            if "mutually exclusive" not in section.lower():
                unmentioned.append(f"{name}: {', '.join(flags)}")

    report.check(
        "group introspection returned something",
        groups_found > 0,
        "no mutually exclusive groups discovered -- argparse internals may have changed",
    )

    report.check(
        "mutually exclusive groups documented",
        not unmentioned,
        "no 'mutually exclusive' note in the section for:\n"
        + "\n".join(f"  {item}" for item in unmentioned),
    )

    # Exit codes come from the source, not from memory.
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    codes = {
        node.exc.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Raise)
        and isinstance(node.exc, ast.Call)
        and getattr(node.exc.func, "id", None) == "SystemExit"
        and node.exc.args
        and isinstance(node.exc.args[0], ast.Constant)
    }
    exit_section = sections.get("Exit codes", "")
    missing_codes = [str(code) for code in sorted(codes) if f"`{code}`" not in exit_section]
    report.check(
        f"all {len(codes)} exit codes documented",
        not missing_codes,
        "missing from the Exit codes table: " + ", ".join(missing_codes),
    )


def _literal_parts(node: ast.AST) -> list[str]:
    """Return the string literals inside a message expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return [
            value.value
            for value in node.values
            if isinstance(value, ast.Constant) and isinstance(value.value, str)
        ]
    if isinstance(node, ast.BinOp):
        return _literal_parts(node.left) + _literal_parts(node.right)
    return []


def collect_error_fragments() -> set[str]:
    """The longest literal run of every VaultError message in the source."""
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    fragments: set[str] = set()

    for node in ast.walk(tree):
        message: ast.AST | None = None
        if (
            isinstance(node, ast.Raise)
            and isinstance(node.exc, ast.Call)
            and getattr(node.exc.func, "id", None) == "VaultError"
            and node.exc.args
        ):
            message = node.exc.args[0]
        elif (
            isinstance(node, ast.Call)
            and getattr(node.func, "id", None) == "ensure_paths_distinct"
            and len(node.args) >= 3
        ):
            message = node.args[2]

        if message is not None:
            parts = _literal_parts(message)
            if parts:
                fragments.add(max(parts, key=len).strip())

    return fragments


def table_rows(doc: str) -> list[list[str]]:
    """Every Markdown table row, as a list of stripped cells."""
    rows: list[list[str]] = []
    for line in doc.splitlines():
        line = line.strip()
        if not line.startswith("|") or not line.endswith("|"):
            continue
        cells = [cell.strip() for cell in line[1:-1].split("|")]
        if all(set(cell) <= {"-", ":"} and cell for cell in cells):
            continue  # separator row
        rows.append(cells)
    return rows


def check_error_catalog(report: Report) -> None:
    """Every message must be a usable catalogue entry, not just a substring.

    A message mentioned in passing somewhere on the page is not a catalogue.
    Each one has to be its own table row, with every remaining cell filled in
    -- what it means, and what to do about it.
    """
    fragments = collect_error_fragments()
    rows = [
        row
        for row in table_rows(read(ERRORS))
        if len(row) >= 3 and row[0].lower() != "message"
    ]

    undocumented: list[str] = []
    incomplete: list[str] = []
    for fragment in sorted(fragments):
        matches = [row for row in rows if fragment in row[0]]
        if not matches:
            undocumented.append(fragment)
        elif not any(all(cell for cell in row[1:3]) for row in matches):
            incomplete.append(fragment)

    report.check(
        f"all {len(fragments)} error messages have a catalogue row",
        not undocumented,
        f"no row in {ERRORS} whose first cell contains:\n"
        + "\n".join(f"  {f!r}" for f in undocumented[:10])
        + ("\n  ..." if len(undocumented) > 10 else ""),
    )
    report.check(
        "every catalogue row states meaning and remedy",
        not incomplete,
        "row found but with an empty Meaning or What-to-do cell:\n"
        + "\n".join(f"  {f!r}" for f in incomplete[:10]),
    )


LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*$", re.M)

SECRETS = ("challenge.txt", "challenge-key.txt")


def slug(heading: str) -> str:
    """Approximate the anchor a Markdown renderer derives from a heading."""
    text = re.sub(r"[`*_]", "", heading).strip().lower()
    return re.sub(r"[^a-z0-9\s-]", "", text).replace(" ", "-")


def check_links(report: Report) -> None:
    """Every relative link must resolve, and every anchor must exist."""
    broken: list[str] = []
    missing_anchors: list[str] = []
    count = 0

    anchors: dict[Path, set[str]] = {}
    for path in project_files("*.md"):
        anchors[path.resolve()] = {
            slug(h) for h in HEADING.findall(path.read_text(encoding="utf-8"))
        }

    for path in project_files("*.md"):
        for target in LINK.findall(path.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            count += 1
            file_part, _, anchor = target.partition("#")
            resolved = (
                path.resolve() if not file_part else (path.parent / file_part).resolve()
            )
            if not resolved.exists():
                broken.append(f"{path.relative_to(ROOT)} -> {target}")
            elif anchor and anchor not in anchors.get(resolved, set()):
                missing_anchors.append(f"{path.relative_to(ROOT)} -> {target}")

    report.check(f"all {count} links resolve", not broken, "\n".join(broken))
    report.check(
        "all link anchors exist",
        not missing_anchors,
        "no matching heading for:\n" + "\n".join(missing_anchors),
    )


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, check=False
    )


CRYPTOGRAPHY_PIN = re.compile(r"cryptography==(\d+\.\d+\.\d+)")


def check_dependency_pins_agree(report: Report) -> None:
    """One dependency, pinned in three places, must be pinned to one version.

    viking.py declares it in PEP 723 metadata, requirements-dev.txt repeats it
    so a fresh checkout can run the tests, and the README quotes it. Three
    copies that can drift silently is the very pattern this checker exists for.
    """
    sources = {
        "viking.py": SOURCE.read_text(encoding="utf-8"),
        "requirements-dev.txt": (ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        if (ROOT / "requirements-dev.txt").exists()
        else "",
        "README.md": read("README.md"),
    }

    found: dict[str, set[str]] = {}
    for name, text in sources.items():
        found[name] = set(CRYPTOGRAPHY_PIN.findall(text))

    missing = [name for name, versions in found.items() if not versions]
    if missing:
        report.check(
            "dependency pins agree",
            False,
            "no cryptography pin found in: " + ", ".join(missing),
        )
        return

    versions = set().union(*found.values())
    report.check(
        "dependency pins agree",
        len(versions) == 1,
        "cryptography is pinned to more than one version:\n"
        + "\n".join(f"  {name}: {', '.join(sorted(v))}" for name, v in found.items()),
    )


def check_no_external_commands(report: Report) -> None:
    """viking.py must not spawn anything.

    Shelling out to icacls once left the documentation describing a mechanism
    the code no longer used. Prose drift cannot be caught mechanically in
    general, but the trigger can: if subprocess reappears, whoever adds it has
    to look at the pages that describe how permissions are set.
    """
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in getattr(node, "names", [])
    } | {
        node.module.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    report.check(
        "no external commands are spawned",
        "subprocess" not in imported,
        "viking.py imports subprocess again -- re-check every page that "
        "describes how file permissions are set, starting with "
        "docs/explanation/operational-safety.md and docs/reference/errors.md",
    )


def check_vault_files_are_binary(report: Report) -> None:
    """A vault must never be line-ending translated.

    Describing the intent in .gitattributes is not the same as it holding.
    git check-attr reports what git will actually do.
    """
    if not (ROOT / ".gitattributes").exists():
        report.check("vaults are marked binary", False, "no .gitattributes at the repo root")
        return
    if _git("rev-parse", "--git-dir").returncode != 0:
        report.check("vaults are marked binary", False, "not a git repository")
        return

    wrong: list[str] = []
    for name in ("challenge.vault", "any.vault"):
        # "text: unset" is git's way of saying: treat this as binary.
        if "text: unset" not in _git("check-attr", "text", "--", name).stdout:
            wrong.append(name)

    report.check(
        "vaults are marked binary",
        not wrong,
        "git would apply text conversion to: " + ", ".join(wrong),
    )


def check_secrets_absent(report: Report) -> None:
    """Secrets must not be in the working tree at all.

    A .gitignore entry does not keep a file out of a zip, a release asset, a
    backup or a manual copy. The only thing that does is the file not being
    here, so that is what gets asserted. The ignore rules are checked too, as
    a second line of defence for anyone who recreates one locally.
    """
    # 1. The strong guarantee: the files simply are not in the project.
    #    Search the whole tree, not just the root -- secrets/challenge.txt is
    #    every bit as published as challenge.txt.
    present = sorted(
        str(path.relative_to(ROOT))
        for path in project_files("*")
        if path.name in SECRETS and path.is_file()
    )
    report.check(
        "no secret files anywhere in the working tree",
        not present,
        "found inside the project -- move them outside it:\n"
        + "\n".join(f"  {name}" for name in present),
    )

    # 2. Ignore rules, so a recreated file is not staged by accident.
    ignore_file = ROOT / ".gitignore"
    if not ignore_file.exists():
        report.check("secrets are gitignored", False, "no .gitignore at the repo root")
    else:
        entries = {
            line.strip()
            for line in ignore_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
        unprotected = [name for name in SECRETS if name not in entries]
        report.check(
            "secrets are gitignored",
            not unprotected,
            "missing from .gitignore: " + ", ".join(unprotected),
        )

    # 3. Git's own view, which is what actually governs a commit.
    if not (ROOT / ".git").exists() or _git("rev-parse", "--git-dir").returncode != 0:
        report.check(
            "git enforces the ignore rules",
            False,
            "not a git repository -- run 'git init' so ignore rules are enforced",
        )
        return

    # Probe a nested path too: a rule that only covers the root is not enough.
    probes = [*SECRETS, *(f"secrets/{name}" for name in SECRETS)]
    not_ignored = [
        probe for probe in probes if _git("check-ignore", "-q", probe).returncode != 0
    ]
    report.check(
        "git enforces the ignore rules at any depth",
        not not_ignored,
        "git would NOT ignore: " + ", ".join(not_ignored),
    )

    # Filter by basename rather than a pathspec, which would only match the root.
    tracked = sorted(
        line
        for line in _git("ls-files").stdout.splitlines()
        if line.strip() and Path(line.strip()).name in SECRETS
    )
    report.check(
        "no secret is tracked by git",
        not tracked,
        "tracked by git: " + ", ".join(tracked),
    )

    history = _git("log", "--all", "--name-only", "--pretty=format:")
    leaked = sorted(
        {
            line.strip()
            for line in history.stdout.splitlines()
            if line.strip() and Path(line.strip()).name in SECRETS
        }
    )
    report.check(
        "no secret in any commit",
        not leaked,
        "present in history -- the key must be rotated:\n" + "\n".join(leaked),
    )


def check_doc_conventions(report: Report) -> None:
    """The docs must obey the rules they set for themselves.

    Two of them are mechanical: every code fence declares a language, and
    every Mermaid diagram is preceded by a sentence saying the same thing in
    words, so the page still reads where Mermaid does not render.
    """
    bare_fences: list[str] = []
    unsummarised: list[str] = []

    for path in project_files("*.md"):
        name = path.relative_to(ROOT)
        # Drop 4-backtick blocks first: fences nested inside them are examples.
        text = re.sub(r"````.*?````", "", path.read_text(encoding="utf-8"), flags=re.S)
        lines = text.splitlines()

        inside = False
        for number, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped.startswith("```"):
                continue
            if inside:
                inside = False
                continue
            inside = True
            if stripped == "```":
                bare_fences.append(f"{name}:{number}")
            if stripped != "```mermaid":
                continue
            # Walk back past blank lines to the preceding non-blank line.
            previous = ""
            for candidate in reversed(lines[: number - 1]):
                if candidate.strip():
                    previous = candidate.strip()
                    break
            if not previous or previous.startswith(("#", "|", "-", ">", "```")):
                unsummarised.append(f"{name}:{number}")

    report.check(
        "every code fence declares a language",
        not bare_fences,
        "bare ``` at:\n" + "\n".join(f"  {item}" for item in bare_fences),
    )
    report.check(
        "every Mermaid diagram has a text summary above it",
        not unsummarised,
        "no prose line directly above the diagram at:\n"
        + "\n".join(f"  {item}" for item in unsummarised),
    )


def check_example_sizes(report: Report, viking) -> None:
    """Example output must match what the sizes arithmetically have to be.

    The numbers `check` reports follow from the plaintext length and the
    profile alone -- no key derivation involved -- so they can be verified
    without encrypting anything.
    """
    tutorial = read(TUTORIAL)
    match = re.search(r"printf '([^']*)' > notes\.txt", tutorial)
    if match is None:
        report.check("tutorial sample text found", False, "no printf line in " + TUTORIAL)
        return

    plaintext = len(match.group(1).encode("utf-8"))
    profile = viking.PROFILES[viking.CURRENT_FORMAT_VERSION]
    payload = (
        viking.HEADER_LEN
        + profile.salt_len
        + profile.nonce_len
        + plaintext
        + viking.TAG_LEN
    )
    runes = (payload * 4 + 2) // 3

    for label, line, docs in [
        ("rune count", f"Rune characters:  {runes:,}", (TUTORIAL, CLI, VERIFY)),
        ("payload size", f"Payload:          {payload:,} bytes", (TUTORIAL, CLI, VERIFY)),
        (
            "plaintext size",
            f"Plaintext size:   {plaintext:,} bytes",
            (TUTORIAL, CLI, VERIFY),
        ),
    ]:
        report.contains(f"example {label}", line, *docs)


def main() -> None:
    report = Report()
    viking = load_viking()

    print(f"Checking docs against {SOURCE.name}\n")
    check_constants(report, viking)
    check_stale_values_anywhere(report, viking)
    check_cli_surface(report, viking)
    check_error_catalog(report)
    check_links(report)
    check_doc_conventions(report)
    check_example_sizes(report, viking)
    check_dependency_pins_agree(report)
    check_no_external_commands(report)
    check_vault_files_are_binary(report)
    check_secrets_absent(report)

    if report.failures:
        print(f"\n{len(report.failures)} mismatch(es). Docs are stale.")
        raise SystemExit(1)

    print("\nDocs match the code.")


if __name__ == "__main__":
    main()
