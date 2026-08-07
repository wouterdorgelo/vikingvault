# Contributing to Viking Vault

Contributions are welcome. This page covers what the project is trying to be,
how to get set up, and the rules that apply to changes — some of which are
stricter than usual, because a mistake in an encryption tool can make somebody's
data permanently unreadable.

New to the code? Read [how the crypto works](docs/explanation/how-the-crypto-works.md)
first. It walks the whole path from password to runes and back.

## What Viking Vault is, and is not

Viking Vault encrypts a small file under a password and writes the result as
runes. That is the whole product. Knowing what it refuses to become is what
keeps it reviewable.

**It is:**

- **One file.** `viking.py` is the entire tool — no package, no modules, no
  `src/` layout. The [PEP 723](https://peps.python.org/pep-0723/) header makes it
  runnable with `uv run` and nothing else.
- **One runtime dependency.** `cryptography`, pinned exactly. The standard
  library covers the rest.
- **Local.** Nothing is sent anywhere, and nothing is fetched.
- **Small-input.** The plaintext limit is deliberate; see the
  [command-line reference](docs/reference/cli.md).

**It is not, and pull requests in these directions will be declined:**

- **A library or a package.** If you want to import it, import the file.
- **A key manager, a password manager, or a PKI.** One password, one file.
- **Networked.** No key servers, no sync, no telemetry, no update checks.
- **Extensible.** No plugin system, no configuration file, no alternative
  ciphers selectable at runtime. A new algorithm arrives as a new format
  version, reviewed on its merits — see
  [add a format version](docs/how-to/add-a-format-version.md).
- **A process launcher.** `viking.py` must never import `subprocess` or spawn
  anything. Private file permissions on Windows are done by calling the security
  API directly, precisely so that no external command is needed. The
  documentation gate fails the build if that import comes back.
- **Obscure by design.** The runes are presentation, not protection, and no
  change should imply otherwise.

Adding a dependency or a second module is not forbidden outright, but it changes
what the project is. Open an issue and make the case before writing the code.

## Setting up

You need **Python 3.11 or newer**.

```bash
pip install -r requirements-dev.txt
```

Or skip the install entirely and let `uv` read the script header:

```bash
uv run viking.py self-test
```

## The four gates

Every change must pass all four, in any order:

```bash
python -m unittest discover -s tests -t .
python viking.py self-test
python tools/check_docs.py
python viking.py check challenge.vault
```

| Gate | What it catches |
| --- | --- |
| `unittest` | Path validation, permissions, atomic writes, the preflight matrix, the CLI and interactive flows — the layer where the real defects have been. |
| `self-test` | Any change to the crypto or the vault format, against fixed vectors for every released version. |
| `check_docs.py` | Documentation that no longer matches the code: constants, commands, options, exit codes, error messages, links, and any secret that entered the repository. |
| `check challenge.vault` | The published challenge is still readable by the current build. |

These run in CI on every push as four required checks —
`verify (ubuntu-latest)`, `verify (macos-latest)`, `verify (windows-latest)` and
`secrets`. All four must pass before a pull request can merge, and `main` cannot
be force-pushed or deleted. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

While you are iterating on `viking.py`, run the fast half on its own:

```bash
python -m unittest tests.test_viking
```

`tests/test_check_docs.py` copies the whole project into a temporary directory
and runs `git init` for each test class, so it is much slower. Run the full
suite before you push.

Coverage is measured but deliberately not enforced; the commands and the
reasoning are in the [documentation conventions](docs/README.md#conventions).

## Ground rules for a security tool

These are not style preferences. Each one exists because breaking it either
destroys data or weakens the tool silently.

**Never modify a released entry in `PROFILES`.** A vault records its format
version and resolves its parameters from that table. Editing an entry does not
degrade old vaults — it makes them permanently undecryptable. Add a new version
instead. The reasoning is in
[format versioning](docs/explanation/format-versioning.md); the procedure is in
[add a format version](docs/how-to/add-a-format-version.md).

**Never edit an existing value in `SELF_TEST_VECTORS`.** Only ever add one. If
the self-test demands a changed hash, that is not a stale constant — it means a
released profile was altered and vaults are already broken. Restore the profile.
Updating the hash makes the test pass and hides the damage.

**Discuss before changing the crypto core.** Changes to key derivation, the
AEAD, the header, the AAD binding, or the format need an issue first. This is
not gatekeeping; it is that a well-meaning simplification here is exactly the
kind of change that looks correct and is not.

**Passwords are never command-line arguments.** They are prompted, generated, or
read from `--password-file`. Anything on the command line lands in shell history
and the process list.

**`cryptography==46.0.4` is pinned in three places** — the script header of
`viking.py`, `requirements-dev.txt`, and [`README.md`](README.md). They must
agree; the documentation gate fails if they drift. Bump all three together.

**No secret enters the repository.** The challenge plaintext and password live
outside it. An ignore rule does not keep a file out of a zip, a backup or a
release asset — only absence does, and CI scans the full history.

**Documentation is part of the change.** Adding a flag, an error message or an
exit code without updating `docs/reference/` fails the build. The
[documentation conventions](docs/README.md#conventions) are enforced, not
advisory — read them before editing any Markdown.

## What to work on

Issues labelled **good first issue** are scoped deliberately small and are the
best place to start. Beyond those, the most useful contributions are tests for
paths that are currently unexercised, and documentation that is wrong or
confusing.

Please claim an issue by commenting before you start, so two people do not write
the same patch.

## Proposing a change

**Open a pull request directly** for documentation fixes, tests, and bug fixes
with a failing test.

**Open an issue first** for anything touching the crypto core, the vault format,
the dependency, or the scope described above. Getting a design objection before
you have written the code is cheaper for both of us.

In the pull request, say what changed and why, and confirm the four gates pass.
The template asks for this.

## Reporting a security problem

**Do not open a public issue.** Report privately through GitHub Security
Advisories — the process, what is in scope, and what is documented rather than
fixed are all in [SECURITY.md](SECURITY.md).

That includes breaking [the challenge](README.md#the-challenge).
