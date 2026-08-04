# Viking Vault documentation

Everything about Viking Vault, organised by what you are trying to do. For the project overview, see the [root README](../README.md).

These docs follow [Diátaxis](https://diataxis.fr/): four kinds of documentation, each answering a different kind of question. Pick the quadrant that matches your situation rather than reading top to bottom.

Learning the tool leads to the **tutorials**, getting a task done to the **how-to guides**, looking a value up to the **reference**, and understanding a decision to the **explanation**.

```mermaid
flowchart LR
    Q[What do you need?] --> T[Learn the tool]
    Q --> H[Get a task done]
    Q --> R[Look something up]
    Q --> E[Understand the design]

    T --> T1[Tutorials]
    H --> H1[How-to guides]
    R --> R1[Reference]
    E --> E1[Explanation]

    style T1 fill:#2f855a,color:#fff
    style H1 fill:#2b6cb0,color:#fff
    style R1 fill:#4a5568,color:#fff
    style E1 fill:#6b46c1,color:#fff
```

New here? Start with [Your first vault](tutorials/your-first-vault.md).

## Tutorials

Learning-oriented. Follow along from start to finish; every step is guaranteed to work.

| Document | What it answers |
| --- | --- |
| [Your first vault](tutorials/your-first-vault.md) | How do I encrypt, inspect and decrypt a file for the first time? |

## How-to guides

Task-oriented. You know what you want; these show you how.

| Document | What it answers |
| --- | --- |
| [Rotate a password](how-to/rotate-a-password.md) | How do I re-encrypt a vault under a new password? |
| [Automate with a password file](how-to/automate-with-a-password-file.md) | How do I run this in a script, in CI, or in a test, with no prompts? |
| [Verify a vault](how-to/verify-a-vault.md) | Is this vault readable, and has it been altered? |
| [Enable audit logging](how-to/enable-audit-logging.md) | How do I record what happened, and read the log? |
| [Add a format version](how-to/add-a-format-version.md) | How do I change the crypto parameters without breaking old vaults? |
| [Diagnose a failed decrypt](how-to/diagnose-a-failed-decrypt.md) | Decryption failed — is it the password, the file, or my build? |
| [Publish the challenge](how-to/publish-the-challenge.md) | How do I generate the challenge ciphertext and put it in the README? |

## Reference

Information-oriented. Dry, complete, and safe to trust.

| Document | What it answers |
| --- | --- |
| [Command-line reference](reference/cli.md) | What does this flag do? What is the exit code? What are the limits? |
| [Vault format](reference/vault-format.md) | What exactly is in the header? How are runes encoded? |
| [Audit log](reference/audit-log.md) | What fields does a log record contain? |
| [Error messages](reference/errors.md) | What does this error mean and how do I fix it? |

## Explanation

Understanding-oriented. Why the tool is built the way it is.

| Document | What it answers |
| --- | --- |
| [Cryptographic design](explanation/cryptographic-design.md) | Why Argon2id? Why authenticate the header? Why a fresh salt every time? |
| [Format versioning](explanation/format-versioning.md) | Why is a released profile frozen, and what happens if you edit one? |
| [Operational safety](explanation/operational-safety.md) | How does the tool avoid losing files or leaking secrets? |
| [Threat model](explanation/threat-model.md) | What does this actually protect against — and what does it not? |

## Conventions

If you edit these docs, follow these rules.

- **Write in English, in the active voice.** "Run the command", not "The command should be run".
- **One fact, one home.** Each fact belongs to exactly one page; everywhere else links to it. The root README links into these docs rather than repeating them.
- **Every code block declares its language** — ` ```bash `, ` ```powershell `, ` ```python `, ` ```json `, ` ```text `.
- **Shell commands are bash.** Windows is a supported platform, so wherever PowerShell needs something different, put the ` ```powershell ` equivalent directly below. `cat`, `rm` and `mv` are PowerShell aliases and need no alternative; `printf`, `grep`, `wc` and `date` do.
- **Diagrams are Mermaid, never images.** Put one sentence above each diagram saying the same thing in words, so the page still reads where Mermaid does not render.
- **Every number comes from a real run.** Never copy a value from another document, and never estimate one.
- **Never put a secret in the repository.** The challenge plaintext and password live outside it — see [publish the challenge](how-to/publish-the-challenge.md). An ignore rule does not keep a file out of a zip or a backup; only absence does.
- **Run all three gates before committing:**

  ```bash
  pip install -r requirements-dev.txt
  python -m unittest discover -s tests -t .
  python viking.py self-test
  python tools/check_docs.py
  ```

  The unit tests cover what `self-test` cannot reach: path validation, permissions, atomic writes, the preflight matrix and the CLI flow — the layer where every real defect has actually been found. `self-test` guards the crypto and the vault format. `check_docs` verifies that constants, every command and option, error messages, links, conventions and example output still match `viking.py`, and that no secret has entered the repository.

  All three run in CI on every push, across Linux, macOS and Windows — see [`.github/workflows/ci.yml`](../.github/workflows/ci.yml). The README drifted out of sync with the code once already; this is what stops it happening quietly again.

  `main` is protected: it cannot be force-pushed or deleted, and a pull request cannot merge until all four CI jobs pass. The gates are a rule for contributions, not an agreement.

- **Coverage is measured locally, and deliberately not enforced:**

  ```bash
  python -m coverage run --include="viking.py,tools/*.py" -m unittest discover -s tests -t .
  python -m coverage report
  ```

  `viking.py` sits around 86%; most of the remainder is platform-specific branches that the other operating system exercises in CI.

  **`check_docs.py` reads far lower, and that number is not the story.** Its mutation tests run it as a subprocess, which coverage does not observe. Its real gate is the coverage map in `tests/test_check_docs.py`: every check the tool emits must be tied to a mutation that makes it fail, or explicitly recorded as covered by another. Executing a line proves only that it ran — a mutation proves it detects something.
