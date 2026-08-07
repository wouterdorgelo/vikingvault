# What this changes

<!-- What changed, and why. If it fixes an issue, link it. -->

## The four gates

All four must pass locally before review. They also run in CI on Linux, macOS
and Windows — see
[CONTRIBUTING.md](https://github.com/wouterdorgelo/vikingvault/blob/main/CONTRIBUTING.md#the-four-gates).

- [ ] `python -m unittest discover -s tests -t .`
- [ ] `python viking.py self-test`
- [ ] `python tools/check_docs.py`
- [ ] `python viking.py check challenge.vault`

## Ground rules

- [ ] No released entry in `PROFILES` was modified.
- [ ] No existing value in `SELF_TEST_VECTORS` was edited. (Only ever add one.
      If a vector had to change to make the self-test pass, stop and read
      [format versioning](https://github.com/wouterdorgelo/vikingvault/blob/main/docs/explanation/format-versioning.md)
      — a released profile was altered.)
- [ ] No runtime dependency was added, and `viking.py` still does not import
      `subprocess`.
- [ ] No password, keyfile, plaintext or other secret is included in the diff.
- [ ] If a flag, error message or exit code changed, `docs/reference/` was
      updated to match.

## Anything else

<!-- Trade-offs, things you were unsure about, things you would like reviewed
     closely. Saying "I am not sure this is the right approach" is welcome. -->
