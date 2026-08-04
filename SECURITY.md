# Security policy

Viking Vault asks people to attack it. This is how to tell me what you found.

## Reporting a vulnerability

**Report privately, through GitHub Security Advisories.** Open the
[Security tab](https://github.com/wouterdorgelo/vikingvault/security) and choose
**Report a vulnerability**. That opens a private thread visible only to you and
me, and it stays private until a fix is published.

**Please do not open a public issue for a security problem.** A public issue
tells everyone about the weakness before anyone can act on it, including people
holding vaults written by this tool.

Include whatever you have: what you did, what happened, and what you expected.
A reproduction is welcome but not required — a clear description of the flaw is
worth more than a polished exploit.

I will acknowledge your report as soon as I reasonably can. This is a personal
project, not a staffed one, so I make no promise about response times. I would
rather say that plainly than commit to a schedule I cannot keep.

## If you break the challenge

The [challenge](README.md#the-challenge) invites you to decrypt a published
vault. Winning it almost certainly means you found something.

**Report it privately first, through the same channel.** The README argues that
success would come from a mistake outside the cipher — a weak or leaked
password, or a bug in this code. If it is a bug, other people's vaults are
affected too, and they deserve a fix before an explanation.

You will get full credit once the cause is understood and fixed, and I will say
so publicly. Reporting first costs you nothing but the delay.

## What counts, and what does not

Some weaknesses are documented rather than fixed, because they follow from what
this tool is. Before reporting, read
[the threat model](docs/explanation/threat-model.md), which is the single
authority on what Viking Vault does and does not defend against.

Briefly, and not as a substitute for reading it: secrets are not wiped from
memory, `--password-out` writes a password in cleartext, the audit log is not
tamper-evident, and a vault reveals its approximate size. None of these are
oversights, and a report that a documented non-goal is not met will be closed
with a pointer to that page.

Everything else is in scope. In particular I want to hear about anything that:

- lets a vault be read without its password;
- lets a modified vault decrypt without failing the authentication tag;
- writes a secret somewhere it can be read by another account;
- makes an existing vault undecryptable, including through a change to a
  released format profile;
- or leaks a password into a log, a process listing, or the terminal.

## Supported versions

Only the latest commit on `main` is supported. There are no maintenance
branches, and a fix will be a new commit rather than a backport.

Vault **format version 1** is the only released format. Its parameters are
frozen: they cannot be changed without making every existing vault
undecryptable, so a cryptographic improvement arrives as a new version rather
than an edit to this one. The reasoning is in
[format versioning](docs/explanation/format-versioning.md).
