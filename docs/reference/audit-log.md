# Audit log

Schema of the optional `--audit-log` file. Written by `encrypt`, `decrypt`, `rotate` and `check`.

## Format

One JSON object per line (JSONL), appended with `O_APPEND`, keys sorted alphabetically, no spaces. The file is created with owner-only permissions and `fsync`'d after every write.

## Fields

| Field | Type | Always present | Meaning |
| --- | --- | --- | --- |
| `application` | string | yes | Always `Viking Vault` |
| `application_version` | string | yes | Application version, currently `4.1.0` |
| `format_version` | integer | yes | Vault format version the tool writes, currently `1` |
| `operation` | string | yes | `encrypt`, `decrypt`, `rotate` or `check` |
| `success` | boolean | yes | Whether the operation completed |
| `timestamp` | string | yes | ISO 8601, UTC, microsecond precision |
| `input_bytes` | integer | no | Size read. Present on success. |
| `output_bytes` | integer | no | Size written. Present on success, except for `check`, which writes nothing. |
| `error_type` | string | no | `started`, or the Python exception class name on failure |

## Two records per operation

Every operation writes a **start** record before it runs and an **outcome** record when it finishes. The start record carries `success: false` and `error_type: "started"` — it is a marker, not a failure.

A crash between the two leaves only the start record, which is how you spot an operation that never completed.

```json
{"application":"Viking Vault","application_version":"4.1.0","error_type":"started","format_version":1,"operation":"encrypt","success":false,"timestamp":"2026-08-04T07:58:08.386967+00:00"}
{"application":"Viking Vault","application_version":"4.1.0","format_version":1,"input_bytes":28,"operation":"encrypt","output_bytes":344,"success":true,"timestamp":"2026-08-04T07:58:08.639244+00:00"}
```

A failed decryption looks like this:

```json
{"application":"Viking Vault","application_version":"4.1.0","error_type":"started","format_version":1,"operation":"decrypt","success":false,"timestamp":"2026-08-04T07:58:09.263499+00:00"}
{"application":"Viking Vault","application_version":"4.1.0","error_type":"VaultError","format_version":1,"operation":"decrypt","success":false,"timestamp":"2026-08-04T07:58:09.484035+00:00"}
```

`error_type` names the exception class, never the message. A wrong password and a corrupt vault both appear as `VaultError` — the log deliberately does not distinguish them.

## What the log does not guarantee

**The log is a record, not evidence.** It is an ordinary file with owner-only permissions, and nothing more:

- **It is not tamper-evident.** Anyone who can write the file can edit a record, delete one, or insert a fabricated one. There is no chained hash, no signature, no sequence number.
- **It is not append-only.** `O_APPEND` stops two concurrent writers from interleaving a line; it does not stop anyone truncating the file afterwards.
- **It cannot prove absence.** A missing record may mean the operation never ran, or that someone removed the line.

Treat it as a diagnostic aid — "what did this tool do, and did it finish?" — and not as an audit trail in the compliance sense. If you need evidence that survives a hostile local user, ship each line to an append-only collector as it is written, and hold the retention outside this machine.

## What the log never contains

- **No passwords**, generated or typed.
- **No plaintext**, and no ciphertext.
- **No file paths.** Byte counts describe sizes, not names.

The log is metadata only, so it can be collected centrally without the vault's contents travelling with it. It is still worth protecting: a sequence of sizes and timestamps reveals activity patterns.

See [how to enable audit logging](../how-to/enable-audit-logging.md).
