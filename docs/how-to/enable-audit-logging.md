# Enable audit logging

Record what Viking Vault did, without recording what it protected.

## Turn it on

Add `--audit-log` to any operation. The file is created if it does not exist and appended to otherwise.

```bash
python viking.py encrypt notes.txt notes.vault --password-out key.txt --audit-log audit.jsonl
```

The same flag works on `decrypt`, `rotate` and `check`. Point them all at one file to get a single timeline:

```bash
python viking.py check notes.vault --audit-log audit.jsonl
python viking.py decrypt notes.vault recovered.txt --audit-log audit.jsonl
```

## Read the log

One JSON object per line. Every operation writes **two** records — one when it starts, one when it finishes.

```json
{"application":"Viking Vault","application_version":"1.0.0","error_type":"started","format_version":1,"operation":"encrypt","success":false,"timestamp":"2026-08-04T15:45:22.769923+00:00"}
{"application":"Viking Vault","application_version":"1.0.0","format_version":1,"input_bytes":28,"operation":"encrypt","output_bytes":344,"success":true,"timestamp":"2026-08-04T15:45:22.969643+00:00"}
```

The first record has `success: false` and `error_type: "started"`. **That is a marker, not a failure.** Judge an operation by its second record.

Summarise the log as one line per record. Python is already a requirement, so no extra tooling is needed:

```bash
python -c '
import json
for line in open("audit.jsonl", encoding="utf-8"):
    e = json.loads(line)
    status = "ok" if e["success"] else e.get("error_type", "failed")
    print(e["timestamp"], e["operation"], status)
'
```

```text
2026-08-04T15:45:22.769923+00:00 encrypt started
2026-08-04T15:45:22.969643+00:00 encrypt ok
```

## Find operations that failed

A completed failure carries an exception name in `error_type`:

```bash
python -c '
import json
for line in open("audit.jsonl", encoding="utf-8"):
    e = json.loads(line)
    if not e["success"] and e.get("error_type") != "started":
        print(json.dumps(e))
'
```

`error_type` names the exception class, never the message. A wrong password and a corrupt vault both show as `VaultError` — the log will not tell you which, by design.

## Find operations that never finished

A start record with no matching outcome means the process died mid-operation — a crash, a kill, a power loss.

```bash
python -c '
import json
from collections import Counter
started, finished = Counter(), Counter()
for line in open("audit.jsonl", encoding="utf-8"):
    e = json.loads(line)
    bucket = started if e.get("error_type") == "started" else finished
    bucket[e["operation"]] += 1
for op in started:
    if started[op] > finished[op]:
        print("incomplete:", op, started[op] - finished[op])
'
```

This is the main reason both records exist. A log that only recorded outcomes could not distinguish "never ran" from "died halfway".

## What the log never contains

- **No passwords**, generated or typed.
- **No plaintext**, and no ciphertext.
- **No file paths.** `input_bytes` and `output_bytes` describe sizes, not names.

That makes the log safe to ship to a central collector without the vault contents travelling with it.

It is not, however, harmless. A sequence of sizes and timestamps reveals when you worked and roughly how much. The log file is written with owner-only permissions for that reason.

## Keep the log separate

Viking Vault refuses to let the audit log double as any other file in the operation:

```text
The audit log must not be the source file.
Vault and audit log must be different.
Password file and audit log must be different.
```

Give it its own path, outside the directory you are encrypting.

## Rotate the log yourself

Viking Vault only appends — it never truncates or rotates. Use `logrotate`, a scheduled task, or simply move the file:

```bash
mv audit.jsonl "audit-$(date +%Y%m).jsonl"
```

```powershell
Move-Item audit.jsonl "audit-$(Get-Date -Format yyyyMM).jsonl"
```

A new file is created on the next operation. Because writes use `O_APPEND` and are flushed per record, moving the file mid-run cannot corrupt a line.

Full field-by-field schema in the [audit log reference](../reference/audit-log.md).
