# Crash corpus

Crash records produced by `fuzz/run_fuzz.py` are stored here as
`crash-<sha256-prefix>.json` and replayed automatically by the runner and CI.

A crash record has this shape:

```json
{
  "corpus_version": 1,
  "target": "url_scope",
  "payload_hex": "3a2f2f",
  "error": "RuntimeError: example",
  "reproduce": "python3 fuzz/run_fuzz.py --replay fuzz/crashes/crash-<hash>.json"
}
```

No crash files are committed from the initial Wave 4 run. Do not delete a crash
record to make CI pass; fix the defect and keep the record for regression.
