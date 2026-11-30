# alerttrim

Zero-dependency Python CLI that deduplicates noisy JSON/webhook alert bursts and ranks high-signal incidents.

## Features

- Zero third-party runtime dependencies (Python 3.10+ standard library only)
- Normalizes volatile tokens (UUIDs, IPv4 addresses, hex IDs, numbers) into stable alert fingerprints
- Optional time-window clustering (`--window 5m`, `1h`, `1d`)
- Severity-weighted triage ranking with `--top N` filtering
- Structured `JSON` and `Markdown` (`--format md`) output

## Quick Start

```bash
pip install -e .
```

Deduplicate alerts from a JSONL file:

```bash
alerttrim --input alerts.jsonl --window 5m --top 10 --format md
```

Or pipe from `stdin` as JSON:

```bash
cat alerts.jsonl | alerttrim --format json
```

## Example Output

```json
{
  "total_events": 2,
  "unique_clusters": 1,
  "malformed_lines": 0,
  "clusters": [
    {
      "fingerprint": "a1b2c3d4e5f6",
      "severity": "error",
      "service": "auth-api",
      "sample_message": "Timeout connecting to 10.0.1.42",
      "count": 2,
      "first_seen": "2026-11-30T10:00:00Z",
      "last_seen": "2026-11-30T10:01:00Z",
      "score": 7.0
    }
  ]
}
```

## Tests

```bash
pytest -v
```
