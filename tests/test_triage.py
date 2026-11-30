import json
import subprocess
import sys

from alerttrim.triage import parse_window_seconds, trim_alerts


def test_deduplicates_dynamic_tokens():
    lines = [
        json.dumps({
            "timestamp": "2026-11-30T10:00:00Z",
            "service": "auth-api",
            "severity": "error",
            "message": "Timeout connecting to 10.0.1.42 for req_id=9f8e7d6c-1234-4abc-9def-0123456789ab after 3021ms",
        }),
        json.dumps({
            "timestamp": "2026-11-30T10:01:00Z",
            "service": "auth-api",
            "severity": "error",
            "message": "Timeout connecting to 10.0.2.99 for req_id=11111111-2222-4333-8444-555555555555 after 4500ms",
        }),
    ]
    report = trim_alerts("\n".join(lines))
    assert report["total_events"] == 2
    assert report["unique_clusters"] == 1
    assert report["malformed_lines"] == 0
    cluster = report["clusters"][0]
    assert cluster["count"] == 2
    assert cluster["service"] == "auth-api"
    assert cluster["severity"] == "error"
    assert cluster["first_seen"] == "2026-11-30T10:00:00Z"
    assert cluster["last_seen"] == "2026-11-30T10:01:00Z"


def test_window_splits_distant_bursts():
    lines = [
        json.dumps({
            "timestamp": "2026-11-30T10:00:00Z",
            "service": "worker",
            "severity": "warning",
            "message": "Queue lag exceeded 500 items",
        }),
        json.dumps({
            "timestamp": "2026-11-30T10:02:00Z",
            "service": "worker",
            "severity": "warning",
            "message": "Queue lag exceeded 620 items",
        }),
        json.dumps({
            "timestamp": "2026-11-30T10:20:00Z",
            "service": "worker",
            "severity": "warning",
            "message": "Queue lag exceeded 700 items",
        }),
    ]
    report = trim_alerts("\n".join(lines), window_seconds=300)
    assert report["total_events"] == 3
    assert report["unique_clusters"] == 2
    counts = sorted(c["count"] for c in report["clusters"])
    assert counts == [1, 2]


def test_ranks_higher_severity_and_supports_top_limit():
    lines = [
        json.dumps({"service": "web", "severity": "info", "message": "Healthcheck ok"}),
        json.dumps({"service": "web", "severity": "info", "message": "Healthcheck ok"}),
        json.dumps({"service": "web", "severity": "info", "message": "Healthcheck ok"}),
        json.dumps({"service": "db", "severity": "critical", "message": "Primary connection pool exhausted"}),
        json.dumps({"service": "cache", "severity": "warning", "message": "Eviction rate elevated"}),
    ]
    report = trim_alerts("\n".join(lines), top=2)
    assert report["total_events"] == 5
    assert report["unique_clusters"] == 3
    assert len(report["clusters"]) == 2
    assert report["clusters"][0]["severity"] == "critical"
    assert report["clusters"][0]["service"] == "db"


def test_handles_json_array_and_malformed_lines():
    raw = json.dumps([
        {"service": "billing", "severity": "high", "title": "Webhook 502 from partner"},
        {"service": "billing", "severity": "high", "title": "Webhook 502 from partner"},
    ])
    report = trim_alerts(raw)
    assert report["total_events"] == 2
    assert report["unique_clusters"] == 1

    noisy_jsonl = "\n".join([
        '{"service": "api", "severity": "error", "message": "Disk full"}',
        "not-valid-json",
        "",
        '{"service": "api", "severity": "error", "message": "Disk full"}',
    ])
    report2 = trim_alerts(noisy_jsonl)
    assert report2["total_events"] == 2
    assert report2["malformed_lines"] == 1
    assert report2["unique_clusters"] == 1


def test_parse_window_seconds():
    assert parse_window_seconds("30s") == 30
    assert parse_window_seconds("5m") == 300
    assert parse_window_seconds("2h") == 7200
    assert parse_window_seconds("1d") == 86400


def test_cli_stdin_markdown_and_json(tmp_path):
    sample = "\n".join([
        json.dumps({"service": "auth", "severity": "critical", "message": "JWT key missing"}),
        json.dumps({"service": "auth", "severity": "critical", "message": "JWT key missing"}),
    ])
    proc_json = subprocess.run(
        [sys.executable, "-m", "alerttrim.cli", "--format", "json"],
        input=sample,
        text=True,
        capture_output=True,
        check=True,
    )
    parsed = json.loads(proc_json.stdout)
    assert parsed["unique_clusters"] == 1
    assert parsed["clusters"][0]["count"] == 2

    log_file = tmp_path / "alerts.jsonl"
    log_file.write_text(sample, encoding="utf-8")
    proc_md = subprocess.run(
        [sys.executable, "-m", "alerttrim.cli", "--input", str(log_file), "--format", "md"],
        text=True,
        capture_output=True,
        check=True,
    )
    assert "# Alert Triage Report" in proc_md.stdout
    assert "JWT key missing" in proc_md.stdout
