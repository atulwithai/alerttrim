"""Core alert normalization, deduplication, and triage ranking logic."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{12,}\b")
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|m|h|kb|mb|gb|%)?\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")
_WINDOW_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)

_UNIT_SECONDS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}

_SEVERITY_WEIGHTS = {
    "critical": 5.0,
    "fatal": 5.0,
    "p0": 5.0,
    "high": 4.0,
    "error": 3.5,
    "err": 3.5,
    "warning": 2.0,
    "warn": 2.0,
    "medium": 2.0,
    "info": 1.0,
    "low": 0.5,
    "debug": 0.25,
}


def parse_window_seconds(spec: str) -> int:
    """Parse a duration string like '30s', '5m', '2h', or '1d' into seconds."""
    match = _WINDOW_RE.match(spec)
    if not match:
        raise ValueError(f"Invalid window format: {spec!r}. Expected e.g. '30s', '5m', '1h', '1d'.")
    value = int(match.group(1))
    unit = match.group(2).lower()
    if value <= 0:
        raise ValueError("Window duration must be positive.")
    return value * _UNIT_SECONDS[unit]


def _normalize_message(text: str) -> str:
    """Replace volatile identifiers and numbers with placeholders for stable grouping."""
    normalized = _UUID_RE.sub("<uuid>", text)
    normalized = _IPV4_RE.sub("<ip>", normalized)
    normalized = _HEX_RE.sub("<hex>", normalized)
    normalized = _NUM_RE.sub("<num>", normalized)
    return _WS_RE.sub(" ", normalized).strip().lower()


def _parse_timestamp(value: Any) -> tuple[float | None, str | None]:
    """Return (epoch_seconds, display_string) from an ISO 8601 string or numeric epoch."""
    if value is None or value == "":
        return None, None
    if isinstance(value, (int, float)):
        ts = float(value)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return ts, iso
    raw = str(value).strip()
    try:
        iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp(), raw
    except ValueError:
        return None, raw


def _parse_events(raw_text: str) -> tuple[list[dict[str, Any]], int]:
    """Parse JSON array or JSONL alert events, returning (events, malformed_count)."""
    stripped = raw_text.strip()
    if not stripped:
        return [], 0

    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
            if isinstance(data, list):
                events = [item for item in data if isinstance(item, dict)]
                malformed = len(data) - len(events)
                return events, malformed
        except json.JSONDecodeError:
            pass

    events: list[dict[str, Any]] = []
    malformed = 0
    for line in raw_text.splitlines():
        line_stripped = line.strip()
        if not line_stripped:
            continue
        try:
            obj = json.loads(line_stripped)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(obj, dict):
            events.append(obj)
        else:
            malformed += 1
    return events, malformed


def _extract_fields(event: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized alert metadata from common webhook/log schemas."""
    service = str(event.get("service") or event.get("source") or event.get("app") or "unknown").strip()
    severity = str(event.get("severity") or event.get("level") or event.get("priority") or "info").strip().lower()
    message = str(event.get("message") or event.get("title") or event.get("summary") or event.get("error") or "").strip()
    ts_epoch, ts_raw = _parse_timestamp(event.get("timestamp") or event.get("ts") or event.get("time"))

    norm_msg = _normalize_message(message)
    fp_source = f"{service.lower()}|{severity}|{norm_msg}"
    fingerprint = hashlib.sha1(fp_source.encode("utf-8")).hexdigest()[:12]

    return {
        "fingerprint": fingerprint,
        "service": service,
        "severity": severity,
        "message": message,
        "ts_epoch": ts_epoch,
        "ts_raw": ts_raw,
    }


def trim_alerts(
    raw_text: str,
    window_seconds: int | None = None,
    top: int | None = None,
) -> dict[str, Any]:
    """Deduplicate noisy alerts and return a severity-ranked triage report."""
    events, malformed = _parse_events(raw_text)
    extracted = [_extract_fields(ev) for ev in events]

    # Sort timed events chronologically so window splitting is deterministic.
    extracted.sort(key=lambda item: (item["ts_epoch"] is None, item["ts_epoch"] or 0.0))

    clusters_by_fp: dict[str, list[dict[str, Any]]] = {}
    for item in extracted:
        fp = item["fingerprint"]
        bucket_list = clusters_by_fp.setdefault(fp, [])
        ts = item["ts_epoch"]

        placed = False
        if bucket_list:
            last_cluster = bucket_list[-1]
            last_ts = last_cluster["_last_epoch"]
            if window_seconds is None or ts is None or last_ts is None or (ts - last_ts) <= window_seconds:
                last_cluster["count"] += 1
                if ts is not None:
                    if last_cluster["_first_epoch"] is None or ts < last_cluster["_first_epoch"]:
                        last_cluster["_first_epoch"] = ts
                        last_cluster["first_seen"] = item["ts_raw"]
                    if last_cluster["_last_epoch"] is None or ts >= last_cluster["_last_epoch"]:
                        last_cluster["_last_epoch"] = ts
                        last_cluster["last_seen"] = item["ts_raw"]
                placed = True

        if not placed:
            bucket_list.append({
                "fingerprint": fp,
                "severity": item["severity"],
                "service": item["service"],
                "sample_message": item["message"],
                "count": 1,
                "first_seen": item["ts_raw"],
                "last_seen": item["ts_raw"],
                "_first_epoch": ts,
                "_last_epoch": ts,
            })

    all_clusters: list[dict[str, Any]] = []
    for bucket_list in clusters_by_fp.values():
        for cluster in bucket_list:
            weight = _SEVERITY_WEIGHTS.get(cluster["severity"], 1.0)
            score = round(weight * (1.0 + math.log2(cluster["count"])), 2)
            all_clusters.append({
                "fingerprint": cluster["fingerprint"],
                "severity": cluster["severity"],
                "service": cluster["service"],
                "sample_message": cluster["sample_message"],
                "count": cluster["count"],
                "first_seen": cluster["first_seen"],
                "last_seen": cluster["last_seen"],
                "score": score,
            })

    all_clusters.sort(
        key=lambda c: (-c["score"], -c["count"], c["service"], c["fingerprint"])
    )
    total_clusters = len(all_clusters)
    if top is not None and top > 0:
        all_clusters = all_clusters[:top]

    return {
        "total_events": len(events),
        "unique_clusters": total_clusters,
        "malformed_lines": malformed,
        "clusters": all_clusters,
    }


def format_markdown(report: dict[str, Any]) -> str:
    """Render a triage report as concise Markdown."""
    lines = [
        "# Alert Triage Report",
        "",
        f"- **Total events:** {report['total_events']}",
        f"- **Unique clusters:** {report['unique_clusters']}",
        f"- **Malformed lines:** {report['malformed_lines']}",
        "",
    ]
    if not report["clusters"]:
        lines.append("No alerts found.")
        return "\n".join(lines)

    lines.extend([
        "| Score | Severity | Service | Count | Sample Message |",
        "|---:|---|---|---:|---|",
    ])
    for c in report["clusters"]:
        msg = c["sample_message"].replace("|", "\\|")
        lines.append(
            f"| {c['score']:.2f} | `{c['severity']}` | `{c['service']}` | {c['count']} | {msg} |"
        )
    return "\n".join(lines)
