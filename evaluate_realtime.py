#!/usr/bin/env python3
"""
AgentSOC-X REAL-TIME EVALUATION

Replays evaluation alerts through the REAL AgentSOC-X HTTP ingestion endpoint.

What this measures:
    T0 = alert generated/sent by this evaluator
    T1 = HTTP request reaches AgentSOC-X / webhook response starts
    T2 = detection/incident completion reported by AgentSOC-X
    T3 = response completion reported by AgentSOC-X

Primary operational metrics:
    queue_time_ms       = T1 - T0
    processing_time_ms  = T2 - T1
    response_time_ms    = T3 - T2
    MTTD_ms             = T2 - T0
    MTTR_ms             = T3 - T0
    E2E_latency_ms      = T3 - T0

IMPORTANT:
This is a REAL-TIME REPLAY evaluator. It does NOT call
agents.incident.incident_builder directly.

It sends alerts through the configured HTTP endpoint so that the
actual AgentSOC-X ingestion path is exercised.

If the webhook response does not expose detection/response timestamps,
the evaluator uses the HTTP response completion timestamp as the
completion timestamp. In that case, the result explicitly records
that the endpoint did not provide stage timestamps.

Default endpoint:
    http://127.0.0.1:5000/webhook

Override it with:
    --url http://127.0.0.1:5000/<your-real-endpoint>

Safe mode is controlled by the receiving AgentSOC-X service. This
script itself never calls a firewall or response executor directly.
"""

import argparse
import json
import math
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    print("ERROR: requests is not installed.")
    print("Install with: pip install requests")
    sys.exit(1)


DEFAULT_DATASET = "evaluation_dataset.json"
DEFAULT_OUTPUT = "evaluation_realtime_results.json"
DEFAULT_URL = "http://127.0.0.1:5000/webhook"


# ============================================================
# TIME
# ============================================================

def utc_now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.isoformat() if dt else None


def perf_ms():
    return time.perf_counter() * 1000.0


def parse_timestamp(value):
    if value is None:
        return None

    if isinstance(value, (int, float)):
        try:
            if value > 10_000_000_000:
                return datetime.fromtimestamp(
                    value / 1000.0,
                    tz=timezone.utc
                )
            return datetime.fromtimestamp(
                value,
                tz=timezone.utc
            )
        except Exception:
            return None

    if not isinstance(value, str):
        return None

    value = value.strip()
    if not value:
        return None

    try:
        normalized = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(timezone.utc)
    except Exception:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d",
    ):
        try:
            return datetime.strptime(
                value, fmt
            ).replace(tzinfo=timezone.utc)
        except Exception:
            pass

    return None


def first_timestamp(obj, keys):
    if not isinstance(obj, dict):
        return None

    for key in keys:
        if key in obj:
            dt = parse_timestamp(obj.get(key))
            if dt:
                return dt

    return None


# ============================================================
# DATASET
# ============================================================

def load_dataset(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict):
        if isinstance(data.get("cases"), list):
            data = data["cases"]
        elif isinstance(data.get("alerts"), list):
            data = data["alerts"]
        elif isinstance(data.get("data"), list):
            data = data["data"]

    if not isinstance(data, list):
        raise ValueError(
            "Dataset must be a list or contain cases/alerts/data."
        )

    return data


def get_alert(case):
    if isinstance(case, dict) and isinstance(case.get("alert"), dict):
        return dict(case["alert"])

    if isinstance(case, dict):
        return dict(case)

    raise ValueError("Each dataset item must be a JSON object.")


# ============================================================
# ALERT IDENTIFICATION
# ============================================================

def make_alert_id(case, index):
    if not isinstance(case, dict):
        return f"realtime-{index:04d}"

    alert = case.get("alert", {})
    if not isinstance(alert, dict):
        alert = {}

    candidates = (
        alert.get("id"),
        alert.get("alert_id"),
        alert.get("event_id"),
        case.get("alert_id"),
        case.get("id"),
    )

    for value in candidates:
        if value not in (None, ""):
            return str(value)

    return f"realtime-{index:04d}"


# ============================================================
# RESPONSE EXTRACTION
# ============================================================

def find_nested(obj, keys):
    """
    Recursively search dictionaries/lists for the first value whose
    key matches one of keys.
    """
    if isinstance(obj, dict):
        for key in keys:
            if key in obj and obj[key] not in (None, ""):
                return obj[key]

        for value in obj.values():
            found = find_nested(value, keys)
            if found not in (None, ""):
                return found

    elif isinstance(obj, list):
        for item in obj:
            found = find_nested(item, keys)
            if found not in (None, ""):
                return found

    return None


def extract_stage_timestamp(payload, stage):
    if stage == "detection":
        keys = (
            "detection_time",
            "detected_at",
            "detection_completed_at",
            "incident_completed_at",
            "processing_completed_at",
        )
    elif stage == "response":
        keys = (
            "response_completed_at",
            "response_completion_time",
            "response_time",
            "completed_at",
        )
    elif stage == "alert":
        keys = (
            "alert_timestamp",
            "alert_time",
            "event_timestamp",
            "event_time",
            "timestamp",
            "@timestamp",
        )
    else:
        keys = ()

    value = find_nested(payload, keys)
    return parse_timestamp(value)


def extract_incident(payload):
    if not isinstance(payload, dict):
        return None

    for key in (
        "incident",
        "data",
        "result",
        "response",
    ):
        value = payload.get(key)
        if isinstance(value, dict):
            if (
                "incident_id" in value
                or "risk_score" in value
                or "decision" in value
                or "mitre" in value
            ):
                return value

    if (
        "incident_id" in payload
        or "risk_score" in payload
        or "decision" in payload
    ):
        return payload

    return None


# ============================================================
# METRICS
# ============================================================

def percentile(values, p):
    if not values:
        return None

    values = sorted(values)

    if len(values) == 1:
        return values[0]

    k = (len(values) - 1) * p / 100.0
    lo = math.floor(k)
    hi = math.ceil(k)

    if lo == hi:
        return values[lo]

    return values[lo] + (
        values[hi] - values[lo]
    ) * (k - lo)


def stats(values):
    if not values:
        return {
            "samples": 0,
            "mean_ms": None,
            "median_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "min_ms": None,
            "max_ms": None,
        }

    return {
        "samples": len(values),
        "mean_ms": statistics.mean(values),
        "median_ms": statistics.median(values),
        "p95_ms": percentile(values, 95),
        "p99_ms": percentile(values, 99),
        "min_ms": min(values),
        "max_ms": max(values),
    }


# ============================================================
# SINGLE REAL-TIME ALERT
# ============================================================

def send_alert(
    url,
    alert,
    alert_id,
    timeout,
    headers=None,
):
    """
    Send one alert through the real AgentSOC-X HTTP endpoint.

    The evaluator records its own transport timestamps. If the
    receiving endpoint returns authoritative stage timestamps,
    those are preferred for detection/response measurements.
    """

    payload = dict(alert)

    # Metadata used by the receiver/evaluator. These fields do not
    # replace Wazuh timestamps; they identify this evaluation replay.
    payload["_agentsocx_evaluation"] = {
        "enabled": True,
        "alert_id": alert_id,
        "generated_at": iso(utc_now()),
        "source": "AgentSOC-X_REALTIME_EVALUATION",
    }

    request_started_wall = utc_now()
    request_started_perf = perf_ms()

    try:
        response = requests.post(
            url,
            json=payload,
            headers=headers or {},
            timeout=timeout,
        )

        response_received_wall = utc_now()
        request_elapsed_ms = (
            perf_ms() - request_started_perf
        )

        try:
            response_json = response.json()
        except Exception:
            response_json = {
                "raw_response": response.text
            }

        # Prefer timestamps returned by AgentSOC-X.
        detection_dt = extract_stage_timestamp(
            response_json,
            "detection"
        )

        response_dt = extract_stage_timestamp(
            response_json,
            "response"
        )

        # If the endpoint does not expose stage timestamps, use the
        # HTTP response completion time, but explicitly flag it.
        detection_source = "agent_endpoint"
        response_source = "agent_endpoint"

        if detection_dt is None:
            detection_dt = response_received_wall
            detection_source = "http_completion_fallback"

        if response_dt is None:
            response_dt = response_received_wall
            response_source = "http_completion_fallback"

        incident = extract_incident(response_json)

        return {
            "success": response.ok,
            "http_status": response.status_code,
            "request_started_at": iso(request_started_wall),
            "request_completed_at": iso(response_received_wall),
            "request_latency_ms": request_elapsed_ms,
            "detection_time": iso(detection_dt),
            "detection_timestamp_source": detection_source,
            "response_completed_at": iso(response_dt),
            "response_timestamp_source": response_source,
            "incident": incident,
            "response_json": response_json,
            "error": None if response.ok else (
                f"HTTP {response.status_code}"
            ),
        }

    except requests.RequestException as exc:
        failed_at = utc_now()
        elapsed = (
            perf_ms() - request_started_perf
        )

        return {
            "success": False,
            "http_status": None,
            "request_started_at": iso(request_started_wall),
            "request_completed_at": iso(failed_at),
            "request_latency_ms": elapsed,
            "detection_time": None,
            "detection_timestamp_source": None,
            "response_completed_at": None,
            "response_timestamp_source": None,
            "incident": None,
            "response_json": None,
            "error": str(exc),
        }


# ============================================================
# PER-ALERT METRICS
# ============================================================

def calculate_alert_metrics(record):
    generated = parse_timestamp(
        record.get("alert_generated_at")
    )

    received = parse_timestamp(
        record.get("alert_received_at")
    )

    detection = parse_timestamp(
        record.get("detection_time")
    )

    response = parse_timestamp(
        record.get("response_completed_at")
    )

    queue_ms = None
    processing_ms = None
    response_ms = None
    mttd_ms = None
    mttr_ms = None

    if generated and received:
        value = (
            received - generated
        ).total_seconds() * 1000

        if value >= 0:
            queue_ms = value

    if received and detection:
        value = (
            detection - received
        ).total_seconds() * 1000

        if value >= 0:
            processing_ms = value

    if detection and response:
        value = (
            response - detection
        ).total_seconds() * 1000

        if value >= 0:
            response_ms = value

    if generated and detection:
        value = (
            detection - generated
        ).total_seconds() * 1000

        if value >= 0:
            mttd_ms = value

    if generated and response:
        value = (
            response - generated
        ).total_seconds() * 1000

        if value >= 0:
            mttr_ms = value

    record["queue_time_ms"] = queue_ms
    record["processing_time_ms"] = processing_ms
    record["response_time_ms"] = response_ms
    record["mttd_ms"] = mttd_ms
    record["mttr_ms"] = mttr_ms
    record["e2e_latency_ms"] = mttr_ms

    return record


# ============================================================
# SUMMARY
# ============================================================

def build_summary(records):
    queue = [
        r["queue_time_ms"]
        for r in records
        if r.get("queue_time_ms") is not None
    ]

    processing = [
        r["processing_time_ms"]
        for r in records
        if r.get("processing_time_ms") is not None
    ]

    response = [
        r["response_time_ms"]
        for r in records
        if r.get("response_time_ms") is not None
    ]

    mttd = [
        r["mttd_ms"]
        for r in records
        if r.get("mttd_ms") is not None
    ]

    mttr = [
        r["mttr_ms"]
        for r in records
        if r.get("mttr_ms") is not None
    ]

    e2e = [
        r["e2e_latency_ms"]
        for r in records
        if r.get("e2e_latency_ms") is not None
    ]

    successes = sum(
        1 for r in records if r.get("success")
    )

    return {
        "alerts": len(records),
        "successful_http_requests": successes,
        "failed_http_requests": (
            len(records) - successes
        ),
        "success_rate": (
            successes / len(records)
            if records else 0
        ),

        "queue_time": stats(queue),
        "processing_time": stats(processing),
        "response_time": stats(response),

        "mttd": stats(mttd),
        "mttr": stats(mttr),
        "end_to_end_latency": stats(e2e),

        "timestamp_quality": {
            "agent_detection_timestamps": sum(
                1
                for r in records
                if r.get("detection_timestamp_source")
                == "agent_endpoint"
            ),
            "agent_response_timestamps": sum(
                1
                for r in records
                if r.get("response_timestamp_source")
                == "agent_endpoint"
            ),
            "detection_http_fallbacks": sum(
                1
                for r in records
                if r.get("detection_timestamp_source")
                == "http_completion_fallback"
            ),
            "response_http_fallbacks": sum(
                1
                for r in records
                if r.get("response_timestamp_source")
                == "http_completion_fallback"
            ),
        },
    }


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description=(
            "AgentSOC-X real-time alert replay evaluator"
        )
    )

    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET,
    )

    parser.add_argument(
        "--url",
        default=DEFAULT_URL,
        help=(
            "REAL AgentSOC-X HTTP ingestion endpoint. "
            f"Default: {DEFAULT_URL}"
        ),
    )

    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=None,
    )

    parser.add_argument(
        "--offset",
        type=int,
        default=0,
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=180.0,
        help="HTTP timeout in seconds.",
    )

    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help=(
            "Seconds between alerts. "
            "Default: 1.0"
        ),
    )

    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help=(
            "Optional HTTP header. "
            "Example: --header 'Authorization: Bearer TOKEN'"
        ),
    )

    args = parser.parse_args()

    if args.limit is not None and args.limit <= 0:
        raise ValueError("--limit must be greater than 0")

    if args.offset < 0:
        raise ValueError("--offset cannot be negative")

    if args.delay < 0:
        raise ValueError("--delay cannot be negative")

    headers = {}

    for item in args.header:
        if ":" not in item:
            raise ValueError(
                f"Invalid --header: {item}"
            )

        key, value = item.split(":", 1)
        headers[key.strip()] = value.strip()

    cases = load_dataset(args.dataset)

    total_dataset = len(cases)

    cases = cases[args.offset:]

    if args.limit is not None:
        cases = cases[:args.limit]

    print()
    print("=" * 78)
    print(
        "========== AgentSOC-X REAL-TIME PIPELINE EVALUATION =========="
    )
    print("=" * 78)
    print(f"Dataset:              {args.dataset}")
    print(f"Total dataset alerts: {total_dataset}")
    print(f"Evaluation alerts:    {len(cases)}")
    print(f"Offset:               {args.offset}")
    print(f"Endpoint:             {args.url}")
    print(f"HTTP timeout:         {args.timeout:.1f}s")
    print(f"Replay delay:         {args.delay:.2f}s")
    print()
    print(
        "IMPORTANT: Alerts are sent through the REAL HTTP "
        "AgentSOC-X ingestion endpoint."
    )
    print(
        "The evaluator itself does not execute firewall actions."
    )
    print("=" * 78)
    print()

    records = []

    for index, case in enumerate(cases, start=1):
        alert_id = make_alert_id(case, index)
        alert = get_alert(case)

        # T0: evaluator sends the real-time alert.
        generated_at = utc_now()

        result = send_alert(
            url=args.url,
            alert=alert,
            alert_id=alert_id,
            timeout=args.timeout,
            headers=headers,
        )

        # For an HTTP webhook, request completion is the earliest
        # reliable client-side indication that the receiver accepted
        # or completed processing the request.
        received_at = parse_timestamp(
            result.get("request_started_at")
        )

        # If the receiver provides an authoritative alert-received
        # timestamp, prefer it.
        endpoint_alert_received = find_nested(
            result.get("response_json"),
            (
                "alert_received_at",
                "received_at",
                "ingestion_time",
                "ingested_at",
            )
        )

        endpoint_received_dt = parse_timestamp(
            endpoint_alert_received
        )

        if endpoint_received_dt:
            received_at = endpoint_received_dt

        record = {
            "index": index,
            "alert_id": alert_id,
            "alert": alert,

            "alert_generated_at": iso(generated_at),

            "alert_received_at": iso(received_at),

            "detection_time": result.get(
                "detection_time"
            ),

            "response_completed_at": result.get(
                "response_completed_at"
            ),

            "detection_timestamp_source": result.get(
                "detection_timestamp_source"
            ),

            "response_timestamp_source": result.get(
                "response_timestamp_source"
            ),

            "http_status": result.get(
                "http_status"
            ),

            "http_request_latency_ms": result.get(
                "request_latency_ms"
            ),

            "success": result.get(
                "success",
                False
            ),

            "incident": result.get(
                "incident"
            ),

            "error": result.get(
                "error"
            ),
        }

        calculate_alert_metrics(record)

        records.append(record)

        print(
            f"[REALTIME] {index}/{len(cases)} "
            f"| {alert_id} "
            f"| HTTP={record['http_status']} "
            f"| Queue={(
                f'{record["queue_time_ms"]:.2f} ms'
                if record["queue_time_ms"] is not None
                else "N/A"
            )} "
            f"| MTTD={(
                f'{record["mttd_ms"]:.2f} ms'
                if record["mttd_ms"] is not None
                else "N/A"
            )} "
            f"| MTTR={(
                f'{record["mttr_ms"]:.2f} ms'
                if record["mttr_ms"] is not None
                else "N/A"
            )}"
        )

        if index < len(cases) and args.delay:
            time.sleep(args.delay)

    summary = build_summary(records)

    print()
    print("=" * 78)
    print("[REAL-TIME SOC OPERATIONS]")
    print("=" * 78)

    def print_metric(name, key):
        value = summary[key]
        print(f"\n{name}")
        print(f"  Samples: {value['samples']}")

        if value["mean_ms"] is not None:
            print(f"  Mean:    {value['mean_ms']:.3f} ms")
            print(f"  Median:  {value['median_ms']:.3f} ms")
            print(f"  P95:     {value['p95_ms']:.3f} ms")
            print(f"  P99:     {value['p99_ms']:.3f} ms")
            print(f"  Min:     {value['min_ms']:.3f} ms")
            print(f"  Max:     {value['max_ms']:.3f} ms")
        else:
            print("  NOT AVAILABLE")

    print_metric("Alert Queue Time", "queue_time")
    print_metric("AgentSOC-X Processing Time", "processing_time")
    print_metric("Response Execution Time", "response_time")
    print_metric("MTTD", "mttd")
    print_metric("MTTR", "mttr")
    print_metric("End-to-End Latency", "end_to_end_latency")

    print()
    print("[HTTP DELIVERY]")
    print(
        f"  Success:     "
        f"{summary['successful_http_requests']}"
    )
    print(
        f"  Failure:     "
        f"{summary['failed_http_requests']}"
    )
    print(
        f"  Success rate:"
        f" {summary['success_rate']:.4f}"
    )

    print()
    print("[TIMESTAMP QUALITY]")
    tq = summary["timestamp_quality"]
    print(
        f"  Agent detection timestamps: "
        f"{tq['agent_detection_timestamps']}"
    )
    print(
        f"  Agent response timestamps:  "
        f"{tq['agent_response_timestamps']}"
    )
    print(
        f"  Detection HTTP fallbacks:   "
        f"{tq['detection_http_fallbacks']}"
    )
    print(
        f"  Response HTTP fallbacks:     "
        f"{tq['response_http_fallbacks']}"
    )

    output = {
        "metadata": {
            "project": "AgentSOC-X",
            "evaluation": "real_time_http_replay",
            "dataset": args.dataset,
            "total_dataset_alerts": total_dataset,
            "evaluated_alerts": len(cases),
            "offset": args.offset,
            "limit": args.limit,
            "endpoint": args.url,
            "timeout_seconds": args.timeout,
            "replay_delay_seconds": args.delay,
            "timestamp": iso(utc_now()),
        },

        "metric_definitions": {
            "queue_time_ms":
                "alert_received_at - alert_generated_at",
            "processing_time_ms":
                "detection_time - alert_received_at",
            "response_time_ms":
                "response_completed_at - detection_time",
            "mttd_ms":
                "detection_time - alert_generated_at",
            "mttr_ms":
                "response_completed_at - alert_generated_at",
            "e2e_latency_ms":
                "response_completed_at - alert_generated_at",
        },

        "summary": summary,

        "per_alert_records": records,
    }

    with open(
        args.output,
        "w",
        encoding="utf-8",
    ) as f:
        json.dump(
            output,
            f,
            indent=2,
            default=str,
        )

    print()
    print("=" * 78)
    print(
        f"Results saved to: {Path(args.output).resolve()}"
    )
    print("=" * 78)


if __name__ == "__main__":
    main()
