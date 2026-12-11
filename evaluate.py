#!/usr/bin/env python3

import argparse
import json
import math
import statistics
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    mean_absolute_error,
    mean_squared_error,
    confusion_matrix,
)

import agents.incident.incident_builder as incident_module


DEFAULT_DATASET = "evaluation_dataset.json"
DEFAULT_OUTPUT = "evaluation_results.json"


# ============================================================
# TIME / GENERAL UTILITIES
# ============================================================

def now_ms() -> float:
    return time.perf_counter_ns() / 1_000_000.0


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0

    values = sorted(values)
    if len(values) == 1:
        return float(values[0])

    k = (len(values) - 1) * p / 100.0
    f = math.floor(k)
    c = math.ceil(k)

    if f == c:
        return float(values[int(k)])

    return float(values[f] + (values[c] - values[f]) * (k - f))


def normalize(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def normalize_action(value: Any) -> str:
    if isinstance(value, dict):
        value = (
            value.get("action")
            or value.get("decision")
            or value.get("response")
        )
    return normalize(value)


def normalize_technique(value: Any) -> str:
    if isinstance(value, dict):
        value = (
            value.get("id")
            or value.get("technique_id")
            or value.get("external_id")
        )
    if value is None:
        return ""
    return str(value).strip().upper()


def safe_float(value: Any) -> Optional[float]:
    try:
        if value is None:
            return None
        return float(value)
    except Exception:
        return None


# ============================================================
# TIMESTAMP UTILITIES
# ============================================================

def parse_timestamp(value: Any) -> Optional[datetime]:
    """
    Supports:
      - ISO-8601
      - YYYY-MM-DD HH:MM:SS
      - Unix seconds
      - Unix milliseconds
    """
    if value is None:
        return None

    if isinstance(value, (int, float)):
        try:
            if value > 10_000_000_000:
                return datetime.fromtimestamp(
                    value / 1000.0, tz=timezone.utc
                )
            return datetime.fromtimestamp(value, tz=timezone.utc)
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

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(value, fmt).replace(
                tzinfo=timezone.utc
            )
        except Exception:
            continue

    return None


def iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() if dt else None


# ============================================================
# DATASET HELPERS
# ============================================================

def get_alert(case: Any) -> Dict[str, Any]:
    if not isinstance(case, dict):
        return {}

    alert = case.get("alert")
    if isinstance(alert, dict):
        return alert

    return case


def get_ground_truth(case: Any) -> Dict[str, Any]:
    if not isinstance(case, dict):
        return {}

    gt = case.get("ground_truth", {})
    return gt if isinstance(gt, dict) else {}


def load_dataset(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict):
        if "cases" in data:
            data = data["cases"]
        elif "alerts" in data:
            data = data["alerts"]
        elif "data" in data:
            data = data["data"]

    if not isinstance(data, list):
        raise ValueError(
            "evaluation_dataset.json must contain a list or "
            "cases/alerts/data."
        )

    return data


def timestamp_from_case(
    case: Dict[str, Any],
    keys: List[str],
) -> Optional[datetime]:
    gt = get_ground_truth(case)
    alert = get_alert(case)

    sources = [gt, alert, case]

    for source in sources:
        if not isinstance(source, dict):
            continue

        for key in keys:
            if key not in source:
                continue

            dt = parse_timestamp(source.get(key))
            if dt is not None:
                return dt

    return None


# ============================================================
# GROUND TRUTH
# ============================================================

def expected_mitre(case: Dict[str, Any]) -> List[str]:
    gt = get_ground_truth(case)

    value = (
        gt.get("mitre_techniques")
        or gt.get("mitre")
        or case.get("expected_mitre")
        or case.get("expected_mitre_techniques")
        or []
    )

    if isinstance(value, str):
        value = [value]

    if not isinstance(value, list):
        return []

    return [
        normalize_technique(x)
        for x in value
        if normalize_technique(x)
    ]


def expected_risk(case: Dict[str, Any]) -> Optional[float]:
    gt = get_ground_truth(case)

    if "risk_score" in gt:
        return safe_float(gt.get("risk_score"))

    return safe_float(case.get("expected_risk"))


def expected_action(case: Dict[str, Any]) -> str:
    gt = get_ground_truth(case)

    value = (
        gt.get("expected_action")
        or gt.get("action")
        or case.get("expected_action")
    )

    return normalize_action(value)


def expected_class(case: Dict[str, Any]) -> str:
    gt = get_ground_truth(case)

    value = (
        gt.get("incident_class")
        or gt.get("classification")
        or gt.get("attack_type")
        or case.get("expected_classification")
        or case.get("expected_class")
    )

    return normalize(value)


# ============================================================
# SAFE RESPONSE INTERCEPTOR
# ============================================================

def safe_execute_response(incident: Dict[str, Any]) -> Dict[str, Any]:
    decision = incident.get("decision", {})
    if not isinstance(decision, dict):
        decision = {}

    action = decision.get("action", "log_only")

    target = (
        incident.get("source_ip")
        or incident.get("src_ip")
        or incident.get("username")
    )

    return {
        "incident_id": incident.get("incident_id"),
        "action": action,
        "target": target,
        "risk_score": incident.get("risk_score", 0),
        "priority": decision.get("priority", "unknown"),
        "mode": "EVALUATION_SAFE",
        "status": "SIMULATED_SUCCESS",
        "error": None,
    }


# ============================================================
# ALERT TIME / QUEUE TIME
# ============================================================

def get_alert_timestamp(case: Dict[str, Any]) -> Optional[datetime]:
    return timestamp_from_case(
        case,
        [
            "alert_timestamp",
            "alert_time",
            "event_timestamp",
            "event_time",
            "timestamp",
            "created_at",
            "created",
            "@timestamp",
        ],
    )


def get_received_timestamp(case: Dict[str, Any]) -> Optional[datetime]:
    return timestamp_from_case(
        case,
        [
            "received_at",
            "ingested_at",
            "ingestion_time",
            "queue_entered_at",
            "received_timestamp",
        ],
    )


# ============================================================
# REAL AGENTSOC-X PIPELINE
# ============================================================

def run_pipeline(
    case: Dict[str, Any],
    execute: bool = False,
) -> Dict[str, Any]:

    alert = get_alert(case)

    original_executor = getattr(
        incident_module,
        "execute_response",
        None,
    )

    if not execute:
        incident_module.execute_response = safe_execute_response

    pipeline_started_at = utc_now()
    start_perf = now_ms()

    alert_timestamp = get_alert_timestamp(case)
    received_timestamp = get_received_timestamp(case)

    # If the dataset does not contain an explicit received timestamp,
    # the evaluator treats pipeline entry as the receive time.
    if received_timestamp is None:
        received_timestamp = pipeline_started_at

    incident = None
    response_result = None
    detection_time = None
    response_completed_at = None

    try:
        print("[+] AgentSOC-X Incident Builder Started")

        incident = incident_module.build_incident(alert)
        detection_time = utc_now()

        if isinstance(incident, dict):
            try:
                response_result = incident_module.execute_response(
                    incident
                )
            except Exception as response_error:
                response_result = {
                    "status": "ERROR",
                    "error": str(response_error),
                }

        response_completed_at = utc_now()
        latency = now_ms() - start_perf

        queue_time_ms = None
        if alert_timestamp and received_timestamp:
            calculated_queue = (
                received_timestamp - alert_timestamp
            ).total_seconds() * 1000.0
            if calculated_queue >= 0:
                queue_time_ms = calculated_queue

        ingestion_to_detection_ms = None
        if received_timestamp and detection_time:
            calculated_mttd = (
                detection_time - received_timestamp
            ).total_seconds() * 1000.0
            if calculated_mttd >= 0:
                ingestion_to_detection_ms = calculated_mttd

        processing_time_ms = None
        if detection_time and response_completed_at:
            calculated_processing = (
                response_completed_at - detection_time
            ).total_seconds() * 1000.0
            if calculated_processing >= 0:
                processing_time_ms = calculated_processing

        total_alert_to_response_ms = None
        if alert_timestamp and response_completed_at:
            calculated_total = (
                response_completed_at - alert_timestamp
            ).total_seconds() * 1000.0
            if calculated_total >= 0:
                total_alert_to_response_ms = calculated_total

        return {
            "success": True,
            "incident": incident,
            "latency_ms": latency,

            "alert_timestamp": iso(alert_timestamp),
            "received_timestamp": iso(received_timestamp),
            "pipeline_started_at": iso(pipeline_started_at),
            "detection_time": iso(detection_time),
            "response_completed_at": iso(response_completed_at),

            "queue_time_ms": queue_time_ms,
            "ingestion_to_detection_ms": ingestion_to_detection_ms,
            "processing_time_ms": processing_time_ms,
            "total_alert_to_response_ms": total_alert_to_response_ms,

            "response_result": response_result,

            "execution": (
                "REAL" if execute else "SAFE_SIMULATION"
            ),
            "error": None,
        }

    except Exception as e:
        latency = now_ms() - start_perf

        return {
            "success": False,
            "incident": None,
            "latency_ms": latency,

            "alert_timestamp": iso(alert_timestamp),
            "received_timestamp": iso(received_timestamp),
            "pipeline_started_at": iso(pipeline_started_at),
            "detection_time": iso(detection_time),
            "response_completed_at": iso(response_completed_at),

            "queue_time_ms": None,
            "ingestion_to_detection_ms": None,
            "processing_time_ms": None,
            "total_alert_to_response_ms": None,

            "response_result": response_result,

            "execution": (
                "REAL" if execute else "SAFE_SIMULATION"
            ),
            "error": str(e),
        }

    finally:
        if not execute and original_executor:
            incident_module.execute_response = original_executor


# ============================================================
# INCIDENT OUTPUT EXTRACTION
# ============================================================

def extract_mitre(incident: Any) -> List[str]:
    if not isinstance(incident, dict):
        return []

    value = incident.get("mitre", [])

    if value is None:
        return []

    if isinstance(value, str):
        tid = normalize_technique(value)
        return [tid] if tid else []

    if isinstance(value, dict):
        value = (
            value.get("techniques")
            or value.get("results")
            or value.get("matches")
            or value.get("mitre")
            or []
        )

    if not isinstance(value, list):
        return []

    results = []

    for item in value:
        tid = normalize_technique(item)
        if tid:
            results.append(tid)

    return results


def extract_action(incident: Any) -> str:
    if not isinstance(incident, dict):
        return ""

    decision = incident.get("decision", {})

    if isinstance(decision, dict):
        return normalize_action(decision.get("action"))

    return normalize_action(decision)


# ============================================================
# MITRE ATT&CK
# ============================================================

def evaluate_mitre(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    recall_counts = {1: 0, 3: 0, 5: 0}
    reciprocal_ranks = []

    samples = 0
    missing_predictions = 0

    for record in records:
        truth = expected_mitre(record["case"])

        if not truth:
            continue

        samples += 1

        prediction = extract_mitre(record["incident"])

        if not prediction:
            missing_predictions += 1
            reciprocal_ranks.append(0.0)
            continue

        truth_set = set(truth)

        for k in (1, 3, 5):
            if any(
                technique in truth_set
                for technique in prediction[:k]
            ):
                recall_counts[k] += 1

        rank = None

        for index, technique in enumerate(
            prediction,
            start=1,
        ):
            if technique in truth_set:
                rank = index
                break

        reciprocal_ranks.append(
            1.0 / rank if rank else 0.0
        )

    return {
        "samples": samples,
        "missing_predictions": missing_predictions,
        "coverage": (
            (samples - missing_predictions) / samples
            if samples else 0
        ),
        "recall_at_1": (
            recall_counts[1] / samples if samples else 0
        ),
        "recall_at_3": (
            recall_counts[3] / samples if samples else 0
        ),
        "recall_at_5": (
            recall_counts[5] / samples if samples else 0
        ),
        "mrr": (
            statistics.mean(reciprocal_ranks)
            if reciprocal_ranks else 0
        ),
    }


# ============================================================
# RISK / ML
# ============================================================

def evaluate_risk(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    y_true = []
    y_pred = []

    ml_scores = []
    final_scores = []
    rule_scores = []

    for record in records:
        truth = expected_risk(record["case"])
        incident = record["incident"]

        if truth is None or not isinstance(incident, dict):
            continue

        prediction = safe_float(
            incident.get("ml_risk_score")
        )

        if prediction is not None:
            y_true.append(truth)
            y_pred.append(prediction)
            ml_scores.append(prediction)

        final_score = safe_float(
            incident.get("risk_score")
        )
        if final_score is not None:
            final_scores.append(final_score)

        rule_score = safe_float(
            incident.get("rule_risk_score")
        )
        if rule_score is not None:
            rule_scores.append(rule_score)

    result = {
        "samples": len(y_true),
        "coverage": (
            len(y_true) / len(records)
            if records else 0
        ),
        "ml_mean": (
            statistics.mean(ml_scores)
            if ml_scores else None
        ),
        "ml_min": min(ml_scores) if ml_scores else None,
        "ml_max": max(ml_scores) if ml_scores else None,
        "final_mean": (
            statistics.mean(final_scores)
            if final_scores else None
        ),
        "rule_mean": (
            statistics.mean(rule_scores)
            if rule_scores else None
        ),
    }

    if y_true:
        result["mae"] = mean_absolute_error(
            y_true,
            y_pred,
        )
        result["rmse"] = math.sqrt(
            mean_squared_error(
                y_true,
                y_pred,
            )
        )
    else:
        result["mae"] = None
        result["rmse"] = None

    return result


# ============================================================
# INCIDENT CLASSIFICATION
# ============================================================

def evaluate_classification(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    y_true = []
    y_pred = []

    for record in records:
        truth = expected_class(record["case"])
        incident = record["incident"]

        if not truth or not isinstance(incident, dict):
            continue

        prediction = normalize(
            incident.get("incident_class")
        )

        if prediction:
            y_true.append(truth)
            y_pred.append(prediction)

    if not y_true:
        return {
            "samples": 0,
            "coverage": 0,
            "status": (
                "NOT_AVAILABLE: build_incident() does not "
                "currently produce incident_class."
            ),
        }

    return {
        "samples": len(y_true),
        "coverage": len(y_true) / len(records),
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
        "recall": recall_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
        "f1": f1_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
    }


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

def evaluate_threat_intelligence(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    total = 0
    vt_success = 0
    abuse_success = 0

    for record in records:
        incident = record["incident"]

        if not isinstance(incident, dict):
            continue

        threat = incident.get(
            "threat_intelligence",
            {},
        )

        if not isinstance(threat, dict):
            continue

        total += 1

        vt = threat.get("virustotal", {})
        abuse = threat.get("abuseipdb", {})

        if isinstance(vt, dict) and vt:
            vt_success += 1

        if isinstance(abuse, dict) and abuse:
            abuse_success += 1

    return {
        "samples": total,
        "vt_success": (
            vt_success / total if total else 0
        ),
        "vt_success_count": vt_success,
        "abuseipdb_success": (
            abuse_success / total if total else 0
        ),
        "abuseipdb_success_count": abuse_success,
    }


# ============================================================
# RESPONSE DECISION
# ============================================================

def evaluate_response(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    y_true = []
    y_pred = []

    for record in records:
        truth = expected_action(record["case"])

        if not truth:
            continue

        prediction = extract_action(record["incident"])

        if not prediction:
            continue

        y_true.append(truth)
        y_pred.append(prediction)

    result = {
        "samples": len(y_true),
        "coverage": (
            len(y_true) / len(records)
            if records else 0
        ),
    }

    if not y_true:
        result.update({
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1": None,
            "false_positive_rate": None,
        })
        return result

    result.update({
        "accuracy": accuracy_score(
            y_true,
            y_pred,
        ),
        "precision": precision_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
        "recall": recall_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
        "f1": f1_score(
            y_true,
            y_pred,
            average="weighted",
            zero_division=0,
        ),
    })

    labels = sorted(set(y_true) | set(y_pred))

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=labels,
    )

    total = cm.sum()
    fprs = []

    for i in range(len(labels)):
        tp = cm[i, i]
        fn = cm[i, :].sum() - tp
        fp = cm[:, i].sum() - tp
        tn = total - tp - fn - fp

        denominator = fp + tn
        if denominator:
            fprs.append(fp / denominator)

    result["false_positive_rate"] = (
        statistics.mean(fprs) if fprs else 0
    )
    result["labels"] = labels
    result["confusion_matrix"] = cm.tolist()

    return result


# ============================================================
# RESPONSE EXECUTION
# ============================================================

def evaluate_execution(
    records: List[Dict[str, Any]],
    execute: bool = False,
) -> Dict[str, Any]:

    success = 0
    failure = 0

    for record in records:
        result = record.get("response_result")

        if not isinstance(result, dict):
            failure += 1
            continue

        status = normalize(result.get("status"))

        if status in (
            "success",
            "simulated_success",
        ):
            success += 1
        else:
            failure += 1

    return {
        "mode": (
            "REAL_EXECUTION"
            if execute
            else "SAFE_SIMULATION"
        ),
        "success": success,
        "failure": failure,
        "success_rate": (
            success / len(records)
            if records else 0
        ),
    }


# ============================================================
# SOC OPERATIONS: QUEUE / MTTD / MTTR
# ============================================================

def evaluate_soc_timing(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    queue_values = []
    mttd_values = []
    mttr_values = []
    processing_values = []
    total_alert_to_response_values = []

    per_alert = []

    missing_alert_timestamp = 0
    missing_received_timestamp = 0
    missing_detection_timestamp = 0
    missing_response_timestamp = 0

    negative_queue = 0
    negative_mttd = 0
    negative_mttr = 0

    for index, record in enumerate(records, start=1):
        alert_dt = parse_timestamp(
            record.get("alert_timestamp")
        )
        received_dt = parse_timestamp(
            record.get("received_timestamp")
        )
        detection_dt = parse_timestamp(
            record.get("detection_time")
        )
        response_dt = parse_timestamp(
            record.get("response_completed_at")
        )

        if alert_dt is None:
            missing_alert_timestamp += 1

        if received_dt is None:
            missing_received_timestamp += 1

        if detection_dt is None:
            missing_detection_timestamp += 1

        if response_dt is None:
            missing_response_timestamp += 1

        queue_ms = None
        mttd_ms = None
        mttr_ms = None
        processing_ms = None
        total_ms = None

        if alert_dt and received_dt:
            queue_ms = (
                received_dt - alert_dt
            ).total_seconds() * 1000.0

            if queue_ms >= 0:
                queue_values.append(queue_ms)
            else:
                negative_queue += 1
                queue_ms = None

        if received_dt and detection_dt:
            mttd_ms = (
                detection_dt - received_dt
            ).total_seconds() * 1000.0

            if mttd_ms >= 0:
                mttd_values.append(mttd_ms)
            else:
                negative_mttd += 1
                mttd_ms = None

        if detection_dt and response_dt:
            processing_ms = (
                response_dt - detection_dt
            ).total_seconds() * 1000.0

            if processing_ms >= 0:
                processing_values.append(processing_ms)
            else:
                processing_ms = None

        if alert_dt and response_dt:
            mttr_ms = (
                response_dt - alert_dt
            ).total_seconds() * 1000.0

            if mttr_ms >= 0:
                mttr_values.append(mttr_ms)
                total_alert_to_response_values.append(mttr_ms)
            else:
                negative_mttr += 1
                mttr_ms = None

        per_alert.append({
            "alert_index": index,
            "alert_timestamp": iso(alert_dt),
            "received_timestamp": iso(received_dt),
            "detection_time": iso(detection_dt),
            "response_completed_at": iso(response_dt),

            "queue_time_ms": queue_ms,
            "queue_time_seconds": (
                queue_ms / 1000.0
                if queue_ms is not None else None
            ),

            "mttd_ms": mttd_ms,
            "mttd_seconds": (
                mttd_ms / 1000.0
                if mttd_ms is not None else None
            ),

            "processing_time_ms": processing_ms,
            "processing_time_seconds": (
                processing_ms / 1000.0
                if processing_ms is not None else None
            ),

            "mttr_ms": mttr_ms,
            "mttr_seconds": (
                mttr_ms / 1000.0
                if mttr_ms is not None else None
            ),

            "pipeline_latency_ms":
                record.get("latency_ms"),
        })

    return {
        "definitions": {
            "queue_time":
                "received_timestamp - alert_timestamp",
            "mttd":
                "detection_time - received_timestamp",
            "processing_time":
                "response_completed_at - detection_time",
            "mttr":
                "response_completed_at - alert_timestamp",
            "end_to_end":
                "response_completed_at - alert_timestamp",
        },

        "queue": {
            "samples": len(queue_values),
            "available": bool(queue_values),
            "mean_ms": (
                statistics.mean(queue_values)
                if queue_values else None
            ),
            "p95_ms": percentile(queue_values, 95),
            "min_ms": (
                min(queue_values)
                if queue_values else None
            ),
            "max_ms": (
                max(queue_values)
                if queue_values else None
            ),
        },

        "mttd": {
            "samples": len(mttd_values),
            "available": bool(mttd_values),
            "mean_ms": (
                statistics.mean(mttd_values)
                if mttd_values else None
            ),
            "mean_seconds": (
                statistics.mean(mttd_values) / 1000.0
                if mttd_values else None
            ),
            "p95_ms": percentile(mttd_values, 95),
            "min_ms": (
                min(mttd_values)
                if mttd_values else None
            ),
            "max_ms": (
                max(mttd_values)
                if mttd_values else None
            ),
        },

        "processing": {
            "samples": len(processing_values),
            "available": bool(processing_values),
            "mean_ms": (
                statistics.mean(processing_values)
                if processing_values else None
            ),
            "p95_ms": percentile(processing_values, 95),
            "min_ms": (
                min(processing_values)
                if processing_values else None
            ),
            "max_ms": (
                max(processing_values)
                if processing_values else None
            ),
        },

        "mttr": {
            "samples": len(mttr_values),
            "available": bool(mttr_values),
            "mean_ms": (
                statistics.mean(mttr_values)
                if mttr_values else None
            ),
            "mean_seconds": (
                statistics.mean(mttr_values) / 1000.0
                if mttr_values else None
            ),
            "p95_ms": percentile(mttr_values, 95),
            "min_ms": (
                min(mttr_values)
                if mttr_values else None
            ),
            "max_ms": (
                max(mttr_values)
                if mttr_values else None
            ),
        },

        "missing_alert_timestamp": missing_alert_timestamp,
        "missing_received_timestamp": missing_received_timestamp,
        "missing_detection_timestamp": missing_detection_timestamp,
        "missing_response_timestamp": missing_response_timestamp,

        "negative_queue": negative_queue,
        "negative_mttd": negative_mttd,
        "negative_mttr": negative_mttr,

        "per_alert": per_alert,
    }


# ============================================================
# BASIC PIPELINE METRICS
# ============================================================

def evaluate_basic_pipeline_metrics(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    risk_scores = []
    ml_scores = []
    rule_scores = []

    campaign_detected = 0
    response_attempted = 0
    response_success = 0

    for record in records:
        incident = record.get("incident")

        if not isinstance(incident, dict):
            continue

        risk = safe_float(
            incident.get("risk_score")
        )
        if risk is not None:
            risk_scores.append(risk)

        ml = safe_float(
            incident.get("ml_risk_score")
        )
        if ml is not None:
            ml_scores.append(ml)

        rule = safe_float(
            incident.get("rule_risk_score")
        )
        if rule is not None:
            rule_scores.append(rule)

        if incident.get("campaign"):
            campaign_detected += 1

        response = record.get("response_result")

        if isinstance(response, dict):
            response_attempted += 1

            status = normalize(
                response.get("status")
            )

            if status in (
                "success",
                "simulated_success",
            ):
                response_success += 1

    return {
        "risk_score": {
            "samples": len(risk_scores),
            "mean": (
                statistics.mean(risk_scores)
                if risk_scores else None
            ),
            "min": (
                min(risk_scores)
                if risk_scores else None
            ),
            "max": (
                max(risk_scores)
                if risk_scores else None
            ),
        },

        "ml_risk_score": {
            "samples": len(ml_scores),
            "mean": (
                statistics.mean(ml_scores)
                if ml_scores else None
            ),
            "min": (
                min(ml_scores)
                if ml_scores else None
            ),
            "max": (
                max(ml_scores)
                if ml_scores else None
            ),
        },

        "rule_risk_score": {
            "samples": len(rule_scores),
            "mean": (
                statistics.mean(rule_scores)
                if rule_scores else None
            ),
            "min": (
                min(rule_scores)
                if rule_scores else None
            ),
            "max": (
                max(rule_scores)
                if rule_scores else None
            ),
        },

        "campaigns_detected": campaign_detected,

        "campaign_rate": (
            campaign_detected / len(records)
            if records else 0
        ),

        "response_attempted": response_attempted,
        "response_success": response_success,

        "response_success_rate": (
            response_success / response_attempted
            if response_attempted else 0
        ),
    }


# ============================================================
# END-TO-END
# ============================================================

def evaluate_e2e(
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:

    success = 0
    failure = 0

    latencies = []

    for record in records:
        case = record["case"]
        incident = record["incident"]

        if not isinstance(incident, dict):
            failure += 1
            continue

        truth_mitre = set(
            expected_mitre(case)
        )

        predicted_mitre = set(
            extract_mitre(incident)
        )

        mitre_ok = (
            bool(truth_mitre)
            and bool(
                truth_mitre & predicted_mitre
            )
        )

        truth_risk = expected_risk(case)

        predicted_risk = safe_float(
            incident.get("ml_risk_score")
        )

        risk_ok = (
            truth_risk is not None
            and predicted_risk is not None
            and abs(
                truth_risk - predicted_risk
            ) <= 10
        )

        truth_action = expected_action(case)

        predicted_action = extract_action(incident)

        response_ok = (
            bool(truth_action)
            and predicted_action == truth_action
        )

        if mitre_ok and risk_ok and response_ok:
            success += 1
        else:
            failure += 1

        latency = safe_float(
            record.get("latency_ms")
        )

        if latency is not None:
            latencies.append(latency)

    return {
        "success": success,
        "failure": failure,
        "e2e_accuracy": (
            success / len(records)
            if records else 0
        ),
        "mean_latency_ms": (
            statistics.mean(latencies)
            if latencies else 0
        ),
        "p95_latency_ms": percentile(
            latencies,
            95,
        ),
    }


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="AgentSOC-X full pipeline evaluator"
    )

    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET,
    )

    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Evaluate first N alerts.",
    )

    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Start evaluation from this alert index.",
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Allow REAL execute_response(). "
            "Do not use unless real response actions "
            "are intentionally required."
        ),
    )

    args = parser.parse_args()

    print()
    print("=" * 70)
    print("========== AgentSOC-X FULL PIPELINE EVALUATION ==========")
    print("=" * 70)

    all_cases = load_dataset(args.dataset)
    total_dataset = len(all_cases)

    start_index = max(0, args.offset)

    cases = all_cases[start_index:]

    if args.limit is not None:
        if args.limit <= 0:
            raise ValueError("--limit must be greater than 0")
        cases = cases[:args.limit]

    print(f"Dataset: {args.dataset}")
    print(f"Total dataset alerts: {total_dataset}")
    print(f"Evaluation alerts: {len(cases)}")
    print(f"Offset: {start_index}")
    print(
        "Execution mode: "
        + (
            "REAL"
            if args.execute
            else "SAFE_SIMULATION"
        )
    )
    print()

    # ========================================================
    # RUN PIPELINE
    # ========================================================

    records = []

    ingestion_success = 0
    ingestion_failure = 0
    pipeline_latencies = []

    evaluation_started = now_ms()

    for index, case in enumerate(
        cases,
        start=1,
    ):
        result = run_pipeline(
            case,
            execute=args.execute,
        )

        pipeline_latencies.append(
            result["latency_ms"]
        )

        records.append({
            "case": case,
            "incident": result["incident"],
            "latency_ms": result["latency_ms"],

            "alert_timestamp":
                result.get("alert_timestamp"),

            "received_timestamp":
                result.get("received_timestamp"),

            "pipeline_started_at":
                result.get("pipeline_started_at"),

            "detection_time":
                result.get("detection_time"),

            "response_completed_at":
                result.get("response_completed_at"),

            "queue_time_ms":
                result.get("queue_time_ms"),

            "ingestion_to_detection_ms":
                result.get(
                    "ingestion_to_detection_ms"
                ),

            "processing_time_ms":
                result.get("processing_time_ms"),

            "total_alert_to_response_ms":
                result.get(
                    "total_alert_to_response_ms"
                ),

            "response_result":
                result.get("response_result"),

            "error":
                result.get("error"),
        })

        if result["success"]:
            ingestion_success += 1
        else:
            ingestion_failure += 1

        print(
            f"[PIPELINE] "
            f"{index}/{len(cases)}"
        )

    evaluation_time_ms = (
        now_ms() - evaluation_started
    )

    # ========================================================
    # METRICS
    # ========================================================

    basic = evaluate_basic_pipeline_metrics(records)
    classification = evaluate_classification(records)
    mitre = evaluate_mitre(records)
    threat = evaluate_threat_intelligence(records)
    risk = evaluate_risk(records)
    response = evaluate_response(records)
    execution = evaluate_execution(
        records,
        execute=args.execute,
    )
    soc_timing = evaluate_soc_timing(records)
    e2e = evaluate_e2e(records)

    # ========================================================
    # CONSOLE REPORT
    # ========================================================

    print()
    print("[PIPELINE SUMMARY]")
    print(f"Success: {ingestion_success}")
    print(f"Failure: {ingestion_failure}")
    print(
        f"Success rate: "
        f"{(
            ingestion_success / len(records)
            if records else 0
        ):.4f}"
    )
    print(
        f"Mean latency: "
        f"{(
            statistics.mean(pipeline_latencies)
            if pipeline_latencies else 0
        ): .3f} ms"
    )
    print(
        f"P95 latency: "
        f"{percentile(pipeline_latencies, 95):.3f} ms"
    )
    print(
        f"Total evaluation time: "
        f"{evaluation_time_ms / 1000:.3f} sec"
    )

    print()
    print("[INCIDENT CLASSIFICATION]")
    if classification.get("status"):
        print(classification["status"])
    else:
        print(
            f"Samples: {classification['samples']}"
        )
        print(
            f"Accuracy: {classification['accuracy']:.4f}"
        )
        print(
            f"Precision: {classification['precision']:.4f}"
        )
        print(
            f"Recall: {classification['recall']:.4f}"
        )
        print(
            f"F1: {classification['f1']:.4f}"
        )

    print()
    print("[MITRE ATT&CK]")
    print(f"Samples: {mitre['samples']}")
    print(f"Coverage: {mitre['coverage']:.4f}")
    print(f"Recall@1: {mitre['recall_at_1']:.4f}")
    print(f"Recall@3: {mitre['recall_at_3']:.4f}")
    print(f"Recall@5: {mitre['recall_at_5']:.4f}")
    print(f"MRR: {mitre['mrr']:.4f}")

    print()
    print("[THREAT INTELLIGENCE]")
    print(f"VT success: {threat['vt_success']:.4f}")
    print(
        f"VT successful: "
        f"{threat['vt_success_count']}"
    )
    print(
        f"AbuseIPDB success: "
        f"{threat['abuseipdb_success']:.4f}"
    )
    print(
        f"AbuseIPDB successful: "
        f"{threat['abuseipdb_success_count']}"
    )

    print()
    print("[RISK / ML]")
    print(f"ML samples: {risk['samples']}")
    print(f"ML coverage: {risk['coverage']:.4f}")

    if risk["mae"] is not None:
        print(f"ML MAE: {risk['mae']:.4f}")
        print(f"ML RMSE: {risk['rmse']:.4f}")
    else:
        print("ML MAE: NOT AVAILABLE")
        print("ML RMSE: NOT AVAILABLE")

    if risk["ml_mean"] is not None:
        print(
            f"Average ML Risk Score: "
            f"{risk['ml_mean']:.2f}"
        )
        print(
            f"ML Risk Min: "
            f"{risk['ml_min']:.2f}"
        )
        print(
            f"ML Risk Max: "
            f"{risk['ml_max']:.2f}"
        )

    if risk["rule_mean"] is not None:
        print(
            f"Average Rule Risk Score: "
            f"{risk['rule_mean']:.2f}"
        )

    if risk["final_mean"] is not None:
        print(
            f"Average Final Risk Score: "
            f"{risk['final_mean']:.2f}"
        )

    print()
    print("[ATTACK CAMPAIGN]")
    print(
        f"Campaigns detected: "
        f"{basic['campaigns_detected']}"
    )
    print(
        f"Campaign rate: "
        f"{basic['campaign_rate']:.4f}"
    )

    print()
    print("[RESPONSE DECISION]")
    print(f"Samples: {response['samples']}")
    print(f"Coverage: {response['coverage']:.4f}")

    if response["accuracy"] is not None:
        print(
            f"Accuracy: "
            f"{response['accuracy']:.4f}"
        )
        print(
            f"Precision: "
            f"{response['precision']:.4f}"
        )
        print(
            f"Recall: "
            f"{response['recall']:.4f}"
        )
        print(
            f"F1: "
            f"{response['f1']:.4f}"
        )
        print(
            f"False Positive Rate: "
            f"{response['false_positive_rate']:.4f}"
        )
    else:
        print("Response decision metrics: NOT AVAILABLE")

    print()
    print("[RESPONSE EXECUTION]")
    print(f"Mode: {execution['mode']}")
    print(f"Success: {execution['success']}")
    print(f"Failure: {execution['failure']}")
    print(
        f"Success rate: "
        f"{execution['success_rate']:.4f}"
    )

    print()
    print("[SOC OPERATIONS — QUEUE / MTTD / MTTR]")

    q = soc_timing["queue"]
    mttd = soc_timing["mttd"]
    proc = soc_timing["processing"]
    mttr = soc_timing["mttr"]

    print(f"Queue samples: {q['samples']}")
    if q["mean_ms"] is not None:
        print(
            f"Average queue time: "
            f"{q['mean_ms']:.3f} ms"
        )
        print(
            f"Queue P95: "
            f"{q['p95_ms']:.3f} ms"
        )
    else:
        print("Average queue time: NOT AVAILABLE")

    print(f"MTTD samples: {mttd['samples']}")
    if mttd["mean_ms"] is not None:
        print(
            f"MTTD: "
            f"{mttd['mean_ms']:.3f} ms "
            f"({mttd['mean_seconds']:.3f} sec)"
        )
        print(
            f"MTTD P95: "
            f"{mttd['p95_ms']:.3f} ms"
        )
    else:
        print("MTTD: NOT AVAILABLE")

    print(
        f"Processing samples: "
        f"{proc['samples']}"
    )
    if proc["mean_ms"] is not None:
        print(
            f"Average processing time: "
            f"{proc['mean_ms']:.3f} ms"
        )
        print(
            f"Processing P95: "
            f"{proc['p95_ms']:.3f} ms"
        )
    else:
        print("Average processing time: NOT AVAILABLE")

    print(f"MTTR samples: {mttr['samples']}")
    if mttr["mean_ms"] is not None:
        print(
            f"MTTR: "
            f"{mttr['mean_ms']:.3f} ms "
            f"({mttr['mean_seconds']:.3f} sec)"
        )
        print(
            f"MTTR P95: "
            f"{mttr['p95_ms']:.3f} ms"
        )
    else:
        print("MTTR: NOT AVAILABLE")

    print(
        "Missing alert timestamps: "
        f"{soc_timing['missing_alert_timestamp']}"
    )
    print(
        "Missing received timestamps: "
        f"{soc_timing['missing_received_timestamp']}"
    )
    print(
        "Missing detection timestamps: "
        f"{soc_timing['missing_detection_timestamp']}"
    )
    print(
        "Missing response timestamps: "
        f"{soc_timing['missing_response_timestamp']}"
    )

    print()
    print("[END-TO-END]")
    print(f"Success: {e2e['success']}")
    print(f"Failure: {e2e['failure']}")
    print(
        f"E2E Accuracy: "
        f"{e2e['e2e_accuracy']:.4f}"
    )
    print(
        f"Mean latency: "
        f"{e2e['mean_latency_ms']:.3f} ms"
    )
    print(
        f"P95 latency: "
        f"{e2e['p95_latency_ms']:.3f} ms"
    )

    print()
    print("=" * 70)

    # ========================================================
    # SAVE RESULTS
    # ========================================================

    results = {
        "metadata": {
            "project": "AgentSOC-X",
            "dataset": args.dataset,
            "total_dataset_alerts": total_dataset,
            "evaluated_alerts": len(cases),
            "offset": start_index,
            "limit": args.limit,
            "evaluation": "real_pipeline",
            "execution": (
                "real"
                if args.execute
                else "safe_simulation"
            ),
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ",
                time.gmtime(),
            ),
        },

        "pipeline": {
            "success": ingestion_success,
            "failure": ingestion_failure,
            "success_rate": (
                ingestion_success / len(records)
                if records else 0
            ),
            "mean_latency_ms": (
                statistics.mean(pipeline_latencies)
                if pipeline_latencies else 0
            ),
            "p95_latency_ms": percentile(
                pipeline_latencies,
                95,
            ),
            "total_evaluation_time_ms":
                evaluation_time_ms,
        },

        "basic_metrics": basic,
        "incident_classification": classification,
        "mitre_attack": mitre,
        "threat_intelligence": threat,
        "risk": risk,
        "response": response,
        "execution": execution,
        "soc_timing": soc_timing,
        "end_to_end": e2e,
        "per_alert_records": records,
    }

    with open(
        args.output,
        "w",
        encoding="utf-8",
    ) as f:
        json.dump(
            results,
            f,
            indent=2,
            default=str,
        )

    print(
        f"Results saved to: {args.output}"
    )


if __name__ == "__main__":
    main()

