#!/usr/bin/env python3

import argparse
import json
import math
import statistics
import time
from datetime import datetime, timezone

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


# ============================================================
# CONFIG
# ============================================================

DEFAULT_DATASET = "evaluation_dataset.json"
DEFAULT_OUTPUT = "evaluation_results.json"


# ============================================================
# UTILITIES
# ============================================================

def now_ms():
    return time.perf_counter() * 1000.0


def utc_now():
    return datetime.now(timezone.utc)


def percentile(values, p):
    if not values:
        return 0.0

    values = sorted(values)

    if len(values) == 1:
        return values[0]

    k = (len(values) - 1) * p / 100.0

    f = math.floor(k)
    c = math.ceil(k)

    if f == c:
        return values[int(k)]

    return values[f] + (
        values[c] - values[f]
    ) * (k - f)


def normalize(value):
    if value is None:
        return ""

    return str(value).strip().lower()


def normalize_action(value):
    if isinstance(value, dict):
        value = (
            value.get("action")
            or value.get("decision")
            or value.get("response")
        )

    return normalize(value)


def normalize_technique(value):
    if isinstance(value, dict):
        value = (
            value.get("id")
            or value.get("technique_id")
            or value.get("external_id")
        )

    if value is None:
        return ""

    return str(value).strip().upper()


def safe_float(value):
    try:
        if value is None:
            return None

        return float(value)

    except Exception:
        return None


# ============================================================
# TIMESTAMP UTILITIES
# ============================================================

def parse_timestamp(value):
    """
    Convert common timestamp formats to UTC datetime.

    Supported:
        2026-08-08T10:00:00
        2026-08-08T10:00:00Z
        2026-08-08 10:00:00
        Unix seconds
        Unix milliseconds
    """

    if value is None:
        return None

    if isinstance(value, (int, float)):
        try:
            if value > 10_000_000_000:
                return datetime.fromtimestamp(
                    value / 1000,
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
        normalized = value.replace(
            "Z",
            "+00:00"
        )

        dt = datetime.fromisoformat(
            normalized
        )

        if dt.tzinfo is None:
            dt = dt.replace(
                tzinfo=timezone.utc
            )

        return dt.astimezone(
            timezone.utc
        )

    except Exception:
        pass

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d",
    ]

    for fmt in formats:
        try:
            return datetime.strptime(
                value,
                fmt
            ).replace(
                tzinfo=timezone.utc
            )

        except Exception:
            continue

    return None


def timestamp_from_case(case, keys):
    """
    Search timestamp fields in:

        ground_truth
        alert
        case
    """

    gt = get_ground_truth(case)
    alert = get_alert(case)

    sources = [
        gt,
        alert,
        case,
    ]

    for source in sources:
        if not isinstance(source, dict):
            continue

        for key in keys:
            if key in source:
                dt = parse_timestamp(
                    source.get(key)
                )

                if dt is not None:
                    return dt

    return None


# ============================================================
# DATASET
# ============================================================

def load_dataset(path):

    with open(
        path,
        "r",
        encoding="utf-8"
    ) as f:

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
            "evaluation_dataset.json must contain "
            "a list or cases/alerts/data."
        )

    return data


def get_alert(case):

    if isinstance(
        case.get("alert"),
        dict
    ):
        return case["alert"]

    return case


def get_ground_truth(case):

    gt = case.get(
        "ground_truth",
        {}
    )

    if not isinstance(gt, dict):
        gt = {}

    return gt


# ============================================================
# GROUND TRUTH
# ============================================================

def expected_mitre(case):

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


def expected_risk(case):

    gt = get_ground_truth(case)

    if "risk_score" in gt:
        return safe_float(
            gt.get("risk_score")
        )

    return safe_float(
        case.get("expected_risk")
    )


def expected_action(case):

    gt = get_ground_truth(case)

    value = (
        gt.get("expected_action")
        or gt.get("action")
        or case.get("expected_action")
    )

    return normalize_action(value)


def expected_class(case):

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

def safe_execute_response(incident):

    decision = incident.get(
        "decision",
        {}
    )

    if not isinstance(decision, dict):
        decision = {}

    action = decision.get(
        "action",
        "log_only"
    )

    target = (
        incident.get("source_ip")
        or incident.get("username")
    )

    return {
        "incident_id":
            incident.get("incident_id"),

        "action":
            action,

        "target":
            target,

        "risk_score":
            incident.get(
                "risk_score",
                0
            ),

        "priority":
            decision.get(
                "priority",
                "unknown"
            ),

        "mode":
            "EVALUATION_SAFE",

        "status":
            "SIMULATED_SUCCESS",

        "error":
            None,
    }


# ============================================================
# REAL PIPELINE
# ============================================================

def run_pipeline(case, execute=False):

    alert = get_alert(case)

    original_executor = (
        incident_module.execute_response
    )

    if not execute:
        incident_module.execute_response = (
            safe_execute_response
        )

    pipeline_started_at = utc_now()

    start_perf = now_ms()

    incident = None
    response_result = None

    detection_time = None
    response_completed_at = None

    try:

        # ====================================================
        # REAL AGENTSOC-X PIPELINE
        # ====================================================

        incident = (
            incident_module.build_incident(
                alert
            )
        )

        # ====================================================
        # DETECTION COMPLETE
        # ====================================================

        detection_time = utc_now()

        # ====================================================
        # RESPONSE EXECUTION
        # ====================================================

        if isinstance(
            incident,
            dict
        ):

            try:

                response_result = (
                    incident_module
                    .execute_response(
                        incident
                    )
                )

            except Exception as response_error:

                response_result = {
                    "status":
                        "ERROR",

                    "error":
                        str(response_error),
                }

        # ====================================================
        # RESPONSE COMPLETE
        # ====================================================

        response_completed_at = utc_now()

        latency = (
            now_ms() - start_perf
        )

        return {

            "success":
                True,

            "incident":
                incident,

            "latency_ms":
                latency,

            "pipeline_started_at":
                pipeline_started_at.isoformat(),

            "detection_time":
                detection_time.isoformat(),

            "response_completed_at":
                response_completed_at.isoformat(),

            "response_result":
                response_result,

            "execution":
                (
                    "REAL"
                    if execute
                    else "SAFE_SIMULATION"
                ),

            "error":
                None,
        }

    except Exception as e:

        latency = (
            now_ms() - start_perf
        )

        return {

            "success":
                False,

            "incident":
                None,

            "latency_ms":
                latency,

            "pipeline_started_at":
                pipeline_started_at.isoformat(),

            "detection_time":
                (
                    detection_time.isoformat()
                    if detection_time
                    else None
                ),

            "response_completed_at":
                (
                    response_completed_at.isoformat()
                    if response_completed_at
                    else None
                ),

            "response_result":
                response_result,

            "execution":
                (
                    "REAL"
                    if execute
                    else "SAFE_SIMULATION"
                ),

            "error":
                str(e),
        }

    finally:

        incident_module.execute_response = (
            original_executor
        )


# ============================================================
# MITRE EXTRACTION
# ============================================================

def extract_mitre(incident):

    if not isinstance(
        incident,
        dict
    ):
        return []

    value = incident.get(
        "mitre",
        []
    )

    if value is None:
        return []

    if isinstance(
        value,
        str
    ):

        return [
            normalize_technique(value)
        ]

    if isinstance(
        value,
        dict
    ):

        value = (
            value.get("techniques")
            or value.get("results")
            or value.get("matches")
            or value.get("mitre")
            or []
        )

    if not isinstance(
        value,
        list
    ):
        return []

    results = []

    for item in value:

        tid = normalize_technique(
            item
        )

        if tid:
            results.append(tid)

    return results


# ============================================================
# ACTION EXTRACTION
# ============================================================

def extract_action(incident):

    if not isinstance(
        incident,
        dict
    ):
        return ""

    decision = incident.get(
        "decision",
        {}
    )

    if isinstance(
        decision,
        dict
    ):

        return normalize_action(
            decision.get(
                "action"
            )
        )

    return normalize_action(
        decision
    )


# ============================================================
# MITRE METRICS
# ============================================================

def evaluate_mitre(records):

    recall_counts = {
        1: 0,
        3: 0,
        5: 0,
    }

    reciprocal_ranks = []

    samples = 0
    missing_predictions = 0

    for record in records:

        case = record["case"]
        incident = record["incident"]

        truth = expected_mitre(
            case
        )

        if not truth:
            continue

        samples += 1

        prediction = extract_mitre(
            incident
        )

        if not prediction:

            missing_predictions += 1

            reciprocal_ranks.append(
                0.0
            )

            continue

        truth_set = set(truth)

        for k in [1, 3, 5]:

            if any(
                technique in truth_set
                for technique in prediction[:k]
            ):
                recall_counts[k] += 1

        rank = None

        for index, technique in enumerate(
            prediction,
            start=1
        ):

            if technique in truth_set:

                rank = index
                break

        if rank is None:

            reciprocal_ranks.append(
                0.0
            )

        else:

            reciprocal_ranks.append(
                1.0 / rank
            )

    return {

        "samples":
            samples,

        "missing_predictions":
            missing_predictions,

        "coverage":
            (
                (samples - missing_predictions)
                / samples
                if samples
                else 0
            ),

        "recall_at_1":
            (
                recall_counts[1]
                / samples
                if samples
                else 0
            ),

        "recall_at_3":
            (
                recall_counts[3]
                / samples
                if samples
                else 0
            ),

        "recall_at_5":
            (
                recall_counts[5]
                / samples
                if samples
                else 0
            ),

        "mrr":
            (
                statistics.mean(
                    reciprocal_ranks
                )
                if reciprocal_ranks
                else 0
            ),
    }


# ============================================================
# RISK METRICS
# ============================================================

def evaluate_risk(records):

    y_true = []
    y_pred = []

    for record in records:

        truth = expected_risk(
            record["case"]
        )

        incident = record["incident"]

        if truth is None:
            continue

        if not isinstance(
            incident,
            dict
        ):
            continue

        prediction = safe_float(
            incident.get(
                "ml_risk_score"
            )
        )

        if prediction is None:
            continue

        y_true.append(truth)
        y_pred.append(prediction)

    result = {

        "samples":
            len(y_true),

        "coverage":
            (
                len(y_true)
                / len(records)
                if records
                else 0
            ),
    }

    if y_true:

        result["mae"] = (
            mean_absolute_error(
                y_true,
                y_pred
            )
        )

        result["rmse"] = math.sqrt(
            mean_squared_error(
                y_true,
                y_pred
            )
        )

    else:

        result["mae"] = None
        result["rmse"] = None

    return result


# ============================================================
# RESPONSE METRICS
# ============================================================

def evaluate_response(records):

    y_true = []
    y_pred = []

    for record in records:

        truth = expected_action(
            record["case"]
        )

        if not truth:
            continue

        prediction = extract_action(
            record["incident"]
        )

        if not prediction:
            continue

        y_true.append(truth)
        y_pred.append(prediction)

    result = {

        "samples":
            len(y_true),

        "coverage":
            (
                len(y_true)
                / len(records)
                if records
                else 0
            ),
    }

    if not y_true:

        result.update({

            "accuracy":
                None,

            "precision":
                None,

            "recall":
                None,

            "f1":
                None,

            "false_positive_rate":
                None,
        })

        return result

    result.update({

        "accuracy":
            accuracy_score(
                y_true,
                y_pred
            ),

        "precision":
            precision_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),

        "recall":
            recall_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),

        "f1":
            f1_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),
    })

    labels = sorted(
        set(y_true)
        |
        set(y_pred)
    )

    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=labels
    )

    total = cm.sum()

    fprs = []

    for i in range(
        len(labels)
    ):

        tp = cm[i, i]

        fn = (
            cm[i, :].sum()
            - tp
        )

        fp = (
            cm[:, i].sum()
            - tp
        )

        tn = (
            total
            - tp
            - fn
            - fp
        )

        denominator = fp + tn

        if denominator:
            fprs.append(
                fp / denominator
            )

    result[
        "false_positive_rate"
    ] = (
        statistics.mean(fprs)
        if fprs
        else 0
    )

    result["labels"] = labels

    result["confusion_matrix"] = cm.tolist()

    return result


# ============================================================
# THREAT INTELLIGENCE
# ============================================================

def evaluate_threat_intelligence(records):

    total = 0
    vt_success = 0
    abuse_success = 0

    for record in records:

        incident = record["incident"]

        if not isinstance(
            incident,
            dict
        ):
            continue

        threat = incident.get(
            "threat_intelligence",
            {}
        )

        if not isinstance(
            threat,
            dict
        ):
            continue

        total += 1

        vt = threat.get(
            "virustotal",
            {}
        )

        abuse = threat.get(
            "abuseipdb",
            {}
        )

        if (
            isinstance(vt, dict)
            and vt
        ):
            vt_success += 1

        if (
            isinstance(abuse, dict)
            and abuse
        ):
            abuse_success += 1

    return {

        "samples":
            total,

        "vt_success":
            (
                vt_success / total
                if total
                else 0
            ),

        "vt_success_count":
            vt_success,

        "abuseipdb_success":
            (
                abuse_success / total
                if total
                else 0
            ),

        "abuseipdb_success_count":
            abuse_success,
    }


# ============================================================
# INCIDENT CLASSIFICATION
# ============================================================

def evaluate_classification(records):

    y_true = []
    y_pred = []

    for record in records:

        truth = expected_class(
            record["case"]
        )

        if not truth:
            continue

        incident = record["incident"]

        if not isinstance(
            incident,
            dict
        ):
            continue

        prediction = normalize(
            incident.get(
                "incident_class"
            )
        )

        if not prediction:
            continue

        y_true.append(truth)
        y_pred.append(prediction)

    if not y_true:

        return {

            "samples":
                0,

            "coverage":
                0,

            "status":
                "NOT_AVAILABLE: "
                "build_incident() does not "
                "currently produce incident_class."
        }

    return {

        "samples":
            len(y_true),

        "coverage":
            len(y_true)
            / len(records),

        "accuracy":
            accuracy_score(
                y_true,
                y_pred
            ),

        "precision":
            precision_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),

        "recall":
            recall_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),

        "f1":
            f1_score(
                y_true,
                y_pred,
                average="weighted",
                zero_division=0
            ),
    }


# ============================================================
# EXECUTION EVALUATION
# ============================================================

def evaluate_execution(
    records,
    execute=False
):

    success = 0
    failure = 0

    for record in records:

        result = record.get(
            "response_result"
        )

        if not isinstance(
            result,
            dict
        ):

            failure += 1
            continue

        status = normalize(
            result.get(
                "status"
            )
        )

        if status in (
            "success",
            "simulated_success"
        ):

            success += 1

        else:

            failure += 1

    return {

        "mode":
            (
                "REAL_EXECUTION"
                if execute
                else "SAFE_SIMULATION"
            ),

        "success":
            success,

        "failure":
            failure,

        "success_rate":
            (
                success
                / len(records)
                if records
                else 0
            ),
    }


# ============================================================
# MTTD + MTTR
# ============================================================

def evaluate_mttd_mttr(records):

    mttd_values = []
    mttr_values = []

    per_alert = []

    missing_alert_timestamp = 0
    missing_detection_timestamp = 0
    missing_response_timestamp = 0

    negative_mttd = 0
    negative_mttr = 0

    for index, record in enumerate(
        records,
        start=1
    ):

        case = record.get(
            "case",
            {}
        )

        alert_time = timestamp_from_case(
            case,
            [
                "alert_timestamp",
                "alert_time",
                "event_timestamp",
                "event_time",
                "timestamp",
                "created_at",
                "created",
                "detected_at",
                "@timestamp",
            ]
        )

        detection_dt = parse_timestamp(
            record.get(
                "detection_time"
            )
        )

        response_dt = parse_timestamp(
            record.get(
                "response_completed_at"
            )
        )

        if alert_time is None:
            missing_alert_timestamp += 1

        if detection_dt is None:
            missing_detection_timestamp += 1

        if response_dt is None:
            missing_response_timestamp += 1

        mttd_ms = None
        mttr_ms = None

        # ====================================================
        # MTTD
        # ====================================================

        if (
            alert_time is not None
            and detection_dt is not None
        ):

            delta = (
                detection_dt
                - alert_time
            ).total_seconds() * 1000

            if delta >= 0:

                mttd_ms = delta
                mttd_values.append(delta)

            else:

                negative_mttd += 1

        # ====================================================
        # MTTR
        # ====================================================

        if (
            alert_time is not None
            and response_dt is not None
        ):

            delta = (
                response_dt
                - alert_time
            ).total_seconds() * 1000

            if delta >= 0:

                mttr_ms = delta
                mttr_values.append(delta)

            else:

                negative_mttr += 1

        per_alert.append({

            "alert_index":
                index,

            "alert_timestamp":
                (
                    alert_time.isoformat()
                    if alert_time
                    else None
                ),

            "detection_time":
                (
                    detection_dt.isoformat()
                    if detection_dt
                    else None
                ),

            "response_completed_at":
                (
                    response_dt.isoformat()
                    if response_dt
                    else None
                ),

            "mttd_ms":
                mttd_ms,

            "mttd_seconds":
                (
                    mttd_ms / 1000
                    if mttd_ms is not None
                    else None
                ),

            "mttr_ms":
                mttr_ms,

            "mttr_seconds":
                (
                    mttr_ms / 1000
                    if mttr_ms is not None
                    else None
                ),

            "pipeline_latency_ms":
                record.get(
                    "latency_ms"
                ),
        })

    return {

        "definition":
            {
                "mttd":
                    "detection_time - alert_timestamp",

                "mttr":
                    "response_completed_at - alert_timestamp",
            },

        "mttd_samples":
            len(mttd_values),

        "mttr_samples":
            len(mttr_values),

        "missing_alert_timestamp":
            missing_alert_timestamp,

        "missing_detection_timestamp":
            missing_detection_timestamp,

        "missing_response_timestamp":
            missing_response_timestamp,

        "negative_mttd":
            negative_mttd,

        "negative_mttr":
            negative_mttr,

        "mttd_available":
            bool(mttd_values),

        "mttr_available":
            bool(mttr_values),

        "mttd_ms":
            (
                statistics.mean(
                    mttd_values
                )
                if mttd_values
                else None
            ),

        "mttr_ms":
            (
                statistics.mean(
                    mttr_values
                )
                if mttr_values
                else None
            ),

        "mttd_seconds":
            (
                statistics.mean(
                    mttd_values
                ) / 1000
                if mttd_values
                else None
            ),

        "mttr_seconds":
            (
                statistics.mean(
                    mttr_values
                ) / 1000
                if mttr_values
                else None
            ),

        "mttd_p95_ms":
            percentile(
                mttd_values,
                95
            ),

        "mttr_p95_ms":
            percentile(
                mttr_values,
                95
            ),

        "mttd_min_ms":
            min(mttd_values)
            if mttd_values
            else None,

        "mttd_max_ms":
            max(mttd_values)
            if mttd_values
            else None,

        "mttr_min_ms":
            min(mttr_values)
            if mttr_values
            else None,

        "mttr_max_ms":
            max(mttr_values)
            if mttr_values
            else None,

        "per_alert":
            per_alert,
    }


# ============================================================
# END-TO-END
# ============================================================

def evaluate_e2e(records):

    success = 0
    failure = 0

    latencies = []

    for record in records:

        case = record["case"]
        incident = record["incident"]

        if not isinstance(
            incident,
            dict
        ):

            failure += 1
            continue

        # ====================================================
        # MITRE
        # ====================================================

        truth_mitre = set(
            expected_mitre(
                case
            )
        )

        predicted_mitre = set(
            extract_mitre(
                incident
            )
        )

        mitre_ok = (
            bool(truth_mitre)
            and bool(
                truth_mitre
                &
                predicted_mitre
            )
        )

        # ====================================================
        # RISK
        # ====================================================

        truth_risk = expected_risk(
            case
        )

        predicted_risk = safe_float(
            incident.get(
                "ml_risk_score"
            )
        )

        risk_ok = (
            truth_risk is not None
            and predicted_risk is not None
            and abs(
                truth_risk
                -
                predicted_risk
            ) <= 10
        )

        # ====================================================
        # RESPONSE
        # ====================================================

        truth_action = expected_action(
            case
        )

        predicted_action = extract_action(
            incident
        )

        response_ok = (
            bool(truth_action)
            and predicted_action
            ==
            truth_action
        )

        # ====================================================
        # E2E
        # ====================================================

        if (
            mitre_ok
            and risk_ok
            and response_ok
        ):

            success += 1

        else:

            failure += 1

        latencies.append(
            record.get(
                "latency_ms",
                0
            )
        )

    return {

        "success":
            success,

        "failure":
            failure,

        "e2e_accuracy":
            (
                success
                / len(records)
                if records
                else 0
            ),

        "mean_latency_ms":
            (
                statistics.mean(
                    latencies
                )
                if latencies
                else 0
            ),

        "p95_latency_ms":
            percentile(
                latencies,
                95
            ),
    }


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=
        "AgentSOC-X real full-pipeline evaluator"
    )

    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET
    )

    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT
    )

    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help=
        "Evaluate only first N alerts. "
        "Example: --limit 15"
    )

    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help=
        "Start evaluation from this alert index."
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help=
        "Allow REAL execute_response(). "
        "WARNING: this can perform firewall actions."
    )

    args = parser.parse_args()

    print()
    print("=" * 70)
    print(
        "========== AgentSOC-X FULL PIPELINE EVALUATION =========="
    )
    print("=" * 70)

    # ========================================================
    # LOAD DATASET
    # ========================================================

    all_cases = load_dataset(
        args.dataset
    )

    total_dataset = len(
        all_cases
    )

    start_index = max(
        0,
        args.offset
    )

    cases = all_cases[
        start_index:
    ]

    if args.limit is not None:

        if args.limit <= 0:

            raise ValueError(
                "--limit must be greater than 0"
            )

        cases = cases[
            :args.limit
        ]

    print(
        f"Dataset: {args.dataset}"
    )

    print(
        f"Total dataset alerts: "
        f"{total_dataset}"
    )

    print(
        f"Evaluation alerts: "
        f"{len(cases)}"
    )

    print(
        f"Offset: {start_index}"
    )

    print(
        f"Execution mode: "
        f"{'REAL' if args.execute else 'SAFE_SIMULATION'}"
    )

    print()

    # ========================================================
    # RUN REAL AGENTSOC-X PIPELINE
    # ========================================================

    records = []

    ingestion_success = 0
    ingestion_failure = 0

    pipeline_latencies = []

    for index, case in enumerate(
        cases,
        start=1
    ):

        result = run_pipeline(
            case,
            execute=args.execute
        )

        pipeline_latencies.append(
            result["latency_ms"]
        )

        records.append({

            "case":
                case,

            "incident":
                result["incident"],

            "latency_ms":
                result["latency_ms"],

            "pipeline_started_at":
                result.get(
                    "pipeline_started_at"
                ),

            "detection_time":
                result.get(
                    "detection_time"
                ),

            "response_completed_at":
                result.get(
                    "response_completed_at"
                ),

            "response_result":
                result.get(
                    "response_result"
                ),

            "error":
                result.get(
                    "error"
                ),
        })

        if result["success"]:
            ingestion_success += 1
        else:
            ingestion_failure += 1

        if (
            index <= 5
            or index % 5 == 0
            or index == len(cases)
        ):

            print(
                f"[PIPELINE] "
                f"{index}/{len(cases)}"
            )

    # ========================================================
    # INGESTION
    # ========================================================

    print()
    print(
        "[INGESTION / INCIDENT BUILDER]"
    )

    print(
        f"Success: "
        f"{ingestion_success}"
    )

    print(
        f"Failure: "
        f"{ingestion_failure}"
    )

    print(
        f"Latency: "
        f"{statistics.mean(pipeline_latencies):.3f} ms"
        if pipeline_latencies
        else
        "Latency: 0.000 ms"
    )

    print(
        f"P95 latency: "
        f"{percentile(pipeline_latencies, 95):.3f} ms"
    )

    # ========================================================
    # CLASSIFICATION
    # ========================================================

    classification = evaluate_classification(
        records
    )

    print()
    print(
        "[INCIDENT CLASSIFICATION]"
    )

    if classification.get("status"):

        print(
            classification["status"]
        )

    else:

        print(
            f"Samples: "
            f"{classification['samples']}"
        )

        print(
            f"Accuracy: "
            f"{classification['accuracy']:.4f}"
        )

        print(
            f"Precision: "
            f"{classification['precision']:.4f}"
        )

        print(
            f"Recall: "
            f"{classification['recall']:.4f}"
        )

        print(
            f"F1: "
            f"{classification['f1']:.4f}"
        )

    # ========================================================
    # MITRE
    # ========================================================

    mitre = evaluate_mitre(
        records
    )

    print()
    print(
        "[MITRE ATT&CK]"
    )

    print(
        f"Samples: "
        f"{mitre['samples']}"
    )

    print(
        f"Coverage: "
        f"{mitre['coverage']:.4f}"
    )

    print(
        f"Recall@1: "
        f"{mitre['recall_at_1']:.4f}"
    )

    print(
        f"Recall@3: "
        f"{mitre['recall_at_3']:.4f}"
    )

    print(
        f"Recall@5: "
        f"{mitre['recall_at_5']:.4f}"
    )

    print(
        f"MRR: "
        f"{mitre['mrr']:.4f}"
    )

    # ========================================================
    # THREAT INTELLIGENCE
    # ========================================================

    threat = evaluate_threat_intelligence(
        records
    )

    print()
    print(
        "[THREAT INTELLIGENCE]"
    )

    print(
        f"VT success: "
        f"{threat['vt_success']:.4f}"
    )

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

    # ========================================================
    # RISK
    # ========================================================

    risk = evaluate_risk(
        records
    )

    print()
    print(
        "[RISK]"
    )

    print(
        f"Samples: "
        f"{risk['samples']}"
    )

    print(
        f"Coverage: "
        f"{risk['coverage']:.4f}"
    )

    if risk["mae"] is not None:

        print(
            f"MAE: "
            f"{risk['mae']:.4f}"
        )

        print(
            f"RMSE: "
            f"{risk['rmse']:.4f}"
        )

    else:

        print(
            "MAE: NOT AVAILABLE"
        )

        print(
            "RMSE: NOT AVAILABLE"
        )

    # ========================================================
    # RESPONSE
    # ========================================================

    response = evaluate_response(
        records
    )

    print()
    print(
        "[RESPONSE]"
    )

    print(
        f"Samples: "
        f"{response['samples']}"
    )

    print(
        f"Coverage: "
        f"{response['coverage']:.4f}"
    )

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

        print(
            "Response metrics: NOT AVAILABLE"
        )

    # ========================================================
    # EXECUTION
    # ========================================================

    execution = evaluate_execution(
        records,
        execute=args.execute
    )

    print()
    print(
        "[EXECUTION]"
    )

    print(
        f"Mode: "
        f"{execution['mode']}"
    )

    print(
        f"Success: "
        f"{execution['success']}"
    )

    print(
        f"Failure: "
        f"{execution['failure']}"
    )

    print(
        f"Success rate: "
        f"{execution['success_rate']:.4f}"
    )

    # ========================================================
    # MTTD / MTTR
    # ========================================================

    mttd_mttr = evaluate_mttd_mttr(
        records
    )

    print()
    print(
        "[SOC OPERATIONS — MTTD / MTTR]"
    )

    print(
        f"MTTD samples: "
        f"{mttd_mttr['mttd_samples']}"
    )

    print(
        f"MTTR samples: "
        f"{mttd_mttr['mttr_samples']}"
    )

    print(
        f"Missing alert timestamps: "
        f"{mttd_mttr['missing_alert_timestamp']}"
    )

    if mttd_mttr["mttd_ms"] is not None:

        print(
            f"MTTD: "
            f"{mttd_mttr['mttd_ms']:.3f} ms "
            f"({mttd_mttr['mttd_seconds']:.3f} sec)"
        )

        print(
            f"MTTD P95: "
            f"{mttd_mttr['mttd_p95_ms']:.3f} ms"
        )

        print(
            f"MTTD Min: "
            f"{mttd_mttr['mttd_min_ms']:.3f} ms"
        )

        print(
            f"MTTD Max: "
            f"{mttd_mttr['mttd_max_ms']:.3f} ms"
        )

    else:

        print(
            "MTTD: NOT AVAILABLE "
            "(dataset alert timestamps missing)"
        )

    if mttd_mttr["mttr_ms"] is not None:

        print(
            f"MTTR: "
            f"{mttd_mttr['mttr_ms']:.3f} ms "
            f"({mttd_mttr['mttr_seconds']:.3f} sec)"
        )

        print(
            f"MTTR P95: "
            f"{mttd_mttr['mttr_p95_ms']:.3f} ms"
        )

        print(
            f"MTTR Min: "
            f"{mttd_mttr['mttr_min_ms']:.3f} ms"
        )

        print(
            f"MTTR Max: "
            f"{mttd_mttr['mttr_max_ms']:.3f} ms"
        )

    else:

        print(
            "MTTR: NOT AVAILABLE "
            "(dataset alert timestamps missing)"
        )

    # ========================================================
    # END-TO-END
    # ========================================================

    e2e = evaluate_e2e(
        records
    )

    print()
    print(
        "[END-TO-END]"
    )

    print(
        f"Success: "
        f"{e2e['success']}"
    )

    print(
        f"Failure: "
        f"{e2e['failure']}"
    )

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

            "project":
                "AgentSOC-X",

            "dataset":
                args.dataset,

            "total_dataset_alerts":
                total_dataset,

            "evaluated_alerts":
                len(cases),

            "offset":
                start_index,

            "limit":
                args.limit,

            "evaluation":
                "real_pipeline",

            "execution":
                (
                    "real"
                    if args.execute
                    else "safe_simulation"
                ),

            "timestamp":
                time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ",
                    time.gmtime()
                ),
        },

        "ingestion": {

            "success":
                ingestion_success,

            "failure":
                ingestion_failure,

            "mean_latency_ms":
                (
                    statistics.mean(
                        pipeline_latencies
                    )
                    if pipeline_latencies
                    else 0
                ),

            "p95_latency_ms":
                percentile(
                    pipeline_latencies,
                    95
                ),
        },

        "incident_classification":
            classification,

        "mitre_attack":
            mitre,

        "threat_intelligence":
            threat,

        "risk":
            risk,

        "response":
            response,

        "execution":
            execution,

        "mttd_mttr":
            mttd_mttr,

        "end_to_end":
            e2e,

        "per_alert_records":
            records,
    }

    with open(
        args.output,
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            results,
            f,
            indent=2,
            default=str
        )

    print(
        f"Results saved to: "
        f"{args.output}"
    )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    main()
