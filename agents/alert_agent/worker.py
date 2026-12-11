# =====================================================
# AgentSOC-X Alert Processing Worker
# =====================================================
#
# Queue Consumer
#
# Flow:
#
# Alert Queue
#     |
#     v
# Worker
#     |
#     v
# Incident Builder
#     |
#     v
# Threat Intel
# MITRE
# ML
# LLM
# Decision
# Response
# Database
# WhatsApp
#
# =====================================================

import time
from datetime import datetime, timezone

from agents.alert_agent.alert_queue import (
    get_alert,
    task_done
)

from agents.incident.incident_builder import (
    build_incident
)


# =====================================================
# Worker Status
# =====================================================

worker_running = True


# =====================================================
# Timestamp Helpers
# =====================================================

def utc_now():
    return datetime.now(timezone.utc)


def timestamp():
    return utc_now().isoformat()


def elapsed_ms(start):
    return (time.perf_counter() - start) * 1000.0


# =====================================================
# Extract Alert Timestamp
# =====================================================

def get_alert_timestamp(alert):

    if not isinstance(alert, dict):
        return None

    possible_fields = [
        "alert_timestamp",
        "event_timestamp",
        "timestamp",
        "@timestamp",
        "event_time",
        "created_at"
    ]

    for field in possible_fields:

        value = alert.get(field)

        if value:
            return value

    return None


# =====================================================
# Start Worker
# =====================================================

def start_worker():

    global worker_running

    print(
        "[WORKER] AgentSOC-X Worker Started"
    )

    print(
        "[WORKER] Waiting for alerts..."
    )

    while worker_running:

        alert = None

        worker_cycle_start = time.perf_counter()

        try:

            # =========================================
            # Wait for Alert
            # =========================================

            queue_wait_start = time.perf_counter()

            alert = get_alert(
                timeout=5
            )

            queue_wait_ms = elapsed_ms(
                queue_wait_start
            )

            if alert is None:
                continue

            # =========================================
            # Alert Received
            # =========================================

            worker_received_at = timestamp()

            alert_timestamp = get_alert_timestamp(
                alert
            )

            print()
            print(
                "======================================================================"
            )
            print(
                "[WORKER] ALERT RECEIVED"
            )
            print(
                "======================================================================"
            )

            print(
                "[WORKER] Worker received at:",
                worker_received_at
            )

            print(
                "[WORKER] Original alert timestamp:",
                alert_timestamp
            )

            print(
                "[WORKER] Queue get wait:",
                f"{queue_wait_ms:.3f} ms"
            )

            print()
            print(
                "[WORKER] Incoming Alert:"
            )

            print(alert)

            # =========================================
            # Start Pipeline
            # =========================================

            pipeline_start = time.perf_counter()

            print()
            print(
                "[01] [+] AgentSOC-X Pipeline Started"
            )

            print(
                "     |- Queue -> Worker : SUCCESS"
            )

            print(
                "     |- Worker received :",
                worker_received_at
            )

            # =========================================
            # Incident Builder
            # =========================================

            print()
            print(
                "[02] [+] Incident Builder"
            )

            print(
                "     |- Status : STARTED"
            )

            build_start = time.perf_counter()

            incident = build_incident(
                alert
            )

            build_time_ms = elapsed_ms(
                build_start
            )

            # =========================================
            # Validate Incident
            # =========================================

            if not isinstance(
                incident,
                dict
            ):

                raise RuntimeError(
                    "build_incident() did not return a dictionary"
                )

            incident_completed_at = timestamp()

            total_pipeline_ms = elapsed_ms(
                pipeline_start
            )

            worker_total_ms = elapsed_ms(
                worker_cycle_start
            )

            incident_id = incident.get(
                "incident_id"
            )

            # =========================================
            # Pipeline Results
            # =========================================

            print()
            print(
                "[03] [+] Pipeline Results"
            )

            print(
                "     |- Incident ID :",
                incident_id
            )

            print(
                "     |- Incident completed :",
                incident_completed_at
            )

            print(
                "     |- Build/Pipeline time :",
                f"{build_time_ms:.3f} ms"
            )

            print(
                "     |- Worker total time :",
                f"{worker_total_ms:.3f} ms"
            )

            # =========================================
            # Operation Results
            # =========================================

            print()
            print(
                "[04] [+] AgentSOC-X Operation Results"
            )

            # =========================================
            # Threat Intelligence
            # =========================================

            threat_intel = (
                incident.get(
                    "threat_intelligence"
                )
                or incident.get(
                    "threat_intel"
                )
                or {}
            )

            print(
                "     |- Threat Intelligence :",
                "AVAILABLE"
                if threat_intel
                else "NO DATA"
            )

            if isinstance(
                threat_intel,
                dict
            ):

                vt = threat_intel.get(
                    "virustotal"
                )

                abuse = threat_intel.get(
                    "abuseipdb"
                )

                if vt is not None:

                    print(
                        "     |  |- VirusTotal : AVAILABLE"
                    )

                if abuse is not None:

                    print(
                        "     |  |- AbuseIPDB : AVAILABLE"
                    )

            # =========================================
            # MITRE ATT&CK
            # =========================================

            mitre = incident.get(
                "mitre"
            )

            print(
                "     |- MITRE ATT&CK :",
                mitre
                if mitre
                else "NO DATA"
            )

            # =========================================
            # Campaign Detection
            # =========================================

            campaign = incident.get(
                "campaign"
            )

            print(
                "     |- Campaign Detection :",
                campaign
                if campaign
                else "NO CAMPAIGN"
            )

            # =========================================
            # ML Risk Prediction
            # =========================================

            ml_risk = incident.get(
                "ml_risk_score"
            )

            rule_risk = incident.get(
                "rule_risk_score"
            )

            final_risk = incident.get(
                "risk_score"
            )

            print(
                "     |- ML Risk Prediction :",
                ml_risk
                if ml_risk is not None
                else "NO DATA"
            )

            print(
                "     |  |- Rule Risk :",
                rule_risk
                if rule_risk is not None
                else "NO DATA"
            )

            print(
                "     |  |- Final Risk :",
                final_risk
                if final_risk is not None
                else "NO DATA"
            )

            # =========================================
            # AI Security Reasoning
            # =========================================

            reasoning = (
                incident.get(
                    "analysis"
                )
                or incident.get(
                    "reasoning"
                )
                or incident.get(
                    "ai_reasoning"
                )
            )

            print(
                "     |- AI Security Reasoning :",
                "AVAILABLE"
                if reasoning
                else "NO DATA"
            )

            # =========================================
            # Decision Engine
            # =========================================

            decision = incident.get(
                "decision"
            )

            print(
                "     |- Decision Engine :",
                decision
                if decision
                else "NO DATA"
            )

            # =========================================
            # Response
            # =========================================

            response = (
                incident.get(
                    "response"
                )
                or incident.get(
                    "response_result"
                )
            )

            print(
                "     |- Response :",
                response
                if response
                else "NO DATA"
            )

            # =========================================
            # SOC Timing
            # =========================================

            print()
            print(
                "[05] [+] SOC Timing"
            )

            print(
                "     |- Worker processing :",
                f"{worker_total_ms:.3f} ms"
            )

            print(
                "     |- Pipeline processing :",
                f"{total_pipeline_ms:.3f} ms"
            )

            print(
                "     |- Incident builder :",
                f"{build_time_ms:.3f} ms"
            )

            # =========================================
            # Completion
            # =========================================

            print()
            print(
                "[06] [+] Incident Pipeline Complete"
            )

            print(
                "     |- Incident ID :",
                incident_id
            )

            print(
                "     |- Status : SUCCESS"
            )

            print()
            print(
                "======================================================================"
            )

            print(
                "[WORKER] Incident Completed:",
                incident_id
            )

            print(
                "======================================================================"
            )

        except Exception as e:

            print()
            print(
                "======================================================================"
            )

            print(
                "[WORKER ERROR]"
            )

            print(
                str(e)
            )

            print(
                "======================================================================"
            )

        finally:

            # =========================================
            # Mark Queue Task Complete
            # =========================================

            if alert is not None:

                try:

                    task_done()

                except Exception as e:

                    print(
                        "[WORKER] task_done() error:",
                        e
                    )


# =====================================================
# Stop Worker
# =====================================================

def stop_worker():

    global worker_running

    worker_running = False

    print(
        "[WORKER] AgentSOC-X Worker Stopped"
    )
