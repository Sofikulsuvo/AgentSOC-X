
from datetime import datetime, timezone
import time


# =====================================================
# Intelligence
# =====================================================

from mcp_agent.client import (
    lookup_threat_intelligence,
    search_mitre_knowledge
)

from agents.intelligence.ml_models.risk_predictor import (
    predict_risk
)

from agents.intelligence.reasoning_agent.llm_reasoner import (
    analyze_alert
)

from agents.intelligence.graph_agent.campaign_detector import (
    detect_campaign
)

from agents.intelligence.graph_agent.correlation import (
    AttackGraph
)


# =====================================================
# Response
# =====================================================

from agents.responder.decision import (
    decide_action
)

from agents.responder.executor import (
    execute_response
)

from agents.responder.rollback import (
    get_rollback_action
)


# =====================================================
# Database
# =====================================================

from database.db import (
    generate_incident_id,
    save_incident,
    save_response
)


# =====================================================
# WhatsApp
# =====================================================

from agents.responder.integrations.whatsapp.notifier import (
    notify_incident
)


# =====================================================
# Timing Helpers
# =====================================================

def utc_now():

    return datetime.now(
        timezone.utc
    )


def timestamp():

    return utc_now().isoformat()


def elapsed_ms(start):

    return (
        time.perf_counter()
        - start
    ) * 1000.0


# =====================================================
# Safe Print Helpers
# =====================================================

def print_stage(
    number,
    name
):

    print()

    print(
        "======================================================================"
    )

    print(
        f"[{number:02d}] [+] {name}"
    )

    print(
        "======================================================================"
    )


def print_result(
    label,
    value
):

    print(
        f"     |- {label:<25}: {value}"
    )


# =====================================================
# Incident Builder
# =====================================================

def build_incident(data):

    pipeline_start = (
        time.perf_counter()
    )

    pipeline_started_at = timestamp()

    print()

    print(
        "######################################################################"
    )

    print(
        "[AgentSOC-X] INCIDENT PIPELINE STARTED"
    )

    print(
        "######################################################################"
    )

    print_result(
        "Pipeline Started",
        pipeline_started_at
    )


    # =================================================
    # 1. Alert Normalization
    # =================================================

    normalize_start = (
        time.perf_counter()
    )

    alert = data.get(
        "alert",
        data
    )

    source_ip = alert.get(
        "source_ip"
    )

    username = alert.get(
        "username"
    )

    event = alert.get(
        "event",
        "Unknown Event"
    )

    normalize_ms = elapsed_ms(
        normalize_start
    )

    print_stage(
        1,
        "ALERT NORMALIZATION"
    )

    print_result(
        "Status",
        "SUCCESS"
    )

    print_result(
        "Source IP",
        source_ip
    )

    print_result(
        "Username",
        username
    )

    print_result(
        "Event",
        event
    )

    print_result(
        "Execution Time",
        f"{normalize_ms:.3f} ms"
    )


    # =================================================
    # 2. Threat Intelligence (MCP)
    # =================================================

    print_stage(
        2,
        "THREAT INTELLIGENCE LOOKUP"
    )

    threat_start = (
        time.perf_counter()
    )

    threat = {}

    abuse_score = 0
    vt_malicious = 0
    vt_suspicious = 0
    vt_harmless = 0
    vt_undetected = 0

    try:

        if source_ip:

            threat = lookup_threat_intelligence(
                source_ip
            )

        else:

            print_result(
                "Source IP",
                "NOT AVAILABLE"
            )

        threat_ms = elapsed_ms(
            threat_start
        )

        abuse_data = threat.get(
            "abuseipdb",
            {}
        )

        if not isinstance(
            abuse_data,
            dict
        ):

            abuse_data = {}

        abuse_score = abuse_data.get(
            "abuse_score",
            0
        )

        vt_data = threat.get(
            "virustotal",
            {}
        )

        if not isinstance(
            vt_data,
            dict
        ):

            vt_data = {}

        vt_malicious = vt_data.get(
            "malicious",
            0
        )

        vt_suspicious = vt_data.get(
            "suspicious",
            0
        )

        vt_harmless = vt_data.get(
            "harmless",
            0
        )

        vt_undetected = vt_data.get(
            "undetected",
            0
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Source IP",
            source_ip
        )

        print_result(
            "AbuseIPDB Score",
            abuse_score
        )

        print_result(
            "VirusTotal Malicious",
            vt_malicious
        )

        print_result(
            "VirusTotal Suspicious",
            vt_suspicious
        )

        print_result(
            "VirusTotal Harmless",
            vt_harmless
        )

        print_result(
            "VirusTotal Undetected",
            vt_undetected
        )

        print_result(
            "Execution Time",
            f"{threat_ms:.3f} ms"
        )

    except Exception as e:

        threat_ms = elapsed_ms(
            threat_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{threat_ms:.3f} ms"
        )


    # =================================================
    # 3. MITRE ATT&CK (MCP)
    # =================================================

    print_stage(
        3,
        "MITRE ATT&CK MAPPING"
    )

    mitre_start = (
        time.perf_counter()
    )

    mitre = {}

    try:

        mitre = search_mitre_knowledge(
            str(alert)
        )

        mitre_ms = elapsed_ms(
            mitre_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Mapping",
            mitre
        )

        print_result(
            "Execution Time",
            f"{mitre_ms:.3f} ms"
        )

    except Exception as e:

        mitre_ms = elapsed_ms(
            mitre_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{mitre_ms:.3f} ms"
        )


    # =================================================
    # 4. Campaign Detection
    # =================================================

    print_stage(
        4,
        "CAMPAIGN DETECTION"
    )

    campaign_start = (
        time.perf_counter()
    )

    campaign = {}

    try:

        if source_ip:

            campaign = detect_campaign(
                source_ip
            )

        campaign_ms = elapsed_ms(
            campaign_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Campaign",
            campaign
            if campaign
            else "NO CAMPAIGN"
        )

        if campaign:

            print_result(
                "Incident Count",
                campaign.get(
                    "incident_count",
                    0
                )
            )

        print_result(
            "Execution Time",
            f"{campaign_ms:.3f} ms"
        )

    except Exception as e:

        campaign_ms = elapsed_ms(
            campaign_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{campaign_ms:.3f} ms"
        )


    # =================================================
    # 5. ML Risk Prediction
    # =================================================

    print_stage(
        5,
        "ML RISK PREDICTION"
    )

    ml_start = (
        time.perf_counter()
    )

    failed_attempts = alert.get(
        "attempts",
        alert.get(
            "failed_attempts",
            0
        )
    )

    campaign_flag = (
        1
        if campaign
        else 0
    )

    previous_incidents = (
        campaign.get(
            "incident_count",
            0
        )
        if isinstance(
            campaign,
            dict
        )
        else 0
    )

    risk_score = 0

    try:

        risk_score = predict_risk(

            failed_attempts=failed_attempts,

            abuse_score=abuse_score,

            vt_malicious=vt_malicious,

            campaign=campaign_flag,

            previous_incidents=previous_incidents

        )

        risk_score = max(
            0.0,
            min(
                float(risk_score),
                100.0
            )
        )

        ml_ms = elapsed_ms(
            ml_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Failed Attempts",
            failed_attempts
        )

        print_result(
            "AbuseIPDB Score",
            abuse_score
        )

        print_result(
            "VirusTotal Malicious",
            vt_malicious
        )

        print_result(
            "Campaign",
            campaign_flag
        )

        print_result(
            "Previous Incidents",
            previous_incidents
        )

        print_result(
            "ML Risk Score",
            risk_score
        )

        print_result(
            "Execution Time",
            f"{ml_ms:.3f} ms"
        )

    except Exception as e:

        ml_ms = elapsed_ms(
            ml_start
        )

        risk_score = 0

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "ML Risk Score",
            risk_score
        )

        print_result(
            "Execution Time",
            f"{ml_ms:.3f} ms"
        )


    # =================================================
    # 6. AI Security Reasoning
    # =================================================

    print_stage(
        6,
        "AI SECURITY REASONING"
    )

    reasoning_start = (
        time.perf_counter()
    )

    context = {

        "alert":
        alert,

        "threat_intelligence":
        threat,

        "mitre_context":
        mitre,

        "campaign":
        campaign,

        "risk_score":
        risk_score,

        "rule_risk_score":
        alert.get(
            "risk_score",
            0
        ),

        "ml_risk_score":
        risk_score,

    }

    analysis = None

    try:

        analysis = analyze_alert(
            context
        )

        reasoning_ms = elapsed_ms(
            reasoning_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Analysis",
            analysis
        )

        print_result(
            "Execution Time",
            f"{reasoning_ms:.3f} ms"
        )

    except Exception as e:

        reasoning_ms = elapsed_ms(
            reasoning_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{reasoning_ms:.3f} ms"
        )


    # =================================================
    # 7. Decision Engine
    # =================================================

    print_stage(
        7,
        "DECISION ENGINE"
    )

    decision_start = (
        time.perf_counter()
    )

    try:

        # ---------------------------------------------
        # Extract LLM recommendation
        # ---------------------------------------------

        llm_decision = {}

        if isinstance(
            analysis,
            dict
        ):

            llm_actions = analysis.get(
                "actions",
                []
            )

            if (
                isinstance(
                    llm_actions,
                    list
                )
                and len(llm_actions) > 0
                and isinstance(
                    llm_actions[0],
                    dict
                )
            ):

                first_action = (
                    llm_actions[0]
                )

                llm_decision = {

                    "action":
                    first_action.get(
                        "type",
                        "log_only"
                    ),

                    "reason":
                    first_action.get(
                        "reason",
                        ""
                    ),

                }

        # ---------------------------------------------
        # Independent verification
        #
        # These MUST eventually come from your
        # independent verification service.
        # ---------------------------------------------

        user_verified = bool(
            data.get(
                "user_verified",
                False
            )
        )

        verification_method = data.get(
            "verification_method"
        )

        verification_id = data.get(
            "verification_id"
        )

        # ---------------------------------------------
        # Decision Engine
        # ---------------------------------------------

        decision = decide_action(

            llm_decision,

            risk_score,

            user_verified=user_verified,

            verification_method=(
                verification_method
            ),

            verification_id=(
                verification_id
            ),

            simulation=True

        )

        decision_ms = elapsed_ms(
            decision_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "LLM Recommendation",
            llm_decision
        )

        print_result(
            "Decision",
            decision
        )

        print_result(
            "Action",
            decision.get(
                "action"
            )
        )

        print_result(
            "Priority",
            decision.get(
                "priority"
            )
        )

        print_result(
            "Risk Score",
            decision.get(
                "risk_score"
            )
        )

        print_result(
            "Verification",
            decision.get(
                "user_verification_status"
            )
        )

        print_result(
            "Execution Status",
            decision.get(
                "execution_status"
            )
        )

        print_result(
            "Execution Time",
            f"{decision_ms:.3f} ms"
        )

    except Exception as e:

        decision_ms = elapsed_ms(
            decision_start
        )

        decision = {

            "action":
            "log_only",

            "priority":
            "low",

            "risk_score":
            risk_score,

            "reason":
            str(e),

            "execution_status":
            "BLOCKED_POLICY",

            "execution_authority":
            "RESPONSE_EXECUTOR",

            "simulation":
            True

        }

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{decision_ms:.3f} ms"
        )


    # =================================================
    # Incident Object
    # =================================================

    incident_id = (
        generate_incident_id()
    )

    incident = {

        "incident_id":
        incident_id,

        "timestamp":
        timestamp(),

        "source_type":
        "WAZUH",

        "source_ip":
        source_ip,

        "username":
        username,

        "event":
        event,

        "risk_score":
        risk_score,

        "ml_risk_score":
        risk_score,

        "decision":
        decision,

        "mitre":
        mitre,

        "analysis":
        analysis,

        "llm_reasoning":
        analysis,

        "threat_intelligence":
        threat,

        "campaign":
        campaign,

        "related_nodes":
        [],

        "response":
        {}

    }


    # =================================================
    # 8. Attack Graph
    # =================================================

    print_stage(
        8,
        "ATTACK GRAPH CORRELATION"
    )

    graph_start = (
        time.perf_counter()
    )

    graph_ms = 0.0

    try:

        graph = AttackGraph()

        graph.add_incident(
            incident
        )

        if source_ip:

            incident[
                "related_nodes"
            ] = graph.get_related_nodes(
                source_ip
            )

        graph_ms = elapsed_ms(
            graph_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Related Nodes",
            len(
                incident.get(
                    "related_nodes",
                    []
                )
            )
        )

        print_result(
            "Execution Time",
            f"{graph_ms:.3f} ms"
        )

    except Exception as e:

        graph_ms = elapsed_ms(
            graph_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{graph_ms:.3f} ms"
        )


    # =================================================
    # 9. Response Executor
    # =================================================

    print_stage(
        9,
        "RESPONSE EXECUTOR"
    )

    response_start = (
        time.perf_counter()
    )

    response = {}

    try:

        response = execute_response(
            incident
        )

        rollback_action = (
            get_rollback_action(
                decision.get(
                    "action"
                )
            )
        )

        response[
            "rollback_action"
        ] = rollback_action

        # ---------------------------------------------
        # Database compatibility
        # ---------------------------------------------

        if "mode" in response:

            response[
                "execution_mode"
            ] = response.pop(
                "mode"
            )

        incident[
            "response"
        ] = response

        save_response(
            response
        )

        response_ms = elapsed_ms(
            response_start
        )

        print_result(
            "Status",
            "SUCCESS"
        )

        print_result(
            "Response",
            response
        )

        print_result(
            "Rollback Action",
            rollback_action
        )

        print_result(
            "Execution Time",
            f"{response_ms:.3f} ms"
        )

    except Exception as e:

        response_ms = elapsed_ms(
            response_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{response_ms:.3f} ms"
        )


    # =================================================
    # 10. Save Incident
    # =================================================

    print_stage(
        10,
        "INCIDENT DATABASE"
    )

    database_start = (
        time.perf_counter()
    )

    try:

        save_incident(
            incident
        )

        database_ms = elapsed_ms(
            database_start
        )

        print_result(
            "Status",
            "SAVED"
        )

        print_result(
            "Incident ID",
            incident_id
        )

        print_result(
            "Execution Time",
            f"{database_ms:.3f} ms"
        )

    except Exception as e:

        database_ms = elapsed_ms(
            database_start
        )

        print_result(
            "Status",
            "FAILED"
        )

        print_result(
            "Error",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{database_ms:.3f} ms"
        )


    # =================================================
    # 11. WhatsApp Notification
    # =================================================

    print_stage(
        11,
        "WHATSAPP NOTIFICATION"
    )

    whatsapp_start = (
        time.perf_counter()
    )

    try:

        notification_result = (
            notify_incident(
                incident
            )
        )

        whatsapp_ms = elapsed_ms(
            whatsapp_start
        )

        print_result(
            "Status",
            "COMPLETED"
        )

        print_result(
            "Result",
            notification_result
        )

        print_result(
            "Execution Time",
            f"{whatsapp_ms:.3f} ms"
        )

    except Exception as e:

        whatsapp_ms = elapsed_ms(
            whatsapp_start
        )

        print_result(
            "Status",
            "SKIPPED / FAILED"
        )

        print_result(
            "Reason",
            str(e)
        )

        print_result(
            "Execution Time",
            f"{whatsapp_ms:.3f} ms"
        )


    # =================================================
    # 12. Final Pipeline Metrics
    # =================================================

    pipeline_completed_at = (
        timestamp()
    )

    total_pipeline_ms = elapsed_ms(
        pipeline_start
    )

    print_stage(
        12,
        "INCIDENT COMPLETED"
    )

    print_result(
        "Incident ID",
        incident_id
    )

    print_result(
        "Final Risk Score",
        risk_score
    )

    print_result(
        "Decision",
        decision
    )

    print_result(
        "Pipeline Started",
        pipeline_started_at
    )

    print_result(
        "Pipeline Completed",
        pipeline_completed_at
    )

    print_result(
        "Total Pipeline Time",
        f"{total_pipeline_ms:.3f} ms"
    )


    # =================================================
    # Stage Timing
    # =================================================

    print()

    print(
        "-------------------- STAGE TIMING --------------------"
    )

    print_result(
        "Alert Normalization",
        f"{normalize_ms:.3f} ms"
    )

    print_result(
        "Threat Intelligence",
        f"{threat_ms:.3f} ms"
    )

    print_result(
        "MITRE ATT&CK",
        f"{mitre_ms:.3f} ms"
    )

    print_result(
        "Campaign Detection",
        f"{campaign_ms:.3f} ms"
    )

    print_result(
        "ML Risk Prediction",
        f"{ml_ms:.3f} ms"
    )

    print_result(
        "AI Security Reasoning",
        f"{reasoning_ms:.3f} ms"
    )

    print_result(
        "Decision Engine",
        f"{decision_ms:.3f} ms"
    )

    print_result(
        "Attack Graph",
        f"{graph_ms:.3f} ms"
    )

    print_result(
        "Response Executor",
        f"{response_ms:.3f} ms"
    )

    print_result(
        "Database",
        f"{database_ms:.3f} ms"
    )

    print_result(
        "WhatsApp",
        f"{whatsapp_ms:.3f} ms"
    )

    print_result(
        "TOTAL",
        f"{total_pipeline_ms:.3f} ms"
    )

    print()

    print(
        "######################################################################"
    )

    print(
        "[+] AgentSOC-X INCIDENT PIPELINE FINISHED"
    )

    print(
        "[+] Incident Completed:",
        incident_id
    )

    print(
        "######################################################################"
    )

    return incident

