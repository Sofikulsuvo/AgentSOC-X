#!/bin/bash

echo "======================================"
echo " AgentSOC-X Import Health Check"
echo "======================================"

check () {
    echo ""
    echo "[CHECK] $1"

    python -c "$2"

    if [ $? -eq 0 ]; then
        echo "✅ OK"
    else
        echo "❌ FAILED"
    fi
}


# Core
check "Incident Builder" \
"from agents.incident.incident_builder import build_incident"

check "Database" \
"from database.db import generate_incident_id, save_incident, save_response"


# Intelligence
check "Threat Intelligence" \
"from agents.intelligence.threat_agent.intel_lookup import enrich_ip"

check "MITRE Engine" \
"from agents.intelligence.mitre_agent.retriever import search_mitre"

check "ML Risk Predictor" \
"from agents.intelligence.ml_models.risk_predictor import predict_risk"

check "LLM Reasoning" \
"from agents.intelligence.reasoning_agent.llm_reasoner import analyze_alert"


# Graph
check "Attack Graph" \
"from agents.intelligence.graph_agent.correlation import AttackGraph"

check "Campaign Detector" \
"from agents.intelligence.graph_agent.campaign_detector import detect_campaign"


# Response
check "Decision Engine" \
"from agents.responder.decision import decide_action"

check "Executor" \
"from agents.responder.executor import execute_response"

check "Rollback" \
"from agents.responder.rollback import get_rollback_action"


# WhatsApp
check "WhatsApp Notifier" \
"from agents.responder.integrations.whatsapp.notifier import notify_incident"


# API
check "Webhook API" \
"from api.webhook import app"


echo ""
echo "======================================"
echo " Incident ID Test"
echo "======================================"

python - <<EOF
from database.db import generate_incident_id
print(generate_incident_id())
EOF


echo ""
echo "======================================"
echo " AgentSOC-X CHECK COMPLETE"
echo "======================================"
