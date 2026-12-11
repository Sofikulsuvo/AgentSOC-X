from agents.intelligence.threat_agent.intel_lookup import enrich_ip
from agents.intelligence.reasoning_agent.llm_reasoner import analyze_alert

from agents.responder.decision import decide_action

from agents.intelligence.mitre_agent.retriever import search_mitre

from agents.intelligence.graph_agent.campaign_detector import detect_campaign

from agents.intelligence.ml_models.risk_predictor import predict_risk




# =====================================================
# Rule Based Risk Calculation
# =====================================================

def calculate_risk(threat):


    abuse_score = (
        threat
        .get("abuseipdb", {})
        .get("abuse_score", 0)
    )


    malicious = (
        threat
        .get("virustotal", {})
        .get("malicious", 0)
    )



    risk = 0



    if abuse_score >= 90:

        risk += 60


    elif abuse_score >= 50:

        risk += 30



    if malicious > 0:

        risk += 30



    return min(
        risk,
        100
    )






# =====================================================
# Full Autonomous SOC Pipeline
# =====================================================

def run_agent(alert):


    ip = alert.get(
        "source_ip"
    )


    threat = {}

    campaign = None



    # -------------------------------
    # Threat Intelligence
    # -------------------------------

    if ip:


        threat = enrich_ip(
            ip
        )


        campaign = detect_campaign(
            ip
        )





    # -------------------------------
    # MITRE Mapping
    # -------------------------------

    mitre = search_mitre(
        str(alert)
    )





    # -------------------------------
    # Rule Score
    # -------------------------------

    rule_score = calculate_risk(
        threat
    )





    # -------------------------------
    # ML Risk
    # -------------------------------

    ml_score = predict_risk(


        failed_attempts=
        alert.get(
            "attempts",
            0
        ),



        abuse_score=
        threat
        .get("abuseipdb", {})
        .get("abuse_score", 0),



        vt_malicious=
        threat
        .get("virustotal", {})
        .get("malicious", 0),



        campaign=
        1 if campaign else 0,



        previous_incidents=
        campaign.get(
            "incident_count",
            0
        )
        if campaign else 0

    )





    # -------------------------------
    # Final Risk
    # -------------------------------

    risk_score = max(

        rule_score,

        ml_score

    )



    if campaign:


        risk_score = min(

            100,

            risk_score + 10

        )






    # -------------------------------
    # Decision
    # -------------------------------

    decision = decide_action(

        risk_score

    )






    # -------------------------------
    # LLM Reasoning
    # -------------------------------

    analysis = analyze_alert({


        "alert":
        alert,


        "threat_intelligence":
        threat,


        "mitre_context":
        mitre,


        "campaign":
        campaign,


        "rule_risk_score":
        rule_score,


        "ml_risk_score":
        ml_score,


        "risk_score":
        risk_score

    })






    return {


        "alert":
        alert,


        "threat_intelligence":
        threat,


        "mitre":
        mitre,


        "campaign":
        campaign,


        "rule_risk_score":
        rule_score,


        "ml_risk_score":
        ml_score,


        "risk_score":
        risk_score,


        "decision":
        decision,


        "analysis":
        analysis

    }








# =====================================================
# SOC Manual Investigation
# Used by WhatsApp / SOC Commands
# =====================================================

def investigate_query(ip):


    if not ip:


        return {


            "status":
            "error",


            "message":
            "IP address missing"

        }





    print(
        "[+] SOC Investigation:",
        ip
    )





    # Threat Intelligence

    threat = enrich_ip(
        ip
    )





    # Campaign Detection

    campaign = detect_campaign(
        ip
    )





    # MITRE Lookup

    mitre = search_mitre(
        ip
    )






    return {


        "ip":
        ip,


        "threat_intelligence":
        threat,


        "campaign":
        campaign
        or {},


        "mitre":
        mitre

    }
