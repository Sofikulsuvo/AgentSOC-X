from fastapi import APIRouter, HTTPException

import sqlite3
import json


# =====================================================
# AgentSOC-X Intelligence
# =====================================================

from agents.intelligence.reasoning_agent.llm_reasoner import (
    analyze_alert
)


from agents.intelligence.threat_agent.intel_lookup import (
    enrich_ip
)


from agents.intelligence.graph_agent.campaign_detector import (
    detect_campaign
)





router = APIRouter()



DB_NAME = "agentsocx.db"





# =====================================================
# Format Database Incident
# =====================================================


def format_incident(row):

    return {


        "id":
        row[0],


        "incident_id":
        row[1],


        "timestamp":
        row[2],


        "source_ip":
        row[3],


        "username":
        row[4],


        "event":
        row[5],


        "risk_score":
        row[6],



        "decision":
        json.loads(row[7])
        if row[7]
        else {},



        "mitre":
        json.loads(row[8])
        if row[8]
        else [],



        "analysis":
        row[9],



        "related_nodes":
        json.loads(row[10])
        if row[10]
        else [],



        "campaign":
        json.loads(row[11])
        if row[11]
        else {}

    }





# =====================================================
# Incident Investigation
# GET /api/investigation/{incident_id}
# =====================================================


@router.get(
    "/investigation/{incident_id}"
)
def investigate_incident(
    incident_id:str
):


    try:


        conn = sqlite3.connect(
            DB_NAME
        )


        cursor = conn.cursor()



        cursor.execute(
            """
            SELECT *
            FROM incidents
            WHERE incident_id=?
            """,
            (
                incident_id,
            )
        )


        row = cursor.fetchone()


        conn.close()



        if not row:


            raise HTTPException(

                status_code=404,

                detail="Incident not found"

            )



        incident = format_incident(
            row
        )




        # Fresh AI explanation

        llm_analysis = analyze_alert(

            incident

        )





        return {


            "incident_id":

            incident_id,



            "incident":

            incident,



            "risk_score":

            incident["risk_score"],



            "ai_analysis":

            llm_analysis,



            "decision":

            incident["decision"],



            "mitre":

            incident["mitre"],



            "campaign":

            incident["campaign"]


        }



    except HTTPException:

        raise



    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )








# =====================================================
# IP Investigation
# POST /api/investigate
# =====================================================


@router.post(
    "/investigate"
)
def investigate_ip(
    data:dict
):


    ip = data.get(
        "ip"
    )



    if not ip:


        raise HTTPException(

            status_code=400,

            detail="IP address required"

        )



    try:


        # -----------------------------
        # Threat Intelligence
        # -----------------------------


        threat_intel = enrich_ip(

            ip

        )




        # -----------------------------
        # Campaign Analysis
        # -----------------------------


        campaign = detect_campaign(

            ip

        )





        # -----------------------------
        # Historical Activity
        # -----------------------------


        conn = sqlite3.connect(

            DB_NAME

        )


        cursor = conn.cursor()



        cursor.execute(

            """
            SELECT COUNT(*)
            FROM incidents
            WHERE source_ip=?
            """,

            (
                ip,
            )

        )


        incident_count = cursor.fetchone()[0]


        conn.close()





        return {


            "ip":

            ip,



            "previous_incidents":

            incident_count,



            "threat_intelligence":

            threat_intel,



            "campaign":

            campaign


        }




    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )
