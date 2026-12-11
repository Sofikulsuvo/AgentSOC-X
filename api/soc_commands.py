from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import requests
import re


from database.db import (
    get_latest_incident,
    get_all_incidents,
    get_incident_by_id
)


from agents.intelligence.intelligence_engine import (
    investigate_query
)


from agents.intelligence.mitre_agent.retriever import (
    search_mitre
)



router = APIRouter(
    tags=["SOC Commands"]
)



OLLAMA_URL = (
    "http://127.0.0.1:11434/api/generate"
)


OLLAMA_MODEL = (
    "llama3.2:3b"
)



BACKEND_URL = (
    "http://127.0.0.1:5000/api"
)





# =====================================================
# Request Model
# =====================================================

class ChatRequest(BaseModel):

    message: str

    sender: str | None = None







# =====================================================
# Main Endpoint
# =====================================================

@router.post("/soc_commands")
def soc_commands(request: ChatRequest):

    try:

        message = normalize_command(
            request.message
        )


        print(
            "[SOC COMMAND]",
            message
        )


        context = soc_command_handler(
            message
        )



        # SOC command detected

        if context:


            return {


                "status":
                "success",


                "source":
                "SOC_ENGINE",


                "reply":
                context


            }





        # Normal conversation

        answer = ollama_handler(

            message,

            {}

        )



        return {


            "status":
            "success",


            "source":
            "OLLAMA",


            "reply":
            answer


        }




    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )







# =====================================================
# SOC Command Engine
# =====================================================

def soc_command_handler(message):


    msg = message.lower()



    # -----------------------------
    # Health
    # -----------------------------

    if msg in [
        "health",
        "status",
        "system status"
    ]:

        return health_check()






    # -----------------------------
    # Block IP
    # -----------------------------

    if msg.startswith("block"):


        ip = extract_ip(message)


        if ip:

            return execute_block(ip)



        return {
            "error":
            "IP required"
        }






    # -----------------------------
    # Unblock IP
    # -----------------------------

    if msg.startswith("unblock"):


        ip = extract_ip(message)


        if ip:

            return execute_unblock(ip)



        return {
            "error":
            "IP required"
        }






    # -----------------------------
    # Rollback
    # -----------------------------

    if "rollback" in msg:


        incident_id = extract_incident(message)


        if incident_id:

            return execute_rollback(
                incident_id
            )






    # -----------------------------
    # Investigate IP
    # -----------------------------

    if "investigate" in msg:


        ip = extract_ip(message)


        if ip:


            return {


                "type":
                "investigation",


                "ip":
                ip,


                "data":
                investigate_query(ip)


            }




        return {
            "error":
            "IP required"
        }







    # -----------------------------
    # Threat Intel
    # -----------------------------

    if any(x in msg for x in [
        "threat",
        "intel",
        "reputation"
    ]):


        ip = extract_ip(message)


        if ip:


            response = requests.get(

                f"{BACKEND_URL}/threat/{ip}",

                timeout=30

            )



            return {


                "type":
                "threat_intelligence",


                "data":
                response.json()


            }








    # -----------------------------
    # Latest Incident
    # -----------------------------

    if (
        "latest incident" in msg
        or
        "last incident" in msg
    ):


        return {


            "type":
            "latest_incident",


            "data":
            get_latest_incident()


        }







    # -----------------------------
    # List Incident
    # -----------------------------

    if any(x in msg for x in [
        "list incidents",
        "show incidents",
        "all incidents"
    ]):


        return {


            "type":
            "incident_list",


            "data":
            get_all_incidents()


        }







    # -----------------------------
    # Incident Detail
    # -----------------------------

    if "incident" in msg:


        incident_id = extract_incident(

            message

        )


        if incident_id:


            incident = get_incident_by_id(

                incident_id

            )


            if incident:


                return {


                    "type":
                    "incident_detail",


                    "incident":
                    incident,


                    "mitre":
                    search_mitre(
                        incident.get(
                            "event",
                            ""
                        )
                    )


                }




            return {

                "error":
                "Incident not found"

            }







    # -----------------------------
    # Campaign Graph
    # -----------------------------

    if (
        "graph" in msg
        or
        "campaign" in msg
    ):


        return {


            "type":
            "attack_graph",


            "message":
            "/api/graph"


        }





    return None








# =====================================================
# Response Actions
# =====================================================

def execute_block(ip):

    response = requests.post(

        f"{BACKEND_URL}/responses/block",

        json={
            "ip":ip
        },

        timeout=30

    )


    return {


        "action":
        "block_ip",


        "result":
        response.json()

    }





def execute_unblock(ip):


    response = requests.post(

        f"{BACKEND_URL}/responses/unblock",

        json={
            "ip":ip
        },

        timeout=30

    )


    return {


        "action":
        "unblock_ip",


        "result":
        response.json()

    }





def execute_rollback(incident_id):


    response = requests.post(

        f"{BACKEND_URL}/responses/rollback",

        json={
            "incident_id":
            incident_id
        },

        timeout=30

    )


    return {


        "action":
        "rollback",


        "result":
        response.json()

    }








# =====================================================
# Health
# =====================================================

def health_check():

    try:

        r = requests.get(

            f"{BACKEND_URL}/health",

            timeout=10

        )


        return r.json()


    except Exception as e:


        return {


            "error":
            str(e)

        }








# =====================================================
# Ollama
# =====================================================

def ollama_handler(question,context):


    payload={


        "model":
        OLLAMA_MODEL,


        "prompt":
        f"""

You are AgentSOC-X AI SOC Analyst.

Question:
{question}


Evidence:
{context}


Answer as SOC analyst.

""",


        "stream":
        False


    }



    r=requests.post(

        OLLAMA_URL,

        json=payload,

        timeout=120

    )


    return r.json().get(

        "response",

        ""

    )








# =====================================================
# Helpers
# =====================================================

def extract_ip(text):

    match=re.search(

        r"\b\d{1,3}(?:\.\d{1,3}){3}\b",

        text

    )


    return match.group() if match else None





def extract_incident(text):

    match=re.search(

        r"INC-\d{8}-\d{4}",

        text.upper()

    )


    return match.group() if match else None






def normalize_command(message):


    replacements={

        "/status":"status",

        "/health":"health",

        "/incident":"latest incident",

        "/incidents":"show incidents",

        "/investigate":"investigate",

        "/threat":"threat",

        "/campaign":"campaign",

        "/graph":"graph",

        "/block":"block",

        "/unblock":"unblock",

        "/rollback":"rollback"

    }


    msg=message.strip().lower()


    for k,v in replacements.items():

        if msg.startswith(k):

            return msg.replace(
                k,
                v,
                1
            )


    return msg
