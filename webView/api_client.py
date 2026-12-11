# =====================================================
# AgentSOC-X WebView API Client
# Compatible with Current AgentSOC-X FastAPI Backend
# =====================================================

import requests


# =====================================================
# CONFIGURATION
# =====================================================

API_URL = "http://127.0.0.1:5000/api"

TIMEOUT = 15



# =====================================================
# INTERNAL REQUEST HANDLERS
# =====================================================


def api_get(endpoint):

    url = API_URL + endpoint

    try:

        response = requests.get(
            url,
            timeout=TIMEOUT
        )

        response.raise_for_status()

        return response.json()


    except requests.exceptions.ConnectionError:

        return {

            "status": "error",

            "message":
            "AgentSOC-X API offline"

        }


    except requests.exceptions.Timeout:

        return {

            "status": "error",

            "message":
            "API timeout"

        }


    except Exception as e:

        return {

            "status": "error",

            "message": str(e)

        }





def api_post(endpoint, payload):

    url = API_URL + endpoint


    try:

        response = requests.post(

            url,

            json=payload,

            timeout=TIMEOUT

        )


        response.raise_for_status()


        return response.json()



    except requests.exceptions.ConnectionError:


        return {

            "status": "error",

            "message":
            "AgentSOC-X API offline"

        }




    except requests.exceptions.Timeout:


        return {

            "status": "error",

            "message":
            "API timeout"

        }




    except Exception as e:


        return {

            "status": "error",

            "message": str(e)

        }





# =====================================================
# HEALTH
# =====================================================


def health_check():

    return api_get(
        "/health"
    )





# =====================================================
# INCIDENT MANAGEMENT
# =====================================================


def get_incidents():

    return api_get(
        "/incidents/"
    )





def get_latest_incident():

    return api_get(
        "/incidents/latest"
    )





def get_incident(incident_id):

    return api_get(

        f"/incidents/{incident_id}"

    )






# =====================================================
# INVESTIGATION ENGINE
# =====================================================


# POST /api/investigate
# IP based investigation

def investigate_ip(ip):

    return api_post(

        "/investigate",

        {
            "ip": ip
        }

    )





# GET /api/investigation/{incident_id}
# Full AI investigation

def investigate_incident(incident_id):

    return api_get(

        f"/investigation/{incident_id}"

    )






# =====================================================
# THREAT INTELLIGENCE
# =====================================================


# GET /api/threat/{ip}

def get_threat_intel(ip):

    return api_get(

        f"/threat/{ip}"

    )






# =====================================================
# ATTACK GRAPH
# =====================================================


# GET /api/graph

def get_attack_graph():

    return api_get(

        "/graph"

    )






# =====================================================
# RESPONSE ACTIONS
# =====================================================


# POST /api/responses/block

def block_ip(
    ip,
    requester="webview"
):

    return api_post(

        "/responses/block",

        {

            "ip": ip,

            "requester": requester

        }

    )






# POST /api/responses/unblock

def unblock_ip(
    ip,
    requester="webview"
):

    return api_post(

        "/responses/unblock",

        {

            "ip": ip,

            "requester": requester

        }

    )






# POST /api/responses/rollback

def rollback_incident(
    incident_id,
    requester="webview"
):

    return api_post(

        "/responses/rollback",

        {

            "incident_id": incident_id,

            "requester": requester

        }

    )






# POST /api/responses/execute

def execute_response(incident_id):

    return api_post(

        "/responses/execute",

        {

            "incident_id": incident_id

        }

    )






# =====================================================
# RESPONSE HISTORY
# =====================================================


# GET /api/responses

def get_responses():

    return api_get(

        "/responses"

    )






# GET /api/responses/{incident_id}

def get_response_history(
    incident_id
):

    return api_get(

        f"/responses/{incident_id}"

    )






# =====================================================
# SOC CHAT
# Ollama + Intelligence Engine
# =====================================================


# POST /api/soc/chat

def soc_chat(message):

    return api_post(

        "/soc/chat",

        {

            "message": message

        }

    )






# =====================================================
# WHATSAPP BOT STATUS
# =====================================================


# GET /api/bot/test

def bot_status():

    return api_get(

        "/bot/test"

    )






# =====================================================
# SAFE HELPERS
# =====================================================


def success(response):

    return (

        isinstance(response, dict)

        and

        response.get("status") != "error"

    )






def error_message(response):

    if isinstance(response, dict):

        return response.get(

            "message",

            "Unknown error"

        )


    return "Unknown error"






def extract_answer(response):


    if isinstance(response, dict):

        return response.get(

            "answer",

            response

        )


    return response






def safe_list(data, key):

    """
    Prevent Streamlit crashes
    when API returns missing fields
    """

    if not isinstance(data, dict):

        return []


    value = data.get(key, [])


    if isinstance(value, list):

        return value


    return []






def safe_dict(data, key):

    """
    Prevent:
    AttributeError:
    'str' object has no attribute get
    """

    if not isinstance(data, dict):

        return {}


    value = data.get(key, {})


    if isinstance(value, dict):

        return value


    return {}
