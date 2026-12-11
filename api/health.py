from fastapi import APIRouter

from datetime import datetime, timezone

import sqlite3

import os

import requests


# =====================================================
# AgentSOC-X Health Router
# =====================================================

router = APIRouter(

    prefix="/health",

    tags=["Health"]

)


# =====================================================
# Project Root
# =====================================================

PROJECT_ROOT = os.path.abspath(

    os.path.join(

        os.path.dirname(__file__),

        ".."

    )

)


# =====================================================
# Configuration
# =====================================================

DB_PATH = os.path.join(

    PROJECT_ROOT,

    "agentsocx.db"

)


OLLAMA_URL = (

    "http://127.0.0.1:11434"

)


WHATSAPP_URL = (

    "http://127.0.0.1:3000"

)


# Wazuh Manager API

WAZUH_URL = (

    "https://127.0.0.1:55000"

)


# If Wazuh API authentication is enabled,
# configure these through environment variables.

WAZUH_USERNAME = os.getenv(

    "WAZUH_USERNAME",

    "wazuh-wui"

)


WAZUH_PASSWORD = os.getenv(

    "WAZUH_PASSWORD",

    ""

)


# =====================================================
# Database Check
# =====================================================

def check_database():

    try:

        conn = sqlite3.connect(

            DB_PATH,

            timeout=3

        )


        cursor = conn.cursor()


        cursor.execute(

            "SELECT 1"

        )


        result = cursor.fetchone()


        conn.close()


        if result:

            return "ONLINE"


        return "OFFLINE"


    except Exception as e:

        print(

            "[HEALTH] Database check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# Ollama Check
# =====================================================

def check_llm():

    try:

        response = requests.get(

            f"{OLLAMA_URL}/api/tags",

            timeout=3

        )


        if response.status_code == 200:

            data = response.json()


            if "models" in data:

                return "ONLINE"


        return "OFFLINE"


    except Exception as e:

        print(

            "[HEALTH] Ollama check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# WhatsApp Gateway Check
# =====================================================

def check_whatsapp():

    try:

        response = requests.get(

            WHATSAPP_URL,

            timeout=3

        )


        # Any HTTP response means the server
        # is reachable and responding.

        if response.status_code < 500:

            return "ONLINE"


        return "OFFLINE"


    except requests.exceptions.ConnectionError:

        print(

            "[HEALTH] WhatsApp gateway unreachable"

        )


        return "OFFLINE"


    except Exception as e:

        print(

            "[HEALTH] WhatsApp check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# MITRE Knowledge Base Check
# =====================================================

def check_mitre():

    path = os.path.join(

        PROJECT_ROOT,

        "database",

        "mitre",

        "chroma_store"

    )


    if not os.path.exists(path):

        print(

            "[HEALTH] MITRE Chroma directory missing"

        )

        return "OFFLINE"


    if not os.path.isdir(path):

        print(

            "[HEALTH] MITRE Chroma path is not directory"

        )

        return "OFFLINE"


    try:

        files = os.listdir(path)


        if len(files) > 0:

            return "ONLINE"


        return "OFFLINE"


    except Exception as e:

        print(

            "[HEALTH] MITRE check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# Attack Graph Check
# =====================================================

def check_attack_graph():

    path = os.path.join(

        PROJECT_ROOT,

        "agents",

        "intelligence",

        "graph_agent",

        "attack_graph.pkl"

    )


    if not os.path.exists(path):

        print(

            "[HEALTH] Attack graph missing"

        )

        return "OFFLINE"


    if not os.path.isfile(path):

        return "OFFLINE"


    if os.path.getsize(path) == 0:

        print(

            "[HEALTH] Attack graph file empty"

        )

        return "OFFLINE"


    return "ONLINE"


# =====================================================
# ML Model Check
# =====================================================

def check_ml_model():

    path = os.path.join(

        PROJECT_ROOT,

        "agents",

        "intelligence",

        "ml_models",

        "risk_model.pkl"

    )


    if not os.path.exists(path):

        print(

            "[HEALTH] ML model missing"

        )

        return "OFFLINE"


    if not os.path.isfile(path):

        return "OFFLINE"


    if os.path.getsize(path) == 0:

        print(

            "[HEALTH] ML model file empty"

        )

        return "OFFLINE"


    return "ONLINE"


# =====================================================
# Wazuh Check
# =====================================================

def check_wazuh():

    try:

        response = requests.get(

            WAZUH_URL,

            verify=False,

            timeout=5

        )


        # Wazuh API responding with HTTP
        # means the service is reachable.

        if response.status_code < 500:

            return "ONLINE"


        return "OFFLINE"


    except requests.exceptions.ConnectionError:

        print(

            "[HEALTH] Wazuh API unreachable"

        )


        return "OFFLINE"


    except requests.exceptions.Timeout:

        print(

            "[HEALTH] Wazuh API timeout"

        )


        return "OFFLINE"


    except Exception as e:

        print(

            "[HEALTH] Wazuh check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# AgentSOC-X Worker Check
# =====================================================

def check_agent_worker():

    """

    Checks whether the alert queue
    and worker modules are importable.

    """


    try:

        from agents.alert_agent.alert_queue import (

            queue_size

        )


        queue_size()


        return "ONLINE"


    except Exception as e:

        print(

            "[HEALTH] Alert worker check failed:",

            e

        )


        return "OFFLINE"


# =====================================================
# Main Health Endpoint
# =====================================================

@router.get("")

def health_check():

    components = {

        "database":

        check_database(),


        "wazuh":

        check_wazuh(),


        "llm_reasoning":

        check_llm(),


        "mitre_engine":

        check_mitre(),


        "attack_graph":

        check_attack_graph(),


        "ml_model":

        check_ml_model(),


        "whatsapp_gateway":

        check_whatsapp(),


        "alert_worker":

        check_agent_worker()

    }


    failed = [

        name

        for name, status in components.items()

        if status != "ONLINE"

    ]


    if len(failed) == 0:

        overall = "HEALTHY"


    elif len(failed) < len(components):

        overall = "DEGRADED"


    else:

        overall = "OFFLINE"


    return {

        "service":

        "AgentSOC-X",


        "status":

        overall,


        "timestamp":

        datetime.now(

            timezone.utc

        ).isoformat(),


        "components":

        components,


        "failed_components":

        failed

    }
