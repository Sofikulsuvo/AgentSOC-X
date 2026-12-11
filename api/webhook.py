from fastapi import FastAPI, HTTPException
from contextlib import asynccontextmanager
import threading



# =====================================================
# AgentSOC-X Alert Processing
# =====================================================

from agents.alert_agent.alert_parser import (
    parse_wazuh_alert
)


from agents.alert_agent.alert_queue import (
    enqueue_alert,
    queue_size
)


from agents.alert_agent.worker import (
    start_worker
)





# =====================================================
# API Routers
# =====================================================

from api.incidents import (
    router as incident_router
)


from api.investigation import (
    router as investigation_router
)


from api.threat_intel import (
    router as threat_router
)


from api.graph import (
    router as graph_router
)


from api.response import (
    router as response_router
)


from api.soc_commands import (
    router as soc_router
)


from api.health import (
    router as health_router
)





# =====================================================
# Background Worker
# =====================================================


def launch_worker():


    worker_thread = threading.Thread(

        target=start_worker,

        daemon=True

    )


    worker_thread.start()



    print(
        "[+] AgentSOC-X Worker Thread Started"
    )








# =====================================================
# FastAPI Lifespan
# =====================================================


@asynccontextmanager
async def lifespan(app: FastAPI):


    launch_worker()


    yield



    print(
        "[+] AgentSOC-X Shutdown"
    )








# =====================================================
# FastAPI Application
# =====================================================


app = FastAPI(

    title="AgentSOC-X",

    description="Agentic AI SOC Platform",

    version="1.0",

    lifespan=lifespan

)








# =====================================================
# Router Registration
# =====================================================


app.include_router(

    incident_router,

    prefix="/api"

)



app.include_router(

    investigation_router,

    prefix="/api"

)



app.include_router(

    threat_router,

    prefix="/api"

)



app.include_router(

    graph_router,

    prefix="/api"

)



app.include_router(

    response_router,

    prefix="/api"

)



app.include_router(

    soc_router,

    prefix="/api"

)



app.include_router(

    health_router,

    prefix="/api"

)









# =====================================================
# Home
# =====================================================


@app.get("/")
def home():


    return {


        "status":

        "running",


        "service":

        "AgentSOC-X",


        "version":

        "1.0"


    }









# =====================================================
# Wazuh Alert Receiver
# =====================================================


@app.post("/alert")
def receive_alert(alert: dict):


    try:


        print(
            "\n=========================="
        )


        print(
            "[+] Wazuh Alert Received"
        )


        print(
            "=========================="
        )



        print(
            "\nRAW ALERT"
        )


        print(alert)







        # =============================================
        # Normalize Alert
        # =============================================


        normalized_alert = parse_wazuh_alert(

            alert

        )



        print(
            "\nPARSED ALERT"
        )


        print(
            normalized_alert
        )







        # =============================================
        # Queue Alert
        # =============================================


        enqueue_alert(

            normalized_alert

        )



        print(

            "[QUEUE] Current Size:",

            queue_size()

        )








        return {


            "status":

            "queued",



            "message":

            "Alert added to AgentSOC-X processing queue",



            "queue_size":

            queue_size()


        }








    except Exception as e:



        print(

            "[!] Webhook Error:",

            e

        )


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# WhatsApp Bot Health
# =====================================================


@app.get("/api/bot/test")
def bot_test():


    return {


        "status":

        "ready",



        "service":

        "AgentSOC-X WhatsApp SOC Interface",



        "soc_api":

        "/api/soc/chat",



        "response_api":

        "/api/responses",



        "commands":

        [

            "/incident",

            "/investigate <IP>",

            "/threat <IP>",

            "/campaign",

            "/block <IP>",

            "/unblock <IP>",

            "/rollback <INC-ID>",

            "/status"

        ]

    }
