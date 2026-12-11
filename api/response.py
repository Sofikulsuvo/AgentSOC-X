from fastapi import APIRouter, HTTPException
from pydantic import BaseModel



from database.db import (

    get_all_responses,

    get_response_by_incident,

    save_response,

    get_incident_by_id

)



from agents.responder.executor import (

    execute_response

)



from agents.responder.rollback import (

    rollback_action,

    unblock_ip

)







router = APIRouter(

    prefix="/responses",

    tags=["Response"]

)







# =====================================================
# REQUEST MODELS
# =====================================================


class ExecuteRequest(BaseModel):

    incident_id: str






class RollbackRequest(BaseModel):

    incident_id: str






class IPActionRequest(BaseModel):

    ip: str







# =====================================================
# GET ALL RESPONSE HISTORY
# =====================================================


@router.get("")
def list_responses():


    try:


        responses = get_all_responses()



        return {


            "status":

            "success",



            "total":

            len(responses),



            "responses":

            responses


        }



    except Exception as e:



        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# GET RESPONSE BY INCIDENT
# =====================================================


@router.get("/{incident_id}")
def response_details(

    incident_id:str

):


    try:


        response = get_response_by_incident(

            incident_id

        )



        if not response:


            raise HTTPException(

                status_code=404,

                detail="Response not found"

            )





        return {


            "status":

            "success",



            "incident_id":

            incident_id,



            "response":

            response


        }



    except HTTPException:

        raise



    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# MANUAL RESPONSE EXECUTION
# =====================================================


@router.post("/execute")
def execute_manual_response(

    request:ExecuteRequest

):


    try:



        incident = get_incident_by_id(

            request.incident_id

        )



        if not incident:


            raise HTTPException(

                status_code=404,

                detail="Incident not found"

            )






        result = execute_response(

            incident

        )




        save_response(

            result

        )






        return {


            "status":

            "success",



            "message":

            "Response executed",



            "response":

            result


        }




    except HTTPException:

        raise



    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# ROLLBACK RESPONSE
# =====================================================


@router.post("/rollback")
def rollback_response(

    request:RollbackRequest

):


    try:



        incident = get_incident_by_id(

            request.incident_id

        )



        if not incident:


            raise HTTPException(

                status_code=404,

                detail="Incident not found"

            )







        result = rollback_action(

            incident

        )





        save_response(

            result

        )







        return {


            "status":

            "success",



            "message":

            "Rollback completed",



            "rollback":

            result


        }





    except HTTPException:

        raise



    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# WHATSAPP DIRECT BLOCK ACTION
# =====================================================


@router.post("/block")
def whatsapp_block_ip(

    request:IPActionRequest

):


    try:



        incident = {


            "incident_id":

            "WHATSAPP-MANUAL",



            "source_ip":

            request.ip,



            "risk_score":

            90,



            "decision":{


                "action":

                "block_ip",



                "priority":

                "high"


            }


        }





        result = execute_response(

            incident

        )





        save_response(

            result

        )







        return {


            "status":

            "success",



            "message":

            f"IP {request.ip} blocked",



            "response":

            result


        }




    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )









# =====================================================
# WHATSAPP DIRECT UNBLOCK ACTION
# =====================================================


@router.post("/unblock")
def whatsapp_unblock_ip(

    request:IPActionRequest

):


    try:



        result = unblock_ip(

            request.ip

        )





        return {


            "status":

            "success",



            "message":

            f"IP {request.ip} unblocked",



            "response":

            result


        }





    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )
