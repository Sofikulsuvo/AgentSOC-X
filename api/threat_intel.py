from fastapi import APIRouter, HTTPException
import ipaddress


from agents.intelligence.threat_agent.intel_lookup import (
    enrich_ip
)





router = APIRouter(

    prefix="/threat",

    tags=["Threat Intelligence"]

)







@router.get("/{ip}")
def threat_lookup(

    ip: str

):


    try:


        # Validate IP

        ipaddress.ip_address(ip)




        result = enrich_ip(

            ip

        )



        return {


            "status":

            "success",



            "ip":

            ip,



            "threat_intelligence":

            result


        }





    except ValueError:


        raise HTTPException(

            status_code=400,

            detail="Invalid IP address"

        )





    except Exception as e:


        raise HTTPException(

            status_code=500,

            detail=str(e)

        )
