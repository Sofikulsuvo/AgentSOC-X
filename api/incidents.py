from fastapi import APIRouter, HTTPException

from database.db import (
    get_all_incidents,
    get_latest_incident,
    get_incident_by_id,
)


# =====================================================
# Router
# =====================================================

router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
)


# =====================================================
# Get All Incidents
# =====================================================

@router.get("/")
def incidents():
    try:
        data = get_all_incidents()

        return {
            "status": "success",
            "total": len(data),
            "incidents": data,
        }

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve incidents: {str(e)}",
        )


# =====================================================
# Latest Incident
# IMPORTANT:
# Keep this BEFORE /{incident_id}
# =====================================================

@router.get("/latest")
def latest_incident():
    try:
        incident = get_latest_incident()

        if not incident:
            raise HTTPException(
                status_code=404,
                detail="No incidents found",
            )

        return {
            "status": "success",
            "incident": incident,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve latest incident: {str(e)}",
        )


# =====================================================
# Incident Details
# =====================================================

@router.get("/{incident_id}")
def get_incident(incident_id: str):
    try:
        incident = get_incident_by_id(
            incident_id
        )

        if not incident:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        return {
            "status": "success",
            "incident": incident,
        }

    except HTTPException:
        raise

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve incident: {str(e)}",
        )
