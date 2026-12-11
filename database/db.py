import os
import sqlite3
from datetime import datetime, timezone


# =====================================================
# Database Configuration
# =====================================================

BASE_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        ".."
    )
)

DB_NAME = os.path.join(
    BASE_DIR,
    "agentsocx.db"
)


# =====================================================
# Connection
# =====================================================

def get_connection():
    conn = sqlite3.connect(
        DB_NAME,
        timeout=10
    )

    conn.row_factory = sqlite3.Row

    return conn


# =====================================================
# UTC Timestamp
# =====================================================

def utc_timestamp():
    return datetime.now(
        timezone.utc
    ).isoformat()


# =====================================================
# Generate Incident ID
# =====================================================

def generate_incident_id():

    date = datetime.now(
        timezone.utc
    ).strftime(
        "%Y%m%d"
    )

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT incident_id
            FROM incidents
            WHERE incident_id LIKE ?
            ORDER BY incident_id DESC
            LIMIT 1
            """,
            (
                f"INC-{date}-%",
            )
        )

        result = cursor.fetchone()

        if result:

            last_id = result["incident_id"]

            try:

                last_number = int(
                    last_id.split("-")[-1]
                )

                number = last_number + 1

            except (
                ValueError,
                IndexError
            ):

                number = 1

        else:

            number = 1

        return (
            f"INC-{date}-{str(number).zfill(4)}"
        )

    finally:

        conn.close()


# =====================================================
# Save Incident
# =====================================================

def save_incident(incident):

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO incidents
            (
                incident_id,
                timestamp,
                source_type,
                source_ip,
                username,
                event,
                risk_score,
                ml_risk_score,
                decision,
                mitre,
                analysis,
                llm_reasoning,
                related_nodes,
                campaign
            )

            VALUES
            (
                ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?
            )
            """,
            (
                incident.get(
                    "incident_id"
                ),

                incident.get(
                    "timestamp",
                    utc_timestamp()
                ),

                incident.get(
                    "source_type",
                    "WAZUH"
                ),

                incident.get(
                    "source_ip"
                ),

                incident.get(
                    "username"
                ),

                incident.get(
                    "event"
                ),

                incident.get(
                    "risk_score",
                    0
                ),

                incident.get(
                    "ml_risk_score",
                    0
                ),

                str(
                    incident.get(
                        "decision",
                        {}
                    )
                ),

                str(
                    incident.get(
                        "mitre",
                        []
                    )
                ),

                incident.get(
                    "analysis"
                ),

                incident.get(
                    "llm_reasoning",
                    incident.get(
                        "analysis"
                    )
                ),

                str(
                    incident.get(
                        "related_nodes",
                        []
                    )
                ),

                str(
                    incident.get(
                        "campaign",
                        {}
                    )
                )
            )
        )

        conn.commit()

    finally:

        conn.close()


# =====================================================
# Get All Incidents
# =====================================================

def get_all_incidents():

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM incidents
            ORDER BY id DESC
            """
        )

        rows = cursor.fetchall()

        return [
            dict(row)
            for row in rows
        ]

    finally:

        conn.close()


# =====================================================
# Get Latest Incident
# =====================================================

def get_latest_incident():

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM incidents
            ORDER BY id DESC
            LIMIT 1
            """
        )

        row = cursor.fetchone()

        if row:

            return dict(row)

        return None

    finally:

        conn.close()


# =====================================================
# Get Incident By ID
# =====================================================

def get_incident_by_id(
    incident_id
):

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM incidents
            WHERE incident_id = ?
            LIMIT 1
            """,
            (
                incident_id,
            )
        )

        row = cursor.fetchone()

        if row:

            return dict(row)

        return None

    finally:

        conn.close()


# =====================================================
# Save Response Action
# =====================================================

def save_response(response):

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            INSERT INTO response_actions
            (
                incident_id,
                action,
                target,
                risk_score,
                confidence,
                timestamp,
                execution_mode,
                status,
                rollback_action,
                rollback_status,
                error_reason
            )

            VALUES
            (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                response.get(
                    "incident_id"
                ),

                response.get(
                    "action"
                ),

                response.get(
                    "target"
                ),

                response.get(
                    "risk_score",
                    0
                ),

                response.get(
                    "confidence",
                    0.0
                ),

                response.get(
                    "timestamp",
                    utc_timestamp()
                ),

                response.get(
                    "execution_mode",
                    "SAFE_SIMULATION"
                ),

                response.get(
                    "status",
                    "pending"
                ),

                response.get(
                    "rollback_action"
                ),

                response.get(
                    "rollback_status"
                ),

                response.get(
                    "error_reason"
                )
            )
        )

        conn.commit()

    finally:

        conn.close()

# =====================================================
# Get All Responses
# =====================================================

def get_all_responses():

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM response_actions
            ORDER BY id DESC
            """
        )

        rows = cursor.fetchall()

        return [
            dict(row)
            for row in rows
        ]

    finally:

        conn.close()


# =====================================================
# Get Response By Incident
# =====================================================

def get_response_by_incident(
    incident_id
):

    conn = get_connection()

    try:

        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT *
            FROM response_actions
            WHERE incident_id = ?
            ORDER BY id DESC
            """,
            (
                incident_id,
            )
        )

        rows = cursor.fetchall()

        return [
            dict(row)
            for row in rows
        ]

    finally:

        conn.close()
