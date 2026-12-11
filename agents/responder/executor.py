from datetime import datetime, timezone

# =====================================================
# AgentSOC-X Firewall Integration
# =====================================================

from agents.responder.integrations.firewall.firewall import (
    block_ip as firewall_block_ip
)


# =====================================================
# UTC Timestamp
# =====================================================

def utc_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()


# =====================================================
# AgentSOC-X Response Executor
# =====================================================

def execute_response(incident):

    """
    Execute the response selected by the Decision Engine.

    Supported actions:

        block_ip
        monitor
        log_only

    Output matches the response_actions database schema.
    """

    decision = incident.get(
        "decision",
        {}
    )

    if not isinstance(
        decision,
        dict
    ):
        decision = {}

    action = decision.get(
        "action",
        "log_only"
    )

    # =================================================
    # Determine Target
    # =================================================

    if action == "block_ip":

        target = incident.get(
            "source_ip"
        )

    elif action in {
        "disable_account",
        "force_password_change",
        "enable_mfa"
    }:

        target = incident.get(
            "username"
        )

    else:

        target = (
            incident.get(
                "source_ip"
            )
            or
            incident.get(
                "username"
            )
        )

    # =================================================
    # Console
    # =================================================

    print()
    print("======================")
    print("[+] RESPONSE EXECUTOR")
    print("======================")

    print(
        "[+] Action:",
        action
    )

    print(
        "[+] Target:",
        target
    )

    # =================================================
    # Initial State
    # =================================================

    status = "SUCCESS"

    error_reason = None

    # =================================================
    # Execute Action
    # =================================================

    try:

        # =============================================
        # Block IP
        # =============================================

        if action == "block_ip":

            if not target:

                raise ValueError(
                    "No source IP available for block_ip"
                )

            result = firewall_block_ip(
                target
            )

            if not isinstance(
                result,
                dict
            ):

                raise RuntimeError(
                    "Firewall returned invalid result"
                )

            if result.get(
                "status"
            ) != "SUCCESS":

                status = "FAILED"

                error_reason = result.get(
                    "output",
                    "Firewall block failed"
                )

        # =============================================
        # Monitor
        # =============================================

        elif action == "monitor":

            result = monitor_target(
                target
            )

            if result.get(
                "status"
            ) != "SUCCESS":

                status = "FAILED"

                error_reason = (
                    "Monitoring action failed"
                )

        # =============================================
        # Log Only
        # =============================================

        elif action == "log_only":

            result = log_only(
                target
            )

            if result.get(
                "status"
            ) != "SUCCESS":

                status = "FAILED"

                error_reason = (
                    "Logging action failed"
                )

        # =============================================
        # Account Actions
        # =============================================

        elif action in {
            "disable_account",
            "force_password_change",
            "enable_mfa"
        }:

            # These are not implemented by this
            # executor yet.
            #
            # Do NOT pretend they were executed.

            status = "PENDING_VERIFICATION"

            error_reason = (
                "Account action requires "
                "identity verification and "
                "dedicated identity integration."
            )

        # =============================================
        # Unknown Action
        # =============================================

        else:

            status = "FAILED"

            error_reason = (
                f"Unsupported action: {action}"
            )

    except Exception as e:

        status = "FAILED"

        error_reason = str(
            e
        )

    # =================================================
    # Response Object
    # =================================================

    response = {

        "incident_id":
            incident.get(
                "incident_id"
            ),

        "action":
            action,

        "target":
            target,

        "risk_score":
            incident.get(
                "risk_score",
                0
            ),

        "confidence":
            decision.get(
                "confidence",
                0.0
            ),

        "priority":
            decision.get(
                "priority",
                "unknown"
            ),

        "timestamp":
            utc_timestamp(),

        "execution_mode":
            "AUTONOMOUS",

        "status":
            status,

        "rollback_action":
            None,

        "rollback_status":
            "PENDING",

        "error_reason":
            error_reason
    }

    # =================================================
    # Console Result
    # =================================================

    print(
        "[+] Response Result:",
        response
    )

    return response


# =====================================================
# Supporting Actions
# =====================================================

def monitor_target(target):

    print(
        "[SOC] Monitoring target:",
        target
    )

    return {

        "status":
            "SUCCESS",

        "action":
            "monitor",

        "target":
            target

    }


def log_only(target):

    print(
        "[SOC] Logging only:",
        target
    )

    return {

        "status":
            "SUCCESS",

        "action":
            "log_only",

        "target":
            target

    }
