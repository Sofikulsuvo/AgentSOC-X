from datetime import datetime, timedelta


# =====================================================
# AgentSOC-X Decision & Authorization Engine
# =====================================================
#
# FINAL POLICY
#
# log_only
#     -> automatic
#
# monitor
#     -> automatic
#
# force_password_change
#     -> automatic AFTER independent user verification
#
# enable_mfa
#     -> automatic AFTER independent user verification
#
# block_ip
#     -> temporary automatic containment
#     -> independent user/owner verification REQUIRED
#
# disable_account
#     -> temporary automatic containment
#     -> independent user/owner verification REQUIRED
#
# IMPORTANT
# -----------------------------------------------------
# LLM = recommendation only
# Decision Engine = authorization
# Executor = execution
#
# The LLM NEVER:
#     - verifies identity
#     - approves verification
#     - selects TTL
#     - bypasses policy
#     - directly executes actions
#
# =====================================================


# =====================================================
# Allowed Actions
# =====================================================

ALLOWED_ACTIONS = {
    "log_only",
    "monitor",
    "block_ip",
    "disable_account",
    "force_password_change",
    "enable_mfa",
}


# =====================================================
# Actions Requiring Independent Verification
# =====================================================

VERIFICATION_REQUIRED_ACTIONS = {
    "block_ip",
    "disable_account",
    "force_password_change",
    "enable_mfa",
}


# =====================================================
# Temporary Containment Actions
# =====================================================

TEMPORARY_ACTIONS = {
    "block_ip",
    "disable_account",
}


# =====================================================
# Rollback Actions
# =====================================================

ROLLBACK_ACTIONS = {
    "block_ip": "unblock_ip",
    "disable_account": "enable_account",
}


# =====================================================
# Automatic TTL Policy
#
# LLM NEVER selects TTL.
# =====================================================

TEMPORARY_TTL_MINUTES = {
    "critical": 60,
    "high": 30,
    "medium": 15,
    "low": 5,
}


# =====================================================
# Risk Thresholds
# =====================================================

CRITICAL_RISK = 90
HIGH_RISK = 60
MEDIUM_RISK = 40


# =====================================================
# Determine Priority
# =====================================================

def get_priority(risk_score):

    if risk_score >= CRITICAL_RISK:
        return "critical"

    elif risk_score >= HIGH_RISK:
        return "high"

    elif risk_score >= MEDIUM_RISK:
        return "medium"

    return "low"


# =====================================================
# Normalize Risk
# =====================================================

def normalize_risk(risk_score):

    try:
        risk_score = float(risk_score)

    except Exception:
        risk_score = 0.0

    return max(
        0.0,
        min(
            risk_score,
            100.0
        )
    )


# =====================================================
# Validate LLM Action
# =====================================================

def validate_llm_action(llm_decision):

    if not isinstance(
        llm_decision,
        dict
    ):
        return "log_only"

    action = llm_decision.get(
        "action",
        "log_only"
    )

    if action not in ALLOWED_ACTIONS:

        print(
            "[!] Invalid LLM action:",
            action
        )

        return "log_only"

    return action


# =====================================================
# Get LLM Reason
# =====================================================

def get_llm_reason(llm_decision):

    if not isinstance(
        llm_decision,
        dict
    ):
        return (
            "No valid LLM recommendation."
        )

    return str(
        llm_decision.get(
            "reason",
            "Risk based decision."
        )
    )


# =====================================================
# Policy Selection
# =====================================================

def select_policy_action(
    llm_action,
    risk_score
):

    # =================================================
    # LOW RISK
    # =================================================

    if risk_score < MEDIUM_RISK:

        if llm_action in {
            "log_only",
            "monitor",
        }:
            return llm_action

        return "log_only"


    # =================================================
    # MEDIUM RISK
    # =================================================

    if risk_score < HIGH_RISK:

        if llm_action in {
            "log_only",
            "monitor",
        }:
            return llm_action

        return "monitor"


    # =================================================
    # HIGH / CRITICAL
    # =================================================

    if risk_score >= HIGH_RISK:

        if llm_action in ALLOWED_ACTIONS:
            return llm_action

        return "monitor"

    return "monitor"


# =====================================================
# Temporary Containment
# =====================================================

def create_temporary_containment(
    action,
    priority
):

    if action not in TEMPORARY_ACTIONS:

        return {
            "temporary": False,
            "duration_minutes": None,
            "started_at": None,
            "expires_at": None,
            "rollback_action": None,
        }

    ttl = TEMPORARY_TTL_MINUTES.get(
        priority,
        TEMPORARY_TTL_MINUTES["medium"]
    )

    now = datetime.utcnow()

    expires_at = (
        now
        + timedelta(
            minutes=ttl
        )
    )

    return {
        "temporary": True,
        "duration_minutes": ttl,
        "started_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
        "rollback_action": ROLLBACK_ACTIONS.get(
            action
        ),
    }


# =====================================================
# Decision Engine
# =====================================================

def decide_action(
    llm_decision,
    risk_score,
    user_verified=False,
    verification_method=None,
    verification_id=None,
    simulation=True
):

    """
    Final AgentSOC-X policy decision.

    LLM:
        Recommendation only.

    Decision Engine:
        Authorization.

    Executor:
        Actual execution.
    """

    print(
        "[+] Decision Engine"
    )

    # =================================================
    # Risk
    # =================================================

    risk_score = normalize_risk(
        risk_score
    )

    # =================================================
    # Priority
    # =================================================

    priority = get_priority(
        risk_score
    )

    # =================================================
    # LLM Recommendation
    # =================================================

    llm_action = validate_llm_action(
        llm_decision
    )

    llm_reason = get_llm_reason(
        llm_decision
    )

    # =================================================
    # Policy Action
    # =================================================

    action = select_policy_action(
        llm_action,
        risk_score
    )

    # =================================================
    # Verification Requirement
    # =================================================

    requires_verification = (
        action
        in VERIFICATION_REQUIRED_ACTIONS
    )

    # =================================================
    # Verification Status
    # =================================================

    if not requires_verification:

        verification_status = (
            "NOT_REQUIRED"
        )

    elif user_verified:

        verification_status = (
            "VERIFIED"
        )

    else:

        verification_status = (
            "PENDING"
        )

    # =================================================
    # Validate Independent Verification
    # =================================================

    verification_valid = False

    if requires_verification:

        verification_valid = bool(
            user_verified
            and verification_id
            and verification_method
        )

    else:

        verification_valid = True

    # =================================================
    # Temporary Containment
    # =================================================

    containment = create_temporary_containment(
        action,
        priority
    )

    # =================================================
    # Execution Authorization
    # =================================================

    if action in {
        "log_only",
        "monitor",
    }:

        execution_status = (
            "AUTHORIZED"
        )

    elif not verification_valid:

        execution_status = (
            "BLOCKED_USER_VERIFICATION"
        )

    elif action in TEMPORARY_ACTIONS:

        if simulation:

            execution_status = (
                "SAFE_SIMULATION"
            )

        else:

            execution_status = (
                "AUTHORIZED_EXECUTION"
            )

    elif action in {
        "force_password_change",
        "enable_mfa",
    }:

        if simulation:

            execution_status = (
                "SAFE_SIMULATION"
            )

        else:

            execution_status = (
                "AUTHORIZED_EXECUTION"
            )

    else:

        execution_status = (
            "BLOCKED_POLICY"
        )

    # =================================================
    # Policy Reason
    # =================================================

    if action == "block_ip":

        reason = (
            "Temporary IP containment is permitted "
            "after independent user/owner verification. "
            "Automatic rollback is scheduled."
        )

    elif action == "disable_account":

        reason = (
            "Temporary account containment is permitted "
            "after independent user/owner verification. "
            "Automatic account restoration is scheduled."
        )

    elif action == "force_password_change":

        reason = (
            "Password change is automatically enforced "
            "after independent user/owner verification."
        )

    elif action == "enable_mfa":

        reason = (
            "MFA enablement is automatically enforced "
            "after independent user/owner verification."
        )

    elif action == "monitor":

        reason = (
            "Incident requires monitoring under "
            "AgentSOC-X risk policy."
        )

    else:

        reason = llm_reason

    # =================================================
    # Final Decision
    # =================================================

    decision = {

        "action": action,

        "priority": priority,

        "risk_score": risk_score,

        "reason": reason,

        # ---------------------------------------------
        # LLM
        # ---------------------------------------------

        "llm_recommendation": llm_action,

        "llm_reason": llm_reason,

        # ---------------------------------------------
        # Verification
        # ---------------------------------------------

        "requires_user_verification":
            requires_verification,

        "user_verification_status":
            verification_status,

        "verification_method":
            verification_method
            if verification_valid
            else None,

        "verification_id":
            verification_id
            if verification_valid
            else None,

        # ---------------------------------------------
        # Containment
        # ---------------------------------------------

        "temporary":
            containment["temporary"],

        "duration_minutes":
            containment["duration_minutes"],

        "started_at":
            containment["started_at"],

        "expires_at":
            containment["expires_at"],

        "rollback_action":
            containment["rollback_action"],

        # ---------------------------------------------
        # Execution
        # ---------------------------------------------

        "execution_status":
            execution_status,

        "execution_authority":
            "RESPONSE_EXECUTOR",

        "simulation":
            simulation,
    }

    # =================================================
    # Console
    # =================================================

    print(
        "[DECISION] Action:",
        action
    )

    print(
        "[DECISION] Priority:",
        priority
    )

    print(
        "[DECISION] Risk:",
        risk_score
    )

    print(
        "[DECISION] Verification:",
        verification_status
    )

    print(
        "[DECISION] Execution:",
        execution_status
    )

    if containment["temporary"]:

        print(
            "[DECISION] Temporary: YES"
        )

        print(
            "[DECISION] TTL:",
            containment["duration_minutes"],
            "minutes"
        )

        print(
            "[DECISION] Rollback:",
            containment["rollback_action"]
        )

    else:

        print(
            "[DECISION] Temporary: NO"
        )

    return decision
