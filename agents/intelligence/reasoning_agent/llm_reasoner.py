# =====================================================
# AgentSOC-X
# FAST LLM SECURITY REASONING ENGINE
# =====================================================

import json
import re
import time

from ollama import chat


# =====================================================
# CONFIG
# =====================================================

MODEL = "llama3.2:3b"

KEEP_ALIVE = "10m"

TEMPERATURE = 0.0

# Keep generation small for fast SOC reasoning.
NUM_PREDICT = 220


# =====================================================
# ALLOWED ACTIONS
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
# IDENTITY VERIFICATION
# =====================================================

IDENTITY_REQUIRED = {
    "disable_account",
    "force_password_change",
    "enable_mfa",
}


# =====================================================
# HUMAN APPROVAL
# =====================================================

APPROVAL_REQUIRED = {
    "block_ip",
    "disable_account",
    "force_password_change",
    "enable_mfa",
}


# =====================================================
# MAIN
# =====================================================

def analyze_alert(context):

    start = time.perf_counter()

    if not isinstance(context, dict):
        context = {}

    alert = context.get(
        "alert",
        {}
    )

    threat = context.get(
        "threat_intelligence",
        {}
    )

    mitre = context.get(
        "mitre_context",
        []
    )

    campaign = context.get(
        "campaign",
        {}
    )

    # =================================================
    # ML RISK
    # =================================================

    ml_score = context.get(
        "ml_risk_score",
        context.get(
            "risk_score",
            0
        )
    )

    risk_score = context.get(
        "risk_score",
        ml_score
    )

    # ML risk is now the authoritative risk score.
    try:

        ml_score = float(
            ml_score
        )

    except Exception:

        ml_score = 0.0

    try:

        risk_score = float(
            risk_score
        )

    except Exception:

        risk_score = ml_score

    ml_score = max(
        0.0,
        min(
            ml_score,
            100.0
        )
    )

    risk_score = max(
        0.0,
        min(
            risk_score,
            100.0
        )
    )

    # =================================================
    # VERY SMALL CONTEXT
    # =================================================

    compact = {

        "event":
        alert.get(
            "event"
        ),

        "source_ip":
        alert.get(
            "source_ip"
        ),

        "username":
        alert.get(
            "username"
        ),

        "attempts":
        alert.get(
            "attempts",
            alert.get(
                "failed_attempts",
                0
            )
        ),

        "unique_users":
        alert.get(
            "unique_users"
        ),

        "abuse_score":
        threat.get(
            "abuseipdb",
            {}
        ).get(
            "abuse_score",
            0
        ),

        "vt_malicious":
        threat.get(
            "virustotal",
            {}
        ).get(
            "malicious",
            0
        ),

        "campaign_count":
        campaign.get(
            "incident_count",
            0
        )
        if isinstance(
            campaign,
            dict
        )
        else 0,

        # ML is the source of risk.
        "ml_risk_score":
        ml_score,

        "risk_score":
        risk_score,

        "mitre":
        _compact_mitre(
            mitre
        )
    }

    # =================================================
    # FAST PROMPT
    # =================================================

    prompt = f"""
You are AgentSOC-X Security Reasoning Engine.

Analyze the supplied security alert.

IMPORTANT RULES:

1. Do NOT calculate the risk score.
2. Do NOT modify the supplied risk score.
3. The supplied ML risk score is authoritative.
4. Explain the supplied risk score using only the provided evidence.
5. Do NOT invent evidence.
6. Do NOT execute any action.
7. Only propose actions.
8. Account-related actions require identity verification.
9. Response actions requiring approval must be marked accordingly.
10. Return ONLY valid JSON.

The ML risk score is:

{risk_score}

Required JSON format:

{{
  "attack_type": "string",
  "severity": "Low|Medium|High|Critical",
  "confidence": 0.0,
  "risk_explanation": "short explanation",
  "actions": [
    {{
      "type": "log_only|monitor|block_ip|disable_account|force_password_change|enable_mfa",
      "target": "string",
      "reason": "short reason",
      "requires_identity_verification": false,
      "requires_human_approval": false
    }}
  ]
}}

ALERT:

{json.dumps(
    compact,
    separators=(",", ":")
)}
"""

    # =================================================
    # OLLAMA
    # =================================================

    try:

        response = chat(

            model=MODEL,

            messages=[

                {
                    "role": "system",
                    "content": (
                        "AgentSOC-X. "
                        "Fast cybersecurity reasoning. "
                        "JSON only. "
                        "Never calculate risk. "
                        "Never execute actions."
                    )
                },

                {
                    "role": "user",
                    "content": prompt
                }

            ],

            options={

                "temperature":
                TEMPERATURE,

                "num_predict":
                NUM_PREDICT,

                "top_k":
                20,

                "top_p":
                0.8

            },

            keep_alive=KEEP_ALIVE
        )

        # =================================================
        # GET RESPONSE
        # =================================================

        try:

            content = response.message.content

        except AttributeError:

            content = (
                response[
                    "message"
                ][
                    "content"
                ]
            )

        # =================================================
        # PARSE JSON
        # =================================================

        result = parse_json(
            content
        )

        if result is None:

            print(
                "[!] Invalid LLM JSON"
            )

            return fallback_analysis(
                context,
                "Invalid JSON"
            )

        # =================================================
        # VALIDATE
        # =================================================

        result = validate_result(
            result,
            alert
        )

        elapsed = (
            time.perf_counter()
            - start
        ) * 1000

        result[
            "llm_execution_time_ms"
        ] = round(
            elapsed,
            3
        )

        # Preserve authoritative ML score.
        result[
            "ml_risk_score"
        ] = round(
            ml_score,
            2
        )

        result[
            "risk_score"
        ] = round(
            risk_score,
            2
        )

        print(
            "[+] AI Security Reasoning:",
            f"{elapsed:.2f} ms"
        )

        return result

    except Exception as e:

        elapsed = (
            time.perf_counter()
            - start
        ) * 1000

        print(
            "[!] LLM Error:",
            e
        )

        print(
            "[!] LLM fallback:",
            f"{elapsed:.2f} ms"
        )

        return fallback_analysis(
            context,
            str(e)
        )


# =====================================================
# JSON PARSER
# =====================================================

def parse_json(content):

    if not isinstance(
        content,
        str
    ):

        return None

    text = content.strip()

    # Remove markdown JSON fences.
    text = re.sub(
        r"^```json\s*",
        "",
        text,
        flags=re.IGNORECASE
    )

    text = re.sub(
        r"^```\s*",
        "",
        text
    )

    text = re.sub(
        r"\s*```$",
        "",
        text
    )

    text = text.strip()

    # -------------------------------------------------
    # Direct JSON
    # -------------------------------------------------

    try:

        return json.loads(
            text
        )

    except Exception:

        pass

    # -------------------------------------------------
    # JSON embedded inside response
    # -------------------------------------------------

    start = text.find(
        "{"
    )

    end = text.rfind(
        "}"
    )

    if start == -1 or end == -1:

        return None

    try:

        return json.loads(
            text[
                start:end + 1
            ]
        )

    except Exception:

        return None


# =====================================================
# VALIDATE RESULT
# =====================================================

def validate_result(
    result,
    alert
):

    if not isinstance(
        result,
        dict
    ):

        return fallback_analysis(
            {
                "alert": alert
            },
            "Invalid result"
        )

    # =================================================
    # SEVERITY
    # =================================================

    severity = result.get(
        "severity",
        "Medium"
    )

    if severity not in {
        "Low",
        "Medium",
        "High",
        "Critical"
    }:

        severity = "Medium"

    # =================================================
    # CONFIDENCE
    # =================================================

    try:

        confidence = float(
            result.get(
                "confidence",
                0
            )
        )

    except Exception:

        confidence = 0.0

    confidence = max(
        0.0,
        min(
            1.0,
            confidence
        )
    )

    # =================================================
    # ACTIONS
    # =================================================

    actions = []

    raw_actions = result.get(
        "actions",
        []
    )

    if not isinstance(
        raw_actions,
        list
    ):

        raw_actions = []

    for action in raw_actions:

        validated = validate_action(
            action,
            alert
        )

        if validated:

            actions.append(
                validated
            )

    # =================================================
    # SAFE FALLBACK ACTION
    # =================================================

    if not actions:

        actions.append({

            "type":
            "log_only",

            "target":
            "",

            "reason":
            "No validated action.",

            "requires_identity_verification":
            False,

            "requires_human_approval":
            False,

            "execution_status":
            "PENDING"

        })

    return {

        "attack_type":
        str(
            result.get(
                "attack_type",
                "Unknown"
            )
        ),

        "severity":
        severity,

        "confidence":
        confidence,

        "risk_explanation":
        str(
            result.get(
                "risk_explanation",
                ""
            )
        ),

        "actions":
        actions,

        "execution_status":
        "PROPOSAL_ONLY",

        "execution_authority":
        "POLICY_ENGINE"

    }


# =====================================================
# ACTION VALIDATION
# =====================================================

def validate_action(
    action,
    alert
):

    if not isinstance(
        action,
        dict
    ):

        return None

    action_type = action.get(
        "type"
    )

    target = str(
        action.get(
            "target",
            ""
        )
    ).strip()

    reason = str(
        action.get(
            "reason",
            ""
        )
    ).strip()

    # =================================================
    # ACTION TYPE
    # =================================================

    if action_type not in ALLOWED_ACTIONS:

        print(
            "[!] Unknown LLM action:",
            action_type
        )

        return None

    # =================================================
    # IP VALIDATION
    # =================================================

    if action_type == "block_ip":

        alert_ip = alert.get(
            "source_ip"
        )

        if not alert_ip:

            print(
                "[!] block_ip rejected:"
                " no source IP"
            )

            return None

        if target != str(
            alert_ip
        ):

            print(
                "[!] block_ip rejected:"
                " target mismatch"
            )

            return None

    # =================================================
    # ACCOUNT VALIDATION
    # =================================================

    if action_type in IDENTITY_REQUIRED:

        username = alert.get(
            "username"
        )

        if not username:

            print(
                "[!] Account action rejected:"
                " no username"
            )

            return None

        if target != str(
            username
        ):

            print(
                "[!] Account action rejected:"
                " username mismatch"
            )

            return None

    return {

        "type":
        action_type,

        "target":
        target,

        "reason":
        reason,

        "requires_identity_verification":
        action_type in IDENTITY_REQUIRED,

        "requires_human_approval":
        action_type in APPROVAL_REQUIRED,

        "execution_status":
        "PENDING_VERIFICATION"

    }


# =====================================================
# MITRE COMPRESSION
# =====================================================

def _compact_mitre(mitre):

    if not isinstance(
        mitre,
        list
    ):

        return []

    result = []

    for item in mitre[:3]:

        if not isinstance(
            item,
            dict
        ):

            continue

        result.append({

            "id":
            item.get(
                "technique_id"
            ),

            "name":
            item.get(
                "name"
            )

        })

    return result


# =====================================================
# FAST FALLBACK
# =====================================================

def fallback_analysis(
    context,
    error
):

    alert = context.get(
        "alert",
        {}
    )

    # ML score is now authoritative.
    risk_score = context.get(
        "risk_score",
        context.get(
            "ml_risk_score",
            0
        )
    )

    try:

        risk_score = float(
            risk_score
        )

    except Exception:

        risk_score = 0.0

    risk_score = max(
        0.0,
        min(
            risk_score,
            100.0
        )
    )

    # =================================================
    # Severity
    # =================================================

    if risk_score >= 90:

        severity = "Critical"

    elif risk_score >= 70:

        severity = "High"

    elif risk_score >= 40:

        severity = "Medium"

    else:

        severity = "Low"

    return {

        "attack_type":
        alert.get(
            "event",
            "Unknown"
        ),

        "severity":
        severity,

        "confidence":
        0.0,

        "risk_explanation":
        (
            "LLM unavailable. "
            "The ML risk score remains authoritative."
        ),

        "ml_risk_score":
        round(
            risk_score,
            2
        ),

        "risk_score":
        round(
            risk_score,
            2
        ),

        "actions": [

            {

                "type":
                "log_only",

                "target":
                "",

                "reason":
                (
                    "LLM unavailable; "
                    "safe fallback used."
                ),

                "requires_identity_verification":
                False,

                "requires_human_approval":
                False,

                "execution_status":
                "SAFE_FALLBACK"

            }

        ],

        "execution_status":
        "FALLBACK",

        "execution_authority":
        "POLICY_ENGINE",

        "llm_error":
        str(error)

    }
