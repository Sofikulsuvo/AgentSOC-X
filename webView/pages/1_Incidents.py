#!/usr/bin/env python3

import json
import streamlit as st
import pandas as pd
import requests

API = "http://127.0.0.1:5000/api"

st.set_page_config(
    page_title="AgentSOC-X Response Actions",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Response Actions")
st.caption("AgentSOC-X response execution history")

def safe_json(value, default=None):
    if default is None:
        default = {}
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        value = value.strip()
        if not value:
            return default
        try:
            return json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return default
    return default

def get_value(row, *keys, default="N/A"):
    for key in keys:
        value = row.get(key)
        if value is not None and str(value).strip() != "":
            return value
    return default

# ------------------------------------------------------------
# LOAD RESPONSE ACTIONS
# ------------------------------------------------------------

try:
    response = requests.get(
        f"{API}/responses",
        timeout=10,
    )
    response.raise_for_status()
    data = response.json()
except Exception as exc:
    st.error(f"API Error: {exc}")
    st.stop()

responses = data.get("responses", [])

if not isinstance(responses, list):
    responses = []

if not responses:
    st.info("No response actions executed yet.")
    st.stop()

df = pd.DataFrame(responses)

# ------------------------------------------------------------
# NORMALIZE
# ------------------------------------------------------------

for col in [
    "incident_id",
    "action",
    "target",
    "status",
    "mode",
    "execution_mode",
    "timestamp",
    "risk_score",
    "confidence",
    "rollback_action",
    "rollback_status",
    "error_reason",
]:
    if col not in df.columns:
        df[col] = None

df["risk_score"] = pd.to_numeric(
    df["risk_score"],
    errors="coerce",
).fillna(0)

df["confidence"] = pd.to_numeric(
    df["confidence"],
    errors="coerce",
)

df["status_clean"] = (
    df["status"]
    .fillna("UNKNOWN")
    .astype(str)
    .str.upper()
)

# ------------------------------------------------------------
# KPI
# ------------------------------------------------------------

total = len(df)
successful = int((df["status_clean"] == "SUCCESS").sum())
failed = int(
    (~df["status_clean"].isin(
        ["SUCCESS", "COMPLETED", "EXECUTED"]
    )).sum()
)

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total Responses", total)

with col2:
    st.metric("Successful", successful)

with col3:
    st.metric("Failed / Other", failed)

with col4:
    avg_risk = df["risk_score"].mean() if total else 0
    st.metric("Average Risk", f"{avg_risk:.1f}")

st.divider()

# ------------------------------------------------------------
# RECENT TABLE
# ------------------------------------------------------------

st.subheader("📋 Recent Response Actions")

table = df[
    [
        "incident_id",
        "action",
        "target",
        "risk_score",
        "status_clean",
        "mode",
        "timestamp",
    ]
].copy()

table.columns = [
    "Incident ID",
    "Action",
    "Target",
    "Risk Score",
    "Status",
    "Execution Mode",
    "Timestamp",
]

st.dataframe(
    table,
    width="stretch",
    hide_index=True,
)

st.divider()

# ------------------------------------------------------------
# INCIDENT RESPONSE DETAIL
# ------------------------------------------------------------

st.subheader("🔎 Response Investigation")

incident_ids = [
    str(x)
    for x in df["incident_id"].dropna().unique()
]

selected_incident = st.selectbox(
    "Select Incident ID",
    incident_ids,
)

incident_rows = df[
    df["incident_id"].astype(str) == selected_incident
].copy()

if incident_rows.empty:
    st.info("No response records found for this incident.")
    st.stop()

# Latest response first
incident_rows = incident_rows.iloc[::-1]

latest = incident_rows.iloc[0].to_dict()

# ------------------------------------------------------------
# SUMMARY
# ------------------------------------------------------------

st.markdown(f"### Incident `{selected_incident}`")

c1, c2, c3, c4 = st.columns(4)

with c1:
    st.metric(
        "Risk Score",
        f"{float(latest.get('risk_score', 0)):.0f}",
    )

with c2:
    st.metric(
        "Action",
        str(get_value(latest, "action")),
    )

with c3:
    st.metric(
        "Target",
        str(get_value(latest, "target")),
    )

with c4:
    status = str(
        get_value(latest, "status", default="UNKNOWN")
    ).upper()

    if status in ["SUCCESS", "COMPLETED", "EXECUTED"]:
        st.success(status)
    elif status in ["FAILED", "ERROR"]:
        st.error(status)
    else:
        st.warning(status)

# ------------------------------------------------------------
# RESPONSE DETAILS
# ------------------------------------------------------------

left, right = st.columns(2)

with left:
    st.write("**Incident ID:**", selected_incident)
    st.write(
        "**Action:**",
        get_value(latest, "action"),
    )
    st.write(
        "**Target:**",
        get_value(latest, "target"),
    )
    st.write(
        "**Risk Score:**",
        get_value(latest, "risk_score"),
    )
    st.write(
        "**Confidence:**",
        get_value(latest, "confidence"),
    )

with right:
    st.write(
        "**Execution Mode:**",
        get_value(
            latest,
            "execution_mode",
            "mode",
        ),
    )
    st.write(
        "**Status:**",
        get_value(latest, "status"),
    )
    st.write(
        "**Timestamp:**",
        get_value(latest, "timestamp"),
    )
    st.write(
        "**Rollback Action:**",
        get_value(latest, "rollback_action"),
    )
    st.write(
        "**Rollback Status:**",
        get_value(latest, "rollback_status"),
    )

error_reason = get_value(
    latest,
    "error_reason",
    default="",
)

if error_reason not in ["", "N/A", None]:
    st.error(f"Error: {error_reason}")

st.divider()

# ------------------------------------------------------------
# FULL RESPONSE HISTORY FOR INCIDENT
# ------------------------------------------------------------

st.subheader("📜 Response History for This Incident")

history_table = incident_rows[
    [
        "incident_id",
        "action",
        "target",
        "risk_score",
        "confidence",
        "status_clean",
        "mode",
        "execution_mode",
        "timestamp",
        "rollback_action",
        "rollback_status",
        "error_reason",
    ]
].copy()

history_table.columns = [
    "Incident ID",
    "Action",
    "Target",
    "Risk Score",
    "Confidence",
    "Status",
    "Mode",
    "Execution Mode",
    "Timestamp",
    "Rollback Action",
    "Rollback Status",
    "Error Reason",
]

st.dataframe(
    history_table,
    width="stretch",
    hide_index=True,
)

st.divider()

# ------------------------------------------------------------
# RAW DATA
# ------------------------------------------------------------

with st.expander("📦 View Raw Response Data"):
    st.json(
        incident_rows.to_dict(orient="records")
    )

