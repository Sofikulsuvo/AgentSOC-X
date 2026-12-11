import streamlit as st
import pandas as pd

from api_client import get_incidents


st.set_page_config(
    page_title="AgentSOC-X",
    layout="wide"
)


st.title("🛡 AgentSOC-X SOC Dashboard")


# =========================
# Load Incident Data
# =========================

data = get_incidents()

incidents = data.get(
    "incidents",
    []
)


if len(incidents) == 0:

    st.info(
        "No incidents available"
    )

    st.stop()



df = pd.DataFrame(
    incidents
)



# =========================
# KPI Cards
# =========================

col1, col2, col3, col4 = st.columns(4)



with col1:

    st.metric(
        "Total Incidents",
        len(df)
    )



with col2:

    critical = len(
        df[
            df["risk_score"] >= 80
        ]
    )


    st.metric(
        "Critical Alerts",
        critical
    )



with col3:

    attackers = df[
        "source_ip"
    ].nunique()


    st.metric(
        "Unique Attackers",
        attackers
    )



with col4:

    if "campaign" in df.columns:

        campaigns = df[
            "campaign"
        ].apply(
            lambda x: x != {} and x != "{}"
        ).sum()

    else:

        campaigns = 0



    st.metric(
        "Active Campaigns",
        campaigns
    )



st.divider()



# =========================
# Recent Incidents
# =========================


st.subheader(
    "🚨 Recent Incidents"
)



display_columns = [

    "incident_id",
    "source_ip",
    "event",
    "risk_score"

]


st.dataframe(

    df[
        display_columns
    ],

    use_container_width=True

)



# =========================
# Risk Distribution
# =========================


st.subheader(
    "📊 Risk Distribution"
)



risk_distribution = (

    df[
        "risk_score"
    ]
    .value_counts()
    .sort_index()

)



st.bar_chart(
    risk_distribution
)



# =========================
# Top Attackers
# =========================


st.subheader(
    "🌐 Top Attacking IPs"
)



top_attackers = (

    df[
        "source_ip"
    ]
    .value_counts()
    .head(10)

)



st.bar_chart(
    top_attackers
)
