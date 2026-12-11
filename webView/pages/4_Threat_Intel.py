# =====================================================
# AgentSOC-X Threat Intelligence
# =====================================================

import streamlit as st

from api_client import (
    get_threat_intel,
    success,
    error_message
)


# =====================================================
# PAGE CONFIGURATION
# =====================================================

st.set_page_config(

    page_title="Threat Intelligence",

    page_icon="🌐",

    layout="wide"

)


# =====================================================
# PAGE TITLE
# =====================================================

st.title(
    "🌐 Threat Intelligence"
)


st.caption(
    "AgentSOC-X external threat intelligence analysis"
)


# =====================================================
# IP INPUT
# =====================================================

ip = st.text_input(

    "Enter attacker IP",

    placeholder="20.89.48.223"

)


# =====================================================
# SEARCH BUTTON
# =====================================================

search = st.button(

    "🔍 Investigate IP",

    type="primary"

)


if search:

    if not ip.strip():

        st.warning(

            "Please enter an IP address"

        )

        st.stop()


    with st.spinner(

        "Collecting threat intelligence..."

    ):

        data = get_threat_intel(

            ip.strip()

        )


    # =================================================
    # API ERROR HANDLING
    # =================================================

    if not success(data):

        st.error(

            error_message(data)

        )

        st.stop()


    # =================================================
    # UNWRAP API RESPONSE
    # =================================================

    threat_intel = data.get(

        "threat_intelligence",

        {}

    )


    if not isinstance(

        threat_intel,

        dict

    ):

        st.error(

            "Invalid threat intelligence response"

        )

        st.json(data)

        st.stop()


    # =================================================
    # PROVIDER DATA
    # =================================================

    virustotal = threat_intel.get(

        "virustotal",

        {}

    )


    abuseipdb = threat_intel.get(

        "abuseipdb",

        {}

    )


    # =================================================
    # IP INFORMATION
    # =================================================

    st.divider()


    st.subheader(

        "📍 IP Information"

    )


    st.info(

        f"Analyzed IP: {ip}"

    )


    # =================================================
    # KPI CARDS
    # =================================================

    col1, col2, col3, col4 = st.columns(4)


    # -----------------------------
    # AbuseIPDB Score
    # -----------------------------

    with col1:

        abuse_score = abuseipdb.get(

            "abuse_score",

            0

        )


        st.metric(

            "AbuseIPDB Score",

            f"{abuse_score}/100"

        )


    # -----------------------------
    # VirusTotal Malicious
    # -----------------------------

    with col2:

        malicious = virustotal.get(

            "malicious",

            0

        )


        st.metric(

            "VirusTotal Malicious",

            malicious

        )


    # -----------------------------
    # Suspicious
    # -----------------------------

    with col3:

        suspicious = virustotal.get(

            "suspicious",

            0

        )


        st.metric(

            "Suspicious",

            suspicious

        )


    # -----------------------------
    # Country
    # -----------------------------

    with col4:

        country = abuseipdb.get(

            "country",

            "Unknown"

        )


        st.metric(

            "Country",

            country

        )


    # =================================================
    # ABUSEIPDB
    # =================================================

    st.divider()


    st.subheader(

        "🚨 AbuseIPDB Reputation"

    )


    if abuseipdb:

        col1, col2, col3, col4 = st.columns(4)


        with col1:

            st.write(

                "### Abuse Score"

            )

            st.write(

                abuseipdb.get(

                    "abuse_score",

                    "N/A"

                )

            )


        with col2:

            st.write(

                "### Country"

            )

            st.write(

                abuseipdb.get(

                    "country",

                    "Unknown"

                )

            )


        with col3:

            st.write(

                "### ISP"

            )

            st.write(

                abuseipdb.get(

                    "isp",

                    "Unknown"

                )

            )


        with col4:

            st.write(

                "### Domain"

            )

            st.write(

                abuseipdb.get(

                    "domain",

                    "Unknown"

                )

            )


    else:

        st.warning(

            "No AbuseIPDB data available"

        )


    # =================================================
    # VIRUSTOTAL
    # =================================================

    st.divider()


    st.subheader(

        "🦠 VirusTotal Detection"

    )


    if virustotal:

        col1, col2, col3, col4 = st.columns(4)


        with col1:

            st.metric(

                "Malicious",

                virustotal.get(

                    "malicious",

                    0

                )

            )


        with col2:

            st.metric(

                "Suspicious",

                virustotal.get(

                    "suspicious",

                    0

                )

            )


        with col3:

            st.metric(

                "Harmless",

                virustotal.get(

                    "harmless",

                    0

                )

            )


        with col4:

            st.metric(

                "Undetected",

                virustotal.get(

                    "undetected",

                    0

                )

            )


    else:

        st.warning(

            "No VirusTotal data available"

        )


    # =================================================
    # THREAT ASSESSMENT
    # =================================================

    st.divider()


    st.subheader(

        "🧠 Threat Assessment"

    )


    abuse_score = abuseipdb.get(

        "abuse_score",

        0

    )


    malicious = virustotal.get(

        "malicious",

        0

    )


    suspicious = virustotal.get(

        "suspicious",

        0

    )


    # -----------------------------
    # CRITICAL
    # -----------------------------

    if (

        abuse_score >= 80

        or

        malicious >= 3

    ):

        st.error(

            "🔴 CRITICAL THREAT INDICATORS"

        )


        st.write(

            "This IP shows strong external threat intelligence evidence."

        )


    # -----------------------------
    # HIGH
    # -----------------------------

    elif (

        abuse_score >= 50

        or

        malicious >= 1

    ):

        st.warning(

            "🟠 HIGH THREAT INDICATORS"

        )


        st.write(

            "This IP shows suspicious or malicious reputation indicators."

        )


    # -----------------------------
    # MEDIUM
    # -----------------------------

    elif suspicious > 0:

        st.warning(

            "🟡 SUSPICIOUS ACTIVITY"

        )


        st.write(

            "The IP has suspicious indicators but limited malicious evidence."

        )


    # -----------------------------
    # LOW
    # -----------------------------

    else:

        st.success(

            "🟢 LOW THREAT INDICATORS"

        )


    # =================================================
    # RAW DATA
    # =================================================

    st.divider()


    with st.expander(

        "🔍 View Raw Threat Intelligence"

    ):

        st.json(

            data

        )
