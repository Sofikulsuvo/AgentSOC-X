# =====================================================
# AgentSOC-X Alert Parser
# =====================================================
#
# Purpose:
# Normalize incoming Wazuh alerts
#
# Flow:
#
# Wazuh Alert
#      |
#      v
# Alert Parser
#      |
#      v
# Alert Queue
#      |
#      v
# Worker
#      |
#      v
# Incident Builder
#
# =====================================================



def parse_wazuh_alert(alert: dict):
    """
    Normalize Wazuh alert format
    before sending to AgentSOC-X queue.
    """


    print(
        "[+] Alert received"
    )



    if not isinstance(alert, dict):

        raise ValueError(
            "Invalid alert format"
        )




    # =================================================
    # Standard AgentSOC-X Alert Schema
    # =================================================


    normalized_alert = {


        # Event Name

        "event":

            alert.get(

                "event",

                alert
                .get(
                    "rule",
                    {}
                )
                .get(
                    "description",
                    "Unknown Event"
                )

            ),






        # Source IP

        "source_ip":

            alert.get(

                "source_ip",

                alert
                .get(
                    "data",
                    {}
                )
                .get(
                    "srcip"
                )

            ),






        # Username

        "username":

            alert.get(

                "username",

                alert
                .get(
                    "data",
                    {}
                )
                .get(
                    "user"
                )

            ),






        # Failed Attempts

        "attempts":

            alert.get(

                "attempts",

                alert.get(

                    "failed_attempts",

                    0

                )

            ),






        # Wazuh Rule

        "rule":

            alert.get(

                "rule",

                {}

            ),






        # Wazuh Agent

        "agent":

            alert.get(

                "agent",

                {}

            ),






        # Raw Alert

        "raw":

            alert

    }





    print(

        "[+] Alert Normalized"

    )


    return normalized_alert
