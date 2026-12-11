def parse_wazuh_alert(alert):

    rule = alert.get(
        "rule",
        {}
    )

    agent = alert.get(
        "agent",
        {}
    )

    data = alert.get(
        "data",
        {}
    )


    source_ip = (
        data.get("srcip")
        or
        data.get("src_ip")
    )


    username = (
        data.get("user")
        or
        data.get("username")
    )


    event = (
        rule.get(
            "description",
            "Unknown event"
        )
    )


    return {

        "event":
            event,


        "source_ip":
            source_ip,


        "username":
            username,


        "rule_id":
            rule.get(
                "id"
            ),


        "agent":
            agent.get(
                "name"
            ),


        "raw":
            alert
    }
