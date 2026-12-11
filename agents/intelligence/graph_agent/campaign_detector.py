from agents.intelligence.graph_agent.graph_store import load_graph



def detect_campaign(source_ip):


    graph = load_graph()



    if source_ip not in graph:

        return None



    related_nodes = list(
        graph.neighbors(source_ip)
    )



    incidents = [

        node

        for node in related_nodes

        if str(node).startswith("INC-")

    ]



    incident_count = len(
        incidents
    )



    if incident_count >= 5:

        threat_level = "CRITICAL"


    elif incident_count >= 2:

        threat_level = "HIGH"


    else:

        return None



    return {


        "source_ip":

        source_ip,


        "incident_count":

        incident_count,


        "related_incidents":

        incidents,


        "threat_level":

        threat_level

    }
