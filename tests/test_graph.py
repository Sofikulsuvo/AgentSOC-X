from graph_engine.correlation import AttackGraph



graph = AttackGraph()



incident1 = {

    "incident_id": "INC-20260721-0004",

    "source_ip": "20.89.48.223",

    "username": "admin",

    "mitre": [
        {
            "technique_id": "T1110"
        }
    ]

}



incident2 = {

    "incident_id": "INC-20260721-0005",

    "source_ip": "20.89.48.223",

    "username": "admin",

    "mitre": [
        {
            "technique_id": "T1110"
        }
    ]

}



graph.add_incident(
    incident1
)


graph.add_incident(
    incident2
)



print("===== GRAPH NODES =====")

print(
    list(
        graph.graph.nodes(data=True)
    )
)



print("\n===== RELATED IP =====")

print(
    graph.get_related_nodes(
        "20.89.48.223"
    )
)
