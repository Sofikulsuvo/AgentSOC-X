from agents.intelligence.graph_agent.graph_store import (
    load_graph,
    save_graph
)



class AttackGraph:


    def __init__(self):

        self.graph = load_graph()



    def add_incident(self, incident):


        ip = incident.get(
            "source_ip"
        )


        user = incident.get(
            "username"
        )


        incident_id = incident.get(
            "incident_id"
        )


        mitre = incident.get(
            "mitre",
            []
        )



        # Incident node

        if incident_id:

            self.graph.add_node(
                incident_id,
                type="incident"
            )



        # IP node

        if ip:

            self.graph.add_node(
                ip,
                type="ip"
            )



        # User node

        if user:

            self.graph.add_node(
                user,
                type="user"
            )



        # Relationships


        if ip and user:

            self.graph.add_edge(
                ip,
                user,
                relation="targeted"
            )



        if ip and incident_id:

            self.graph.add_edge(
                ip,
                incident_id,
                relation="generated"
            )



        if user and incident_id:

            self.graph.add_edge(
                user,
                incident_id,
                relation="involved"
            )



        # MITRE mapping

        for technique in mitre:


            technique_id = technique.get(
                "technique_id"
            )


            if not technique_id:

                continue



            self.graph.add_node(

                technique_id,

                type="mitre"

            )



            if incident_id:

                self.graph.add_edge(

                    incident_id,

                    technique_id,

                    relation="uses"

                )



        save_graph(
            self.graph
        )



    def get_related_nodes(
        self,
        node
    ):


        if node in self.graph:

            return list(

                self.graph.neighbors(
                    node
                )

            )


        return []
