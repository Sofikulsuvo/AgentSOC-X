from fastapi import APIRouter


from agents.intelligence.graph_agent.graph_store import (
    load_graph
)



# =====================================================
# Router
# =====================================================

router = APIRouter(

    tags=[
        "Attack Graph"
    ]

)





# =====================================================
# Attack Graph API
# =====================================================

@router.get("/graph")
def get_attack_graph():


    graph = load_graph()



    nodes = []


    edges = []





    # ---------------------------------
    # Extract Nodes
    # ---------------------------------

    for node, data in graph.nodes(
        data=True
    ):


        nodes.append(

            {

                "id":
                node,


                "type":
                data.get(

                    "type",

                    "unknown"

                )

            }

        )






    # ---------------------------------
    # Extract Relationships
    # ---------------------------------

    for source, target in graph.edges():


        edges.append(

            {

                "source":
                source,


                "target":
                target

            }

        )






    return {


        "nodes":

        nodes,



        "edges":

        edges

    }
