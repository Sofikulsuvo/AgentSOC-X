import networkx as nx
import os
import pickle



BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)


GRAPH_FILE = os.path.join(
    BASE_DIR,
    "attack_graph.pkl"
)





def load_graph():


    if os.path.exists(GRAPH_FILE):

        try:

            with open(
                GRAPH_FILE,
                "rb"
            ) as f:

                return pickle.load(f)


        except Exception as e:

            print(
                "[!] Graph load error:",
                e
            )


            return nx.Graph()



    return nx.Graph()






def save_graph(graph):


    try:


        with open(
            GRAPH_FILE,
            "wb"
        ) as f:


            pickle.dump(

                graph,

                f

            )


    except Exception as e:


        print(

            "[!] Graph save error:",

            e

        )
