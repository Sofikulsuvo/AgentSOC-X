# =====================================================
# AgentSOC-X SOC Attack Graph v3
# Entity Centric Investigation View
# =====================================================


import streamlit as st
import tempfile
import networkx as nx

from pyvis.network import Network
import streamlit.components.v1 as components


from api_client import (
    get_attack_graph,
    success,
    error_message
)



# =====================================================
# PAGE
# =====================================================

st.set_page_config(

    page_title="AgentSOC-X Attack Graph",

    page_icon="🕸",

    layout="wide"

)



st.title(
    "🕸 AgentSOC-X Attack Relationship Graph"
)


st.caption(
    "Entity-centric incident investigation"
)




# =====================================================
# LOAD DATA
# =====================================================


data=get_attack_graph()



if not success(data):

    st.error(
        error_message(data)
    )

    st.stop()



nodes=data.get(
    "nodes",
    []
)


edges=data.get(
    "edges",
    []
)




# =====================================================
# CREATE GRAPH
# =====================================================


G=nx.Graph()


node_type={}



for n in nodes:


    if not isinstance(n,dict):

        continue



    node_id=str(
        n.get("id")
    )


    t=n.get(
        "type",
        "unknown"
    )


    node_type[node_id]=t


    G.add_node(
        node_id
    )





for e in edges:


    if not isinstance(e,dict):

        continue


    s=e.get(
        "source"
    )

    t=e.get(
        "target"
    )


    if s and t:

        G.add_edge(

            str(s),

            str(t)

        )





# =====================================================
# CONTROLS
# =====================================================


st.subheader(
    "🎛 Investigation Controls"
)


c1,c2,c3=st.columns(3)



with c1:


    search=st.text_input(

        "Search User/IP/Incident"

    )



with c2:


    incident_only=st.checkbox(

        "Incident Focus"

    )



with c3:


    physics=st.checkbox(

        "Enable Movement",

        True

    )





# =====================================================
# FILTER
# =====================================================


FG=G.copy()



if search:


    keep=set()


    for n in FG.nodes():

        if search.lower() in n.lower():

            keep.add(n)



    for n in list(keep):

        keep.update(

            FG.neighbors(n)

        )


    FG=FG.subgraph(
        keep
    )






if incident_only:


    keep=[]


    for n in FG.nodes():

        if node_type.get(n)=="incident":

            keep.append(n)



    FG=FG.subgraph(
        keep
    )






# =====================================================
# PYVIS
# =====================================================


net=Network(

    height="850px",

    width="100%",

    bgcolor="#050914",

    font_color="white",

    directed=False,

    notebook=False

)





# =====================================================
# GRAPH BEHAVIOR
# =====================================================


net.set_options(

f"""

{{
"interaction":{{

    "hover":true,

    "navigationButtons":true,

    "keyboard":true

}},

"physics":{{


"enabled":{str(physics).lower()},


"stabilization":{{

"enabled":true,

"iterations":400

}},


"barnesHut":{{

"gravitationalConstant":-16000,

"centralGravity":0.25,

"springLength":220,

"springConstant":0.03

}}

}},


"nodes":{{

"font":{{

"size":16,

"face":"Arial"

}}

}},


"edges":{{

"smooth":{{

"type":"dynamic"

}}

}}

}}

"""

)





# =====================================================
# COLORS
# =====================================================


color={


"incident":"#ff9f0a",

"user":"#30d158",

"ip":"#ff453a",

"mitre":"#bf5af2",

"host":"#0a84ff",

"unknown":"#8e8e93"


}




# =====================================================
# ADD NODES
# =====================================================


for n in FG.nodes():


    t=node_type.get(

        n,

        "unknown"

    )


    degree=FG.degree(n)



    # Important nodes larger


    if t in [

        "user",

        "ip",

        "host"

    ]:


        size=45+degree*5



    elif t=="incident":


        size=25



    else:

        size=35






    net.add_node(

        n,


        label=n,


        title=f"""

        Entity:

        {n}

        <br>

        Type:

        {t}

        <br>

        Related:

        {degree}

        """,



        color=color.get(

            t,

            color["unknown"]

        ),


        size=size

    )






# =====================================================
# EDGES
# =====================================================


for a,b in FG.edges():


    net.add_edge(

        a,

        b,

        width=2,

        color="#555555"

    )






# =====================================================
# DISPLAY
# =====================================================



tmp=tempfile.NamedTemporaryFile(

    delete=False,

    suffix=".html"

)



net.save_graph(
    tmp.name
)



html=open(

    tmp.name,

    encoding="utf8"

).read()



components.html(

    html,

    height=900

)





# =====================================================
# DETAILS
# =====================================================


st.divider()


st.subheader(
    "🔍 Selected Entity"
)



choice=st.selectbox(

    "Node",

    sorted(
        FG.nodes()
    )

)



if choice:


    st.write(
        "Type:",
        node_type.get(choice)
    )


    st.write(
        "Connections:",
        FG.degree(choice)
    )


    st.write(
        "Connected:"
    )


    for x in FG.neighbors(choice):

        st.write(

            f"→ {x}"

        )
