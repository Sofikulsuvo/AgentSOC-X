import os
import chromadb
import requests



# =====================================================
# Paths
# =====================================================

BASE_DIR = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "../../../"
    )
)


CHROMA_PATH = os.path.join(
    BASE_DIR,
    "database",
    "mitre",
    "chroma_store"
)



COLLECTION_NAME = "mitre_attack"




# =====================================================
# Ollama Embedding
# =====================================================

OLLAMA_URL = (
    "http://localhost:11434/api/embeddings"
)


EMBED_MODEL = "nomic-embed-text"





# =====================================================
# Chroma Client
# =====================================================

client = chromadb.PersistentClient(

    path=CHROMA_PATH

)



collection = client.get_collection(

    name=COLLECTION_NAME

)








def create_embedding(text):


    response = requests.post(

        OLLAMA_URL,

        json={

            "model": EMBED_MODEL,

            "prompt": text

        }

    )


    response.raise_for_status()


    return response.json()["embedding"]







# =====================================================
# SOC MITRE Ranking Engine
# =====================================================


def boost_score(alert_text, technique):


    text = alert_text.lower()

    name = technique["name"].lower()

    score = 0



    if (

        "multiple users" in text

        or

        "many users" in text

        or

        "multiple accounts" in text

    ):


        if "password spraying" in name:

            score += 30





    if (

        "failed login" in text

        or

        "failed authentication" in text

        or

        "password guessing" in text

    ):


        if "brute force" in name:

            score += 20


        if "password guessing" in name:

            score += 20






    if "ssh" in text:


        if name == "ssh":

            score += 15


        elif "ssh" in name:

            score += 5






    if (

        "email" in text

        or

        "phishing" in text

        or

        "malicious link" in text

    ):


        if "phishing" in name:

            score += 30






    # False positive reduction


    if (

        "failed login" in text

        and

        "ssh hijacking" in name

    ):

        score -= 30






    if (

        "failed authentication" in text

        and

        "multi-factor" in name

    ):

        score -= 30






    if (

        "failed login" in text

        and

        "login item" in name

    ):

        score -= 30



    return score







# =====================================================
# MITRE Search
# =====================================================


def search_mitre(alert_text):


    embedding = create_embedding(

        alert_text

    )



    results = collection.query(

        query_embeddings=[

            embedding

        ],

        n_results=5

    )



    techniques = []



    for i in range(

        len(results["ids"][0])

    ):


        metadata = results["metadatas"][0][i]



        technique = {


            "technique_id":

            metadata["technique_id"],



            "name":

            metadata["name"],



            "description":

            metadata["description"],



            "confidence":

            round(

                results["distances"][0][i],

                3

            )

        }





        technique["soc_score"] = boost_score(

            alert_text,

            technique

        )



        techniques.append(

            technique

        )






    techniques.sort(

        key=lambda x:

        (

            x["soc_score"],

            -x["confidence"]

        ),

        reverse=True

    )







    filtered = []



    for technique in techniques:


        if (

            technique["soc_score"] > 0

            or

            technique["confidence"] < 0.25

        ):


            filtered.append(

                technique

            )





    return filtered[:3]
