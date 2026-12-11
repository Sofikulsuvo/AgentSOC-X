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
    technique_id = technique.get("technique_id", "")
    score = 0

    # Password spraying
    spraying_indicators = (
        "password spraying",
        "password spray",
        "multiple users",
        "many users",
        "multiple accounts",
        "multiple user accounts",
    )

    if any(term in text for term in spraying_indicators):
        if technique_id == "T1110.003":
            score += 45

    # Brute force and password guessing
    brute_force_indicators = (
        "brute force",
        "failed login",
        "failed authentication",
        "repeated login",
        "password guessing",
        "multiple failed",
    )

    if any(term in text for term in brute_force_indicators):
        if technique_id == "T1110":
            score += 35
        elif technique_id == "T1110.001":
            score += 25

    # SSH remote services, not SSH hijacking
    if "ssh" in text:
        if technique_id == "T1021.004":
            score += 20

        if "ssh hijacking" in name:
            score -= 25

    # Phishing
    if any(term in text for term in (
        "email",
        "phishing",
        "malicious link",
    )):
        if "phishing" in name:
            score += 30

    return score


def search_mitre(alert_text):
    embedding = create_embedding(alert_text)

    results = collection.query(
        query_embeddings=[embedding],
        n_results=5
    )

    techniques = []

    ids = results.get("ids", [[]])[0]
    metadatas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    for i, metadata in enumerate(metadatas):
        if not metadata:
            continue

        technique = {
            "technique_id": metadata["technique_id"],
            "name": metadata["name"],
            "description": metadata["description"],
            "confidence": round(distances[i], 3),
        }

        technique["soc_score"] = boost_score(
            alert_text,
            technique
        )

        techniques.append(technique)

    techniques.sort(
        key=lambda item: (
            item["soc_score"],
            -item["confidence"]
        ),
        reverse=True
    )

    # Return only techniques supported by explicit alert indicators.
    filtered = [
        technique
        for technique in techniques
        if technique["soc_score"] > 0
    ]

    return filtered[:3]
