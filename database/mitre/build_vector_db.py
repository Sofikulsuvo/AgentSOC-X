import json
import chromadb
import requests


MITRE_FILE = (
    "knowledge_base/mitre/enterprise-attack.json"
)


CHROMA_PATH = (
    "knowledge_base/mitre/chroma_store"
)


COLLECTION_NAME = "mitre_attack"


OLLAMA_URL = (
    "http://localhost:11434/api/embeddings"
)


EMBED_MODEL = "nomic-embed-text"



def extract_techniques():

    with open(
        MITRE_FILE,
        "r",
        encoding="utf-8"
    ) as f:

        data = json.load(f)


    techniques = []


    for obj in data["objects"]:

        if obj.get("type") != "attack-pattern":
            continue


        technique_id = None


        for ref in obj.get(
            "external_references",
            []
        ):

            if ref.get(
                "source_name"
            ) == "mitre-attack":

                technique_id = ref.get(
                    "external_id"
                )


        if not technique_id:
            continue


        name = obj.get(
            "name",
            ""
        )


        description = obj.get(
            "description",
            ""
        )


        text = f"""
Technique ID:
{technique_id}

Name:
{name}

Description:
{description}
"""


        techniques.append(
            {
                "id": technique_id,
                "name": name,
                "description": description,
                "text": text
            }
        )


    return techniques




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





def build_database():


    print(
        "[+] Loading MITRE techniques"
    )


    techniques = extract_techniques()


    print(
        f"[+] Techniques found: {len(techniques)}"
    )



    client = chromadb.PersistentClient(

        path=CHROMA_PATH

    )



    collection = client.get_or_create_collection(

        name=COLLECTION_NAME

    )



    documents = []
    embeddings = []
    ids = []
    metadatas = []



    print(
        "[+] Creating Ollama embeddings"
    )



    for index, tech in enumerate(techniques):


        print(
            f"{index+1}/{len(techniques)} {tech['id']}"
        )


        embedding = create_embedding(
            tech["text"]
        )


        documents.append(
            tech["text"]
        )


        embeddings.append(
            embedding
        )


        ids.append(
            tech["id"]
        )


        metadatas.append(

            {
                "technique_id": tech["id"],
                "name": tech["name"],
                "description": tech["description"]
            }

        )



    print(
        "[+] Saving Chroma database"
    )


    collection.add(

        ids=ids,

        documents=documents,

        embeddings=embeddings,

        metadatas=metadatas

    )



    print(
        "[+] MITRE vector database ready"
    )





if __name__ == "__main__":

    build_database()
