from agents.mitre_agent.retriever import search_mitre


tests = [

    "Multiple SSH failed login attempts password guessing",

    "Multiple users failed authentication from same IP",

    "Single failed login attempt"

]


for alert in tests:

    print("\n================")
    print("Alert:", alert)


    results = search_mitre(alert)


    if not results:

        print("MITRE: No technique found")


    else:

        for t in results[:3]:

            print(
                "MITRE:",
                t.get("technique_id"),
                "-",
                t.get("name")
            )
