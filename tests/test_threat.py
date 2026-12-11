from agents.threat_agent.intel_lookup import enrich_ip


ip = "20.89.48.223"


result = enrich_ip(ip)


print("===== THREAT INTELLIGENCE =====")

print(result)
