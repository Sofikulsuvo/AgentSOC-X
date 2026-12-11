from agents.orchestrator.agent_runner import run_agent


alert = {

    "event": "Failed login attempts",

    "source_ip": "20.89.48.223",

    "username": "admin",

    "attempts": 10
}



result = run_agent(alert)


print("\n===== FINAL INCIDENT REPORT =====")


print("\nRisk Score:")
print(result["risk_score"])


print("\nDecision:")
print(result["decision"])


print("\nAI Analysis:")
print(result["analysis"])
