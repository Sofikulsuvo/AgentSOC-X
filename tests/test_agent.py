from agents.alert_agent.alert_parser import process_alert


alert = {
    "event": "Failed login attempts",
    "source_ip": "20.89.48.223",
    "username": "admin",
    "attempts": 10,
    "location": "Unknown"
}


result = process_alert(alert)


print("\n===== INCIDENT REPORT =====")

print(result["analysis"])
