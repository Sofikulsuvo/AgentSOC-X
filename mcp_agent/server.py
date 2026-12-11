import json

from mcp.server import MCPServer

from agents.intelligence.threat_agent.intel_lookup import enrich_ip
from agents.intelligence.mitre_agent.retriever import search_mitre


mcp = MCPServer("AgentSOC-X")


@mcp.tool()
def threat_intelligence_lookup(ip: str) -> str:
    """Retrieve IP threat intelligence from VirusTotal and AbuseIPDB."""
    result = enrich_ip(ip)
    return json.dumps(result, default=str)


@mcp.tool()
def mitre_attack_search(alert_text: str) -> str:
    """Search the existing AgentSOC-X MITRE ATT&CK knowledge base."""
    result = search_mitre(alert_text)
    return json.dumps(result, default=str)
