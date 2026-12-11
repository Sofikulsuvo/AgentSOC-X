"""
AgentSOC-X Agent Orchestrator.
MCP Host and central investigation coordinator.
Response execution remains outside this module.
"""

import json
import time
import ollama

from mcp_agent.client import (
    lookup_threat_intelligence,
    search_mitre_knowledge,
)

from agents.intelligence.graph_agent.campaign_detector import detect_campaign
from agents.intelligence.ml_models.risk_predictor import predict_risk
from agents.intelligence.reasoning_agent.llm_reasoner import analyze_alert


class AgentOrchestrator:

    def __init__(self):
        self.investigation_tools = {
            "threat_intelligence_lookup": lookup_threat_intelligence,
            "mitre_attack_search": search_mitre_knowledge,
        }

    def get_registered_tools(self):
        return list(self.investigation_tools.keys())

    def _cache_key(self, name, arguments):
        normalized = json.dumps(
            arguments,
            sort_keys=True,
            default=str,
            separators=(",", ":"),
        )
        return f"{name}:{normalized}"

    def call_tool(self, name, arguments, cache=None):
        handler = self.investigation_tools.get(name)
        if handler is None:
            raise ValueError(f"Unknown investigation tool: {name}")

        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be a dictionary.")

        cache_key = self._cache_key(name, arguments)

        cache = cache if cache is not None else {}

        if cache_key in cache:
            return cache[cache_key]

        result = handler(**arguments)
        cache[cache_key] = result
        return result

    def investigate(self, alert):
        """Run existing investigation agents once and collect their results."""

        alert = dict(alert)
        source_ip = alert.get("source_ip")
        timings = {}

        tool_cache = {}

        # 1. Threat intelligence through MCP
        started = time.perf_counter()
        threat = {}

        if source_ip:
            try:
                threat = lookup_threat_intelligence(source_ip)
                tool_cache[self._cache_key("threat_intelligence_lookup", {"ip": source_ip})] = threat
            except Exception as exc:
                print(f"[Orchestrator] Threat intelligence failed: {exc}")

        timings["threat_intelligence"] = (
            time.perf_counter() - started
        ) * 1000

        # Extract existing VirusTotal and AbuseIPDB fields
        abuse_data = threat.get("abuseipdb", {})
        vt_data = threat.get("virustotal", {})

        if not isinstance(abuse_data, dict):
            abuse_data = {}
        if not isinstance(vt_data, dict):
            vt_data = {}

        abuse_score = abuse_data.get("abuse_score", 0)
        vt_malicious = vt_data.get("malicious", 0)
        vt_suspicious = vt_data.get("suspicious", 0)
        vt_harmless = vt_data.get("harmless", 0)
        vt_undetected = vt_data.get("undetected", 0)

        # 2. MITRE ATT&CK through MCP
        started = time.perf_counter()
        mitre = {}

        try:
            alert_text = " ".join(
                str(alert.get(key, ""))
                for key in (
                    "event",
                    "rule_description",
                    "description",
                    "full_log",
                )
                if alert.get(key)
            ).strip()

            if alert_text:
                mitre_arguments = {"alert_text": alert_text}

                mitre = search_mitre_knowledge(alert_text)

                tool_cache[
                    self._cache_key(
                        "mitre_attack_search",
                        mitre_arguments
                    )
                ] = mitre
            else:
                print(
                    "[Orchestrator] MITRE search skipped: "
                    "no meaningful alert description."
                )

        except Exception as exc:
            print(f"[Orchestrator] MITRE search failed: {exc}")

        timings["mitre"] = (
            time.perf_counter() - started
        ) * 1000

        # 3. Campaign detection
        started = time.perf_counter()
        campaign = {}

        if source_ip:
            try:
                campaign = detect_campaign(source_ip) or {}
            except Exception as exc:
                print(f"[Orchestrator] Campaign detection failed: {exc}")

        timings["campaign"] = (
            time.perf_counter() - started
        ) * 1000

        # 4. Independent ML risk prediction
        failed_attempts = alert.get(
            "attempts",
            alert.get("failed_attempts", 0),
        )

        campaign_flag = 1 if campaign else 0
        previous_incidents = (
            campaign.get("incident_count", 0)
            if isinstance(campaign, dict)
            else 0
        )

        started = time.perf_counter()
        risk_score = 0.0

        try:
            risk_score = predict_risk(
                failed_attempts=failed_attempts,
                abuse_score=abuse_score,
                vt_malicious=vt_malicious,
                campaign=campaign_flag,
                previous_incidents=previous_incidents,
            )
            risk_score = max(0.0, min(float(risk_score), 100.0))
        except Exception as exc:
            print(f"[Orchestrator] ML prediction failed: {exc}")

        timings["ml"] = (
            time.perf_counter() - started
        ) * 1000

        return {
            "threat": threat,
            "mitre": mitre,
            "campaign": campaign,
            "risk_score": risk_score,
            "failed_attempts": failed_attempts,
            "campaign_flag": campaign_flag,
            "previous_incidents": previous_incidents,
            "abuse_score": abuse_score,
            "vt_malicious": vt_malicious,
            "vt_suspicious": vt_suspicious,
            "vt_harmless": vt_harmless,
            "vt_undetected": vt_undetected,
            "timings": timings,
            "tool_cache": tool_cache,
        }

    def run_investigation_loop(self, context, max_iterations=5, tool_cache=None):
        """Allow Ollama to request MCP investigation tools iteratively."""

        tools = [
            {
                "type": "function",
                "function": {
                    "name": "threat_intelligence_lookup",
                    "description": "Retrieve IP threat intelligence.",
                    "parameters": {
                        "type": "object",
                        "properties": {"ip": {"type": "string"}},
                        "required": ["ip"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "mitre_attack_search",
                    "description": "Search the MITRE ATT&CK knowledge base.",
                    "parameters": {
                        "type": "object",
                        "properties": {"alert_text": {"type": "string"}},
                        "required": ["alert_text"],
                    },
                },
            },
        ]

        messages = [
            {
                "role": "system",
                "content": (
                    "You are AgentSOC-X's security investigation agent. "
                    "Review the supplied evidence. Use investigation tools "
                    "when additional evidence is needed. Never execute "
                    "response actions. Provide evidence-based analysis."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(context, default=str),
            },
        ]

        results = []
        tool_cache = tool_cache if tool_cache is not None else {}

        for iteration in range(max_iterations):
            response = ollama.chat(
                model="llama3.2:3b",
                messages=messages,
                tools=tools,
                options={"temperature": 0.0, "num_predict": 220},
                keep_alive="10m",
            )

            message = response.message
            messages.append(message)
            calls = message.tool_calls or []

            if not calls:
                return {
                    "analysis": message.content,
                    "tool_results": results,
                    "iterations": iteration + 1,
                    "limit_reached": False,
                }

            for call in calls:
                name = call.function.name
                arguments = call.function.arguments

                try:
                    result = self.call_tool(name, arguments, tool_cache)
                    output = json.dumps(result, default=str)
                    results.append({"tool": name, "result": result})
                except Exception as exc:
                    output = json.dumps({"error": str(exc)})
                    results.append({"tool": name, "error": str(exc)})

                messages.append({
                    "role": "tool",
                    "name": name,
                    "content": output,
                })

        return {
            "analysis": "Maximum investigation rounds reached.",
            "tool_results": results,
            "iterations": max_iterations,
            "limit_reached": True,
        }

    def analyze(self, context):
        """Run tool-assisted investigation, then existing structured reasoning."""

        investigation = self.run_investigation_loop(
            context,
            tool_cache=context.get("_mcp_tool_cache", {}),
        )

        enriched_context = dict(context)
        enriched_context["mcp_investigation"] = investigation

        return analyze_alert(enriched_context)


orchestrator = AgentOrchestrator()


def investigate_alert(alert):
    return orchestrator.investigate(alert)
