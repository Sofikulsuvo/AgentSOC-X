import json
import anyio

from mcp import Client

from mcp_agent.server import mcp


async def _call_tool(tool_name, arguments):

    async with Client(mcp) as client:

        result = await client.call_tool(
            tool_name,
            arguments
        )

        if result.is_error:
            error_text = "\n".join(
                item.text
                for item in result.content
                if hasattr(item, "text")
            )
            raise RuntimeError(error_text or "MCP tool failed")

        for item in result.content:

            if hasattr(item, "text"):
                return json.loads(item.text)

        raise RuntimeError("MCP returned no usable result")


def call_mcp_tool(tool_name, arguments):

    return anyio.run(
        _call_tool,
        tool_name,
        arguments
    )


def lookup_threat_intelligence(ip):

    return call_mcp_tool(
        "threat_intelligence_lookup",
        {"ip": ip}
    )


def search_mitre_knowledge(alert_text):

    return call_mcp_tool(
        "mitre_attack_search",
        {"alert_text": alert_text}
    )
