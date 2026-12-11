// =====================================================
// AgentSOC-X WhatsApp Router
// =====================================================

const axios = require("axios");

// =====================================================
// FastAPI Configuration
// =====================================================

const API_BASE = "http://127.0.0.1:5000";

// =====================================================
// MAIN ROUTER
// =====================================================

async function routeMessage(text, sender) {

    const message = text.trim();

    console.log("[ROUTER] Message:", message);

    try {

        const intent = detectIntent(message);

        console.log("[ROUTER] Intent:", intent);

        let response;

        // =================================================
        // SOC RESPONSE ACTION
        // =================================================

        if ([
            "block_ip",
            "unblock_ip",
            "rollback",
            "disable_user",
            "enable_user"
        ].includes(intent)) {

            console.log("[ROUTER] SOC ACTION");

            response = await axios.post(
                `${API_BASE}/soc/action`,
                {
                    action: intent,
                    message: message,
                    sender: sender
                },
                {
                    timeout: 120000
                }
            );

            return formatReply(response.data);
        }

        // =================================================
        // SOC INTELLIGENCE
        // =================================================

        if ([
            "incident_query",
            "investigation_query",
            "threat_query",
            "campaign_query",
            "graph_query",
            "status_query"
        ].includes(intent)) {

            console.log("[ROUTER] SOC INTELLIGENCE");

            response = await axios.post(
                `${API_BASE}/soc/chat`,
                {
                    message: message
                },
                {
                    timeout: 120000
                }
            );

            return formatReply(response.data);
        }

        // =================================================
        // GENERAL CHAT
        // =================================================

        console.log("[ROUTER] GENERAL CHAT");

        response = await axios.post(
            `${API_BASE}/soc/chat`,
            {
                message: message
            },
            {
                timeout: 120000
            }
        );

        return formatReply(response.data);

    }
    catch (error) {

        console.error("[ROUTER ERROR]", error.message);

        if (error.response) {
            console.error(error.response.data);
        }

        return `⚠️ AgentSOC-X Error

${error.response?.data?.detail || error.message}`;
    }
}

// =====================================================
// INTENT DETECTOR
// =====================================================

function detectIntent(text) {

    const msg = text.toLowerCase().trim();

    // ACTIONS

    if (
        /\bun\s*block\b/.test(msg) ||
        msg.includes("remove block") ||
        msg.includes("release ip")
    )
        return "unblock_ip";

    if (
        msg.includes("block") ||
        msg.includes("ban") ||
        msg.includes("blacklist")
    )
        return "block_ip";

    if (
        msg.includes("rollback") ||
        msg.includes("undo") ||
        msg.includes("revert")
    )
        return "rollback";

    if (
        msg.includes("disable") &&
        (msg.includes("user") || msg.includes("account"))
    )
        return "disable_user";

    if (
        msg.includes("enable") &&
        (msg.includes("user") || msg.includes("account"))
    )
        return "enable_user";

    // INVESTIGATION

    if (
        msg.includes("investigate") ||
        msg.includes("analysis") ||
        msg.includes("analyze") ||
        msg.includes("analyse")
    )
        return "investigation_query";

    // INCIDENT

    if (
        msg.includes("incident") ||
        msg.includes("alert") ||
        msg.includes("latest")
    )
        return "incident_query";

    // THREAT

    if (
        msg.includes("threat") ||
        msg.includes("intel") ||
        msg.includes("reputation") ||
        msg.includes("virus total") ||
        msg.includes("abuse")
    )
        return "threat_query";

    // CAMPAIGN

    if (
        msg.includes("campaign") ||
        msg.includes("attack campaign")
    )
        return "campaign_query";

    // GRAPH

    if (
        msg.includes("graph") ||
        msg.includes("attack graph")
    )
        return "graph_query";

    // STATUS

    if (
        msg.includes("status") ||
        msg.includes("health") ||
        msg.includes("system")
    )
        return "status_query";

    return "conversation";
}

// =====================================================
// FORMAT
// =====================================================

function formatReply(reply) {

    if (reply == null)
        return "No response";

    if (typeof reply === "string")
        return reply;

    if (reply.answer)
        return reply.answer;

    if (reply.message)
        return reply.message;

    return JSON.stringify(reply, null, 2);
}

module.exports = {
    routeMessage,
    detectIntent
};
