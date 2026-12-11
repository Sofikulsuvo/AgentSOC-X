// =====================================================
// AgentSOC-X WhatsApp Gateway
// =====================================================

const express = require("express");
const qrcode = require("qrcode-terminal");

const {
    default: makeWASocket,
    useMultiFileAuthState,
    DisconnectReason
} = require("@whiskeysockets/baileys");

const axios = require("axios");

const app = express();

app.use(express.json());

let sock = null;
let reconnecting = false;

// Duplicate message protection
const processedMessages = new Set();

setInterval(() => {
    if (processedMessages.size > 1000) {
        processedMessages.clear();

        console.log(
            "[+] Message cache cleared"
        );
    }
}, 600000);

// =====================================================
// Start WhatsApp
// =====================================================

async function startWhatsApp() {

    try {

        const {
            state,
            saveCreds
        } = await useMultiFileAuthState("auth");

        sock = makeWASocket({

            auth: state,

            browser: [
                "AgentSOC-X",
                "Chrome",
                "1.0.0"
            ],

            generateHighQualityLinkPreview: false

        });

        sock.ev.on(
            "creds.update",
            saveCreds
        );

        // =================================================
        // Connection Events
        // =================================================

        sock.ev.on(
            "connection.update",
            (update) => {

                const {
                    connection,
                    qr,
                    lastDisconnect
                } = update;

                if (qr) {

                    console.log(
                        "📱 Scan WhatsApp QR"
                    );

                    qrcode.generate(qr, {
                        small: true
                    });
                }

                if (connection === "open") {

                    reconnecting = false;

                    console.log(
                        "✅ WhatsApp Connected"
                    );
                }

                if (connection === "close") {

                    const code =
                        lastDisconnect
                            ?.error
                            ?.output
                            ?.statusCode;

                    console.log(
                        "❌ WhatsApp Closed:",
                        code
                    );

                    if (code !== DisconnectReason.loggedOut) {

                        if (!reconnecting) {

                            reconnecting = true;

                            console.log(
                                "♻️ Reconnecting..."
                            );

                            setTimeout(() => {
                                startWhatsApp();
                            }, 5000);
                        }

                    } else {

                        console.log(
                            "⚠️ Logged out. Remove auth folder"
                        );
                    }
                }
            }
        );

        // =================================================
        // Incoming Messages
        // =================================================

        sock.ev.on(
            "messages.upsert",
            async (data) => {

                try {

                    const msg = data.messages[0];

                    if (!msg.message)
                        return;

                    if (msg.key.fromMe)
                        return;

                    const messageId = msg.key.id;

                    if (processedMessages.has(messageId))
                        return;

                    processedMessages.add(messageId);

                    const sender = msg.key.remoteJid;

                    const text = getMessageText(msg);

                    if (!text)
                        return;

                    console.log(
                        "\n📩 WhatsApp Message:",
                        text
                    );

                    // =============================
                    // Forward to Python Bot
                    // =============================

                    const response = await axios.post(
                        "http://127.0.0.1:5000/api/soc_commands",
                    {
                           message: text,
                           sender: sender
                   }
                  );

                    let reply = response.data.reply;

                    // =============================
                    // Force text response
                    // =============================

                    if (typeof reply !== "string") {

                        reply = JSON.stringify(
                            reply,
                            null,
                            2
                        );
                    }

                    await sock.sendMessage(
                        sender,
                        {
                            text: reply
                        }
                    );

                } catch (error) {

                    console.log(
                        "❌ Message Processing Error:",
                        error.message
                    );
                }
            }
        );

    } catch (error) {

        console.log(
            "❌ WhatsApp Startup Error:",
            error.message
        );

        setTimeout(
            startWhatsApp,
            5000
        );
    }
}

// =====================================================
// Extract WhatsApp Text
// =====================================================

function getMessageText(msg) {

    return (

        msg.message?.conversation ||

        msg.message
            ?.extendedTextMessage
            ?.text ||

        msg.message
            ?.buttonsResponseMessage
            ?.selectedButtonId ||

        null

    );
}

// =====================================================
// Send Alert API
// AgentSOC-X Backend -> WhatsApp
// =====================================================

app.post(
    "/send",
    async (req, res) => {

        try {

            const {
                phone,
                message
            } = req.body;

            if (!sock) {

                return res.status(500).json({

                    status: "failed",

                    error: "WhatsApp not connected"

                });
            }

            let text = message;

            if (typeof text !== "string") {

                text = JSON.stringify(
                    text,
                    null,
                    2
                );
            }

            await sock.sendMessage(
                phone + "@s.whatsapp.net",
                {
                    text: text
                }
            );

            console.log(
                "[+] WhatsApp Alert Sent:",
                phone
            );

            res.json({
                status: "success"
            });

        } catch (error) {

            console.log(
                "WhatsApp Send Error:",
                error.message
            );

            res.status(500).json({

                status: "failed",

                error: error.message

            });
        }
    }
);

// =====================================================
// Health
// =====================================================

app.get(
    "/health",
    (req, res) => {

        res.json({

            service: "AgentSOC-X WhatsApp Gateway",

            whatsapp:
                sock
                    ? "CONNECTED"
                    : "DISCONNECTED"

        });
    }
);

// =====================================================
// Start Gateway
// =====================================================

startWhatsApp();

app.listen(
    3000,
    () => {

        console.log(
            "🚀 AgentSOC-X WhatsApp Gateway running on port 3000"
        );
    }
);
