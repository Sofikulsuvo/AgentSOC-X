# AgentSOC-X
## An LLM-Powered Multi-Agent Workflow System for Security Alert Analysis and Incident Response

AgentSOC-X is a locally hosted, Wazuh-centred security alert investigation and controlled response system designed for small organizations and SOC teams.

It uses multiple AI agents, a local Large Language Model (LLM), threat intelligence services, MITRE ATT&CK knowledge retrieval, machine learning, and policy-based response mechanisms to help security teams investigate alerts and manage security incidents.

The system aims to reduce manual investigation time while keeping security data and AI processing under local control.

---

## 1. Project Overview

Traditional security alert investigation often requires analysts to manually check IP addresses, review threat intelligence, identify attack techniques, evaluate risk, and decide how to respond.

AgentSOC-X brings these activities together in an automated multi-agent workflow.

### Main Features

- Wazuh security alert integration.
- FastAPI-based alert ingestion.
- Multi-agent workflow orchestration.
- MCP-based tool integration.
- Local LLM reasoning using Ollama.
- VirusTotal IP reputation lookup.
- AbuseIPDB threat intelligence lookup.
- MITRE ATT&CK knowledge retrieval using RAG.
- ChromaDB vector database.
- Machine learning-based risk prediction.
- AI-assisted security analysis and recommendations.
- Deterministic policy-based response decisions.
- Controlled response execution.
- SQLite incident storage.
- Streamlit security dashboard.
- Incident and attack graph visualization.
- WhatsApp incident notifications.

## 2. System Architecture

AgentSOC-X follows a multi-stage investigation and response workflow.

```text
                 WAZUH SIEM
                     |
                     v
               FASTAPI WEBHOOK
                     |
                     v
                ALERT WORKER
                     |
                     v
               INCIDENT BUILDER
                     |
                     v
             AGENT ORCHESTRATOR
                  (MCP HOST)
                     |
                     v
             LOCAL LLM - OLLAMA
                 LLAMA 3.2:3B
                     |
                     v
              MCP CLIENT / SERVER
                     |
          +----------+-----------+
          |          |           |
          v          v           v
      VIRUSTOTAL  ABUSEIPDB   MITRE ATT&CK
                               RAG
                                  |
                              CHROMADB
                     |
                     v
             CAMPAIGN DETECTION
                     |
                     v
              ML RISK PREDICTION
                     |
                     v
              AI SECURITY REASONING
                     |
                     v
               DECISION ENGINE
                     |
                     v
              RESPONSE EXECUTOR
                     |
          +----------+-----------+
          |          |           |
          v          v           v
       FIREWALL   SQLITE      WHATSAPP
                   DATABASE   NOTIFICATION
                     |
                     v
              STREAMLIT DASHBOARD
```

The LLM supports investigation, reasoning, and recommendations. The deterministic Decision Engine applies response policies before actions are executed.

The LLM does not directly control the firewall or execute arbitrary system commands.

## 3. Technologies Used

| Component | Technology |
|---|---|
| Operating System | Ubuntu Linux |
| Programming Language | Python |
| Backend API | FastAPI |
| API Server | Uvicorn |
| Agent Communication | MCP / FastMCP |
| Agent Orchestration | Python |
| Local LLM Runtime | Ollama |
| LLM Model | Llama 3.2 3B |
| Embedding Model | Nomic Embed Text |
| Vector Database | ChromaDB |
| Machine Learning | Scikit-learn |
| Data Processing | NumPy, Pandas |
| Graph Processing | NetworkX |
| Visualization | Plotly |
| Dashboard | Streamlit |
| Database | SQLite |
| WhatsApp Gateway | Node.js / npm |
| WhatsApp Library | Baileys, if used by the installed gateway |
| Threat Intelligence | VirusTotal and AbuseIPDB |
| SIEM | Wazuh |

## 4. Project Directory Structure

The following is a logical overview of the main project components. Actual files may vary with the current implementation.

```text
AgentSOC-X/
│
├── agents/
│   ├── alert_agent/
│   │   └── worker.py
│   │
│   ├── incident/
│   │   └── incident_builder.py
│   │
│   ├── orchestrator/
│   │   └── agent_orchestrator.py
│   │
│   ├── intelligence/
│   │   ├── threat_agent/
│   │   │   └── intel_lookup.py
│   │   │
│   │   └── mitre_agent/
│   │       └── retriever.py
│   │
│   └── responder/
│       ├── decision.py
│       ├── executor.py
│       └── integrations/
│           ├── firewall/
│           └── whatsapp/
│
├── api/
│   └── webhook.py
│
├── mcp_agent/
│   ├── client.py
│   └── server.py
│
├── database/
│   ├── db.py
│   └── mitre/
│       └── chroma_store/
│
├── webView/
│   ├── app.py
│   ├── api_client.py
│   └── pages/
│
├── agentsocx-whatsapp/
│   ├── package.json
│   └── server.js
│
├── tests/
│
├── evaluate.py
├── evaluate_full_pipeline.py
├── requirements.txt
├── agentsocx.db
└── README.md
```

## 5. System Requirements

Before installation, prepare the following software.

| Software | Purpose |
|---|---|
| Ubuntu Linux | Main operating system |
| Python 3.12+ | Python application runtime; verify package compatibility |
| pip | Python package installation |
| Node.js 20+ | WhatsApp gateway runtime, if using Baileys |
| npm | Node.js package manager |
| Ollama | Local LLM and embedding runtime |
| Wazuh | Security monitoring and alert generation |
| SQLite | Incident database |

You also need API credentials for the external threat intelligence services you want to use.

## 6. Installation Guide

### Step 1: Download or Clone the Project

Open a terminal and navigate to the project directory.

```bash
cd ~/Desktop/AgentSOC-X
```

Check the project files:

```bash
pwd
ls -la
```

### Step 2: Create a Python Virtual Environment

```bash
python3 -m venv venv
```

Activate the environment:

```bash
source venv/bin/activate
```

Upgrade pip:

```bash
pip install --upgrade pip
```

### Step 3: Install Python Dependencies

Install the packages listed in `requirements.txt`.

```bash
pip install -r requirements.txt
```

Check the installed packages:

```bash
pip list
```

**Note:** Python dependencies are installed using pip. Node.js packages must be installed separately using npm.

### Step 4: Install and Configure Ollama

Install Ollama using the official instructions:

https://ollama.com/download

Check whether Ollama is available:

```bash
ollama --version
```

Download the required models:

```bash
ollama pull llama3.2:3b
ollama pull nomic-embed-text
```

Check installed models:

```bash
ollama list
```

Test the local LLM:

```bash
ollama run llama3.2:3b
```

Example prompt:

```text
Explain what repeated failed SSH authentication attempts may indicate.
```

Exit the interactive session:

```text
/bye
```

### Step 5: Configure Environment Variables

Create or update the project's `.env` file using the variable names expected by the application.

Example:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
```

Do not commit real API keys, passwords, or session credentials to GitHub.

Check that the application loads the correct environment variable names before running it.

### Step 6: Configure WhatsApp Gateway

AgentSOC-X uses a separate Node.js gateway for WhatsApp notifications.

Check Node.js and npm:

```bash
node --version
npm --version
```

Navigate to the WhatsApp directory:

```bash
cd agentsocx-whatsapp
```

If the gateway uses Baileys, install it and its required dependencies:

```bash
npm install @whiskeysockets/baileys express pino dotenv
```

Start the gateway:

```bash
node server.js
```

If the application uses npm scripts, you can also run:

```bash
npm start
```

**Important:** Use the WhatsApp library imported by the actual `server.js`. If the existing gateway uses `whatsapp-web.js`, retain that implementation rather than replacing it with Baileys without updating the code.

For Baileys, the first connection generally requires linking the WhatsApp account through the QR code or pairing procedure implemented in the gateway.

Keep authentication/session data private.

## 7. Running AgentSOC-X

Start each service in its own terminal.

### Terminal 1: Activate Python Environment

```bash
cd ~/Desktop/AgentSOC-X
source venv/bin/activate
```

### Terminal 2: Start Ollama

Make sure Ollama is running and the required models are available.

```bash
ollama list
```

If the service is not already running, start it using the appropriate method for your Ubuntu installation.

### Terminal 3: Start MCP Services

Start the MCP server or services using the actual entry point and startup command configured in your project.

Check:

```bash
ls mcp_agent/
```

### Terminal 4: Start FastAPI

```bash
cd ~/Desktop/AgentSOC-X
source venv/bin/activate

uvicorn api.webhook:app \
  --host 0.0.0.0 \
  --port 5000 \
  --reload
```

FastAPI API address:

http://127.0.0.1:5000

Swagger API documentation:

http://127.0.0.1:5000/docs

### Terminal 5: Start WhatsApp Gateway

```bash
cd ~/Desktop/AgentSOC-X/agentsocx-whatsapp
node server.js
```

Check gateway health, if the application exposes this endpoint:

```bash
curl http://127.0.0.1:3000/health
```

### Terminal 6: Start Streamlit Dashboard

```bash
cd ~/Desktop/AgentSOC-X
source venv/bin/activate

streamlit run webView/app.py
```

Open the dashboard:

http://localhost:8501

## 8. Testing the Alert API

AgentSOC-X receives security alerts through its FastAPI webhook.

Example test request:

```bash
curl -X POST http://127.0.0.1:5000/alert \
  -H "Content-Type: application/json" \
  -d '{
    "event": "Multiple failed SSH authentication attempts",
    "source_ip": "192.0.2.123",
    "username": "demo_user",
    "attempts": 2
  }'
```

The example uses `192.0.2.123`, a documentation-only IP address. It is suitable for demonstrations and should not be treated as a real attack source.

Check the FastAPI terminal to observe the alert processing workflow.

## 9. Incident Investigation Workflow

After receiving an alert, AgentSOC-X performs its investigation and response workflow.

### Phase 1: Alert Detection and Ingestion

- Wazuh generates a security alert.
- FastAPI receives the alert.
- The Alert Worker processes the incoming event.
- The Incident Builder creates the incident context.

### Phase 2: Agent Orchestration and MCP

- The Agent Orchestrator coordinates investigation tasks.
- The local LLM receives context and available tool definitions.
- The LLM can request relevant tools.
- The MCP Client communicates with the MCP Server.
- Tool results return to the orchestrator for further reasoning.

### Phase 3: Threat Intelligence

The system enriches the source IP using:

- VirusTotal.
- AbuseIPDB.

The results provide additional information about the reputation of the source IP.

### Phase 4: MITRE ATT&CK Knowledge Retrieval

The MITRE retrieval system uses:

- Nomic Embed Text.
- ChromaDB.
- MITRE ATT&CK knowledge.

The system searches for potentially relevant attack techniques using semantic retrieval.

A retrieved technique is an investigation candidate, not proof that an attack occurred.

### Phase 5: Risk Analysis and AI Reasoning

The system combines investigation evidence with campaign information and machine learning-based risk prediction.

The local LLM provides contextual security analysis and recommendations.

### Phase 6: Decision and Response

The Decision Engine evaluates the available information and applies deterministic response policies.

The Response Executor handles the permitted response actions, such as:

- Log-only actions.
- IP blocking.
- Account-related response actions.

Actual execution depends on the implemented policy, validation, and system configuration.

### Phase 7: Incident Storage and Notification

- Incident information is stored in SQLite.
- The Streamlit dashboard displays incident information.
- The WhatsApp gateway can send incident notifications.

## 10. Database

AgentSOC-X uses SQLite as its persistent incident database.

Example database file:

```text
agentsocx.db
```

Check database files:

```bash
find . -maxdepth 3 -name "*.db" -type f
```

Check the SQLite database:

```bash
sqlite3 agentsocx.db ".tables"
```

Display the database schema:

```bash
sqlite3 agentsocx.db ".schema"
```

Example query, if the table and column names match the actual schema:

```sql
SELECT * FROM incidents
ORDER BY id DESC
LIMIT 10;
```

SQLite is included with Python through the `sqlite3` standard-library module. A separate pip installation is not required.

## 11. Important Project Commands

### Display Project Structure

```bash
tree -I 'venv|.venv|__pycache__|node_modules|.git'
```

If `tree` is not installed:

```bash
sudo apt install tree
```

### Find All Python Files

```bash
find . -type f -name "*.py" \
  -not -path "./venv/*" \
  -not -path "./.venv/*"
```

### Find Python Functions and Classes

```bash
grep -RnE '^[[:space:]]*(async[[:space:]]+)?def[[:space:]]|^[[:space:]]*class[[:space:]]' \
  --include="*.py" \
  --exclude-dir=venv \
  --exclude-dir=.venv .
```

### Check Running Services

```bash
ps aux | grep -E 'uvicorn|streamlit|ollama|node'
```

### Check Python Dependencies

```bash
pip list
```

### Check Node.js Dependencies

```bash
cd agentsocx-whatsapp
npm list
```

### Check Ollama Models

```bash
ollama list
```

## 12. Testing and Evaluation

AgentSOC-X includes testing and evaluation scripts.

Example:

```bash
python evaluate.py
```

```bash
python evaluate_full_pipeline.py
```

Check the actual script arguments before running them.

Evaluation should consider:

- Alert ingestion.
- Threat intelligence integration.
- MITRE ATT&CK retrieval.
- Agent orchestration.
- LLM investigation.
- Risk prediction.
- Decision Engine behavior.
- Response execution and safety.
- Database storage.
- Dashboard and notification integration.

Report evaluation results separately from fresh test runs. Processing time may vary with CPU performance, LLM response time, external API availability, and system load.

## 13. Security Considerations

Security is an important part of AgentSOC-X.

- Keep API keys inside environment variables.
- Do not expose private credentials in source code.
- Protect WhatsApp authentication/session files.
- Validate IP addresses before firewall operations.
- Protect trusted infrastructure using configured policies and whitelists.
- Review response policies before enabling real network actions.
- Test with documentation-only IP addresses during demonstrations.
- Keep incident records and audit information.
- Do not expose the FastAPI or dashboard services publicly without suitable access controls.

## 14. Known Limitations

- Local LLM inference can be slower on CPU-only systems.
- Threat intelligence depends on external service availability and API limits.
- MITRE retrieval may return related techniques that require analyst verification.
- ML risk predictions depend on the quality and quantity of training data.
- WhatsApp notifications depend on a working linked session and gateway.
- Real-world deployment requires additional testing, monitoring, and security hardening.

## 15. Troubleshooting

### Python Module Not Found

Activate the virtual environment and reinstall dependencies:

```bash
source venv/bin/activate
pip install -r requirements.txt
```

### Ollama Model Not Found

Check installed models:

```bash
ollama list
```

Download the missing model:

```bash
ollama pull llama3.2:3b
ollama pull nomic-embed-text
```

### FastAPI Port Already in Use

Check the process using port 5000:

```bash
sudo lsof -i :5000
```

### Streamlit Dashboard Not Starting

Check Streamlit installation:

```bash
pip show streamlit
```

Start again:

```bash
streamlit run webView/app.py
```

### WhatsApp Gateway Not Starting

Check Node.js:

```bash
node --version
npm --version
```

Check dependencies:

```bash
cd agentsocx-whatsapp
npm install
npm list
```

Review the terminal output and verify that the WhatsApp library used by `server.js` is installed.

## 16. Future Improvements

Possible future improvements include:

- Improved MITRE ATT&CK retrieval accuracy.
- More comprehensive security datasets.
- Improved ML risk prediction.
- Additional security tool integrations.
- Enhanced dashboard analytics.
- More detailed incident correlation.
- Improved policy management and response auditing.
- Additional testing under real SOC workloads.

## 17. Project Information

**Project:** AgentSOC-X

**Title:** An LLM-Powered Multi-Agent Workflow System for Security Alert Analysis and Incident Response

**Programme:** Information and Communications Engineering (ICE)

**Department:** Computer Science and Engineering (CSE)

**Institution:** East West University

---


The project demonstrates how local LLM reasoning and multi-agent orchestration can support security alert investigation and controlled incident response for small SOC teams.
