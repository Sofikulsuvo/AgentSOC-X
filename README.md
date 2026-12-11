AgentSOC-X
An LLM-Powered Multi-Agent Workflow System for Security Alert Analysis and Incident Response

AgentSOC-X is a locally hosted, Wazuh-centred security alert investigation and controlled-response system. It is designed to help small organizations and small SOC teams investigate security alerts more consistently while keeping the core analysis workflow under their own control.

The system turns an individual SIEM alert into a contextualized incident with supporting threat-intelligence evidence, MITRE ATT&CK context, AI-assisted reasoning, a policy-controlled response decision, and an auditable incident record.
Project status: Capstone project. Setup and runtime requirements can vary with the local Wazuh installation, model availability, threat-intelligence API access, and WhatsApp configuration. Review the configuration notes before running it.

Contents
- Key capabilities
- How it works
- Technology stack
- Repository structure
- Requirements
- Installation
- Configuration
- Running the system
- Submitting a test alert
- Validation
- Security notes
- Limitations
- Contributing
- License
Key capabilities
- Wazuh alert ingestion: receives security alert data through the FastAPI application.
- Incident construction: normalizes alert information and prepares an incident for investigation.
- Multi-agent orchestration: coordinates the investigation workflow and available tools.
- Threat-intelligence lookups: supports VirusTotal and AbuseIPDB reputation checks when valid API credentials are configured.
- MITRE ATT&CK retrieval: searches a ChromaDB knowledge collection using embeddings generated with Ollama's nomic-embed-text model.
- Local LLM reasoning: uses Ollama with llama3.2:3b for AI-assisted analysis.
- Risk prediction: uses the project's machine-learning component to estimate incident risk.
- Policy-controlled response: applies deterministic decision logic before a response action is selected.
- Incident persistence: stores incident information in SQLite.
- Web dashboard: provides a Streamlit interface for viewing incident and threat information.
- WhatsApp notifications: can send notifications through the Node.js WhatsApp gateway when it is configured and connected.
How it works
The high-level workflow is:
1. Wazuh produces an alert.
2. The FastAPI endpoint receives the alert.
3. The incident workflow prepares and normalizes the alert.
4. The orchestrator coordinates the investigation agents and MCP tools.
5. Threat-intelligence sources and MITRE ATT&CK retrieval provide context.
6. The local LLM generates an investigation analysis and recommendation.
7. The ML component estimates risk.
8. The deterministic decision engine evaluates the recommendation against policy.
9. The response component handles the selected action.
10. The incident is stored in SQLite and may be shown in the dashboard or sent through WhatsApp.
Important design principle: AI-generated analysis is not the same as authorization to take action. The intended design separates AI recommendations from deterministic policy decisions. Review and test response-execution behaviour carefully in your own environment before connecting the system to production infrastructure.
Technology stack
Area	Technology
SIEM / alert source	Wazuh
API	Python, FastAPI, Uvicorn
Local LLM runtime	Ollama
LLM model	llama3.2:3b
Embedding model	nomic-embed-text
Vector retrieval	ChromaDB
Threat intelligence	VirusTotal, AbuseIPDB
ATT&CK knowledge	MITRE ATT&CK
Machine learning	Python / scikit-learn components
Database	SQLite
Dashboard	Streamlit
Notification gateway	Node.js, WhatsApp Web.js
Agent/tool integration	Agent orchestrator and MCP tool integration


Repository structure
The main project directories include:
AgentSOC-X/
├── agents/                 # Investigation, intelligence and response agents
├── agentsocx-whatsapp/     # WhatsApp notification gateway
├── api/                    # FastAPI application and API modules
├── database/               # Database code and MITRE-related utilities
├── mcp_agent/              # MCP-related integration
├── webView/                # Streamlit dashboard
├── tests/                  # Project tests, where available
├── requirements.txt        # Main Python dependencies
└── README.md
The repository may contain additional modules and files. This overview is not a complete file inventory.
Requirements
Prepare the following on the host where you intend to run AgentSOC-X:
- Linux environment (the project has been developed and tested in an Ubuntu virtual machine).
- Python 3 and pip.
- Node.js and npm for the WhatsApp gateway.
- Ollama.
- The Ollama models llama3.2:3b and nomic-embed-text.
- A working Wazuh deployment if you want to receive real Wazuh alerts.
- VirusTotal and AbuseIPDB API keys if you want to use those external lookups.
- WhatsApp account/session setup if you want to use WhatsApp notifications.
Exact supported versions should be checked against the installed environment and dependency files. The project is not a one-command Docker deployment.
Installation
1. Clone the repository
git clone https://github.com/Sofikulsuvo/AgentSOC-X.git
cd AgentSOC-X
2. Create and activate a Python virtual environment
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
3. Install Python dependencies
pip install -r requirements.txt
For the Streamlit dashboard, install its separate dependencies:
pip install -r webView/requirements.txt
4. Install Node.js dependencies for WhatsApp
cd agentsocx-whatsapp
npm install
cd ..
5. Install and prepare Ollama models
Install Ollama using the official instructions for your operating system: https://ollama.com/download

Then pull the models:
ollama pull llama3.2:3b
ollama pull nomic-embed-text
Confirm that Ollama can see the models:
ollama list
Ollama must be running and reachable by the application. The current MITRE retriever uses the local Ollama embeddings API.
6. Prepare project data and local services
Some runtime resources are environment-specific and are not included in Git, such as local databases, generated ChromaDB data, model files, and WhatsApp authentication sessions. A fresh clone may therefore require additional initialization before all features are available.

In particular:
- Confirm that the MITRE ATT&CK ChromaDB collection expected by the active retriever exists at database/mitre/chroma_store.
- Confirm that required machine-learning model artifacts are present at the paths expected by the application.
- Configure and connect Wazuh before expecting live SIEM alerts.
- Do not assume that running a database builder is safe without first checking its configured output path and the path used by the runtime retriever.
If a required artifact is missing, consult the relevant project module and setup instructions before generating it. Do not copy local databases, credentials, or WhatsApp sessions from another user's machine.
Configuration
The application may require local configuration for:
- VirusTotal API access.
- AbuseIPDB API access.
- WhatsApp destination number and gateway URL.
- Wazuh integration and alert delivery.
- Local service URLs and other environment-specific settings.
Do not commit secrets. Keep API keys, phone numbers, passwords, tokens, and local .env files out of version control. The repository's .gitignore is intended to exclude local environment files and authentication material.

Before running the system, inspect the configuration variables referenced by the application code and configure them in your local environment. Do not place real credentials in this README or in public issue reports.
Running the system
Run each component in a separate terminal from the project root, unless otherwise noted.
1. Start Ollama
Make sure the Ollama service is running and both required models are available:
ollama list
2. Start the FastAPI backend
From the project root, with the Python virtual environment active:
uvicorn api.webhook:app --host 0.0.0.0 --port 5000
The backend is expected to listen on port 5000. Check the API's actual health route in the current application code or its API documentation before relying on a particular health-check URL.
3. Start the WhatsApp gateway (optional)
In another terminal:
cd ~/Desktop/AgentSOC-X/agentsocx-whatsapp
node server.js
For a different installation location, replace the example path with your actual project path. Complete the WhatsApp authentication flow and confirm the gateway is connected before expecting notifications.
4. Start the Streamlit dashboard (optional)
In another terminal, from the project root with the virtual environment active:
streamlit run webView/app.py
Streamlit normally displays the local dashboard URL in the terminal (commonly http://localhost:8501).
5. Connect Wazuh
Configure your Wazuh integration to deliver the intended alert payload to the FastAPI webhook. Verify the endpoint and payload mapping in the current API implementation before changing a production Wazuh integration.
Submitting a test alert
The project webhook has been used with the /alert route and fields such as event, source_ip, username, and attempts. Confirm the current route and required fields in api/webhook.py before testing.

Example request using a documentation-only IP address:
curl -X POST http://127.0.0.1:5000/alert   -H "Content-Type: application/json"   -d '{
    "event": "SSH authentication test alert",
    "source_ip": "192.0.2.123",
    "username": "demo_user",
    "attempts": 2
  }'
192.0.2.123 is from a reserved documentation range and is used here as a test value, not as a real external attacker address.

Check the backend logs and SQLite incident records to confirm how the alert was processed. A successful HTTP response alone does not prove that every downstream component completed successfully.
Validation
Basic syntax checks can be run from the project root:
# Activate the virtual environment first
source venv/bin/activate

# Compile Python modules
python -m compileall -q agents api mcp_agent

# Check the WhatsApp gateway JavaScript syntax
node --check agentsocx-whatsapp/server.js

# Validate the WhatsApp package manifest
node -e "JSON.parse(require('fs').readFileSync('agentsocx-whatsapp/package.json')); console.log('package.json: valid')"
These checks validate syntax and package-manifest formatting. They do not prove that Wazuh integration, external API credentials, local model inference, response execution, database initialization, or WhatsApp delivery are working end to end.
Security notes
- Run and test the project in an isolated lab before connecting it to production systems.
- Use test hosts and documentation IP addresses for demonstrations.
- Protect API keys and WhatsApp authentication/session files.
- Restrict access to the FastAPI service, dashboard, and notification gateway using appropriate network controls.
- Review the response executor and policy rules before enabling any real blocking or account action.
- Maintain backups of incident data and review audit records.
- Do not expose the development server or dashboard directly to the public internet without appropriate authentication and hardening.
Limitations
- Availability of threat-intelligence enrichment depends on external services, network access, API quotas, and valid credentials.
- Local LLM analysis depends on host resources and model performance.
- Generated vector stores and model artifacts may need to be prepared separately after cloning.
- Wazuh, WhatsApp, and other integrations require environment-specific configuration.
- AI-generated conclusions can be incorrect and must be evaluated against supporting evidence.
- A successful health check or syntax check is not equivalent to a complete security validation.
Contributing
This repository is maintained as an academic capstone project. For bug reports or suggested improvements, open a GitHub issue with:
- A clear description of the problem.
- Steps to reproduce it.
- Relevant sanitized logs.
- Operating system and software versions.
Never include passwords, API keys, access tokens, private incident data, or WhatsApp session files in an issue.
