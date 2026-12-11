
#!/usr/bin/env bash

# ============================================================
# AgentSOC-X | UNIFIED MANAGEMENT SCRIPT
# Environment Verification + Service Management
# Ubuntu | Python | FastAPI | Ollama | ML | WhatsApp | Dashboard
# ============================================================

set -o pipefail

PROJECT_DIR="$HOME/Desktop/AgentSOC-X"
MODEL="llama3.2:3b"
API_PORT=5000
DASHBOARD_PORT=8501
OLLAMA_PORT=11434

LOG_DIR="$PROJECT_DIR/logs"
PID_DIR="$PROJECT_DIR/run"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

ok()   { echo -e "${GREEN}[OK]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
fail() { echo -e "${RED}[ERROR]${NC} $1"; }
info() { echo -e "${BLUE}[INFO]${NC} $1"; }

mkdir -p "$LOG_DIR" "$PID_DIR"

# ============================================================
# COMMON FUNCTIONS
# ============================================================

check_port() {
    ss -ltn 2>/dev/null | grep -Eq ":$1([[:space:]]|$)"
}

service_alive() {
    local pidfile="$PID_DIR/$1.pid"

    if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
        return 0
    fi

    return 1
}

start_service() {
    local name="$1"
    local command="$2"
    local logfile="$3"
    local pidfile="$4"

    if service_alive "$name"; then
        warn "$name already running"
        return 0
    fi

    info "Starting $name..."

    nohup bash -c "$command" > "$logfile" 2>&1 &
    local pid=$!

    echo "$pid" > "$pidfile"

    sleep 4

    if kill -0 "$pid" 2>/dev/null; then
        ok "$name process started (PID $pid)"
        return 0
    else
        fail "$name failed to start"
        rm -f "$pidfile"
        tail -20 "$logfile" 2>/dev/null
        return 1
    fi
}

# ============================================================
# 1. ENVIRONMENT VERIFICATION
# ============================================================

check_environment() {

    echo
    echo "=================================================="
    echo "       AgentSOC-X ENVIRONMENT VERIFICATION"
    echo "=================================================="

    # Project
    echo
    echo "[1] PROJECT DIRECTORY"

    if [ ! -d "$PROJECT_DIR" ]; then
        fail "Project directory not found: $PROJECT_DIR"
        return 1
    fi

    cd "$PROJECT_DIR" || return 1

    ok "Project directory: $PROJECT_DIR"
    echo "Current directory: $(pwd)"

    # System
    echo
    echo "[2] SYSTEM INFORMATION"

    lsb_release -a 2>/dev/null || true
    echo "Kernel: $(uname -r)"
    echo "Python: $(python3 --version 2>&1)"
    echo "Pip: $(python3 -m pip --version 2>&1)"

    # Structure
    echo
    echo "[3] PROJECT STRUCTURE"

    for DIR in api whatsapp graph_engine wazuh webView agents database tests; do
        if [ -d "$DIR" ]; then
            ok "$DIR/"
        else
            warn "$DIR/ not found"
        fi
    done

    echo
    echo "Project files:"
    find . -maxdepth 2 -type f \
        ! -path './.git/*' \
        ! -path './venv/*' \
        ! -path './.venv/*' \
        | sort | head -100

    # Virtual environment
    echo
    echo "[4] PYTHON ENVIRONMENT"

    if [ -f "$PROJECT_DIR/venv/bin/activate" ]; then
        source "$PROJECT_DIR/venv/bin/activate"
        ok "Existing venv activated"
        python --version
    elif [ -f "$PROJECT_DIR/.venv/bin/activate" ]; then
        source "$PROJECT_DIR/.venv/bin/activate"
        ok "Existing .venv activated"
        python --version
    else
        warn "No virtual environment found"
    fi

    # Dependencies
    echo
    echo "[5] PYTHON DEPENDENCIES"

    for PACKAGE in fastapi uvicorn requests pandas numpy sklearn chromadb dotenv; do
        if python -c "import $PACKAGE" >/dev/null 2>&1; then
            ok "$PACKAGE installed"
        else
            warn "$PACKAGE missing or import unavailable"
        fi
    done

    # Ollama
    echo
    echo "[6] OLLAMA SERVICE"

    if command -v ollama >/dev/null 2>&1; then

        ollama --version

        if ! curl -fsS "http://127.0.0.1:$OLLAMA_PORT/api/tags" >/dev/null 2>&1; then
            info "Attempting to start Ollama"
            sudo systemctl start ollama 2>/dev/null || true
            sleep 5
        fi

        if curl -fsS "http://127.0.0.1:$OLLAMA_PORT/api/tags" >/dev/null 2>&1; then
            ok "Ollama API responding"
            ollama list

            if ollama list | grep -q "$MODEL"; then
                ok "$MODEL installed"
            else
                warn "$MODEL not installed"
            fi
        else
            fail "Ollama API unavailable"
        fi
    else
        fail "Ollama not installed"
    fi

    # Environment variables
    echo
    echo "[7] ENVIRONMENT CONFIGURATION"

    if [ -f "$PROJECT_DIR/.env" ]; then
        ok ".env file found"
        info "API keys are hidden"
    else
        warn ".env file missing"
    fi

    # ML model
    echo
    echo "[8] ML MODEL"

    find "$PROJECT_DIR" -maxdepth 5 -type f \
        -name "risk_model.pkl" -print

    # API
    echo
    echo "[9] FASTAPI ENTRY POINT"

    if [ -f "$PROJECT_DIR/api/webhook.py" ]; then
        ok "api/webhook.py found"
    else
        fail "api/webhook.py missing"
    fi

    # WhatsApp
    echo
    echo "[10] WHATSAPP SERVICE"

    if [ -f "$PROJECT_DIR/agentsocx-whatsapp/server.js" ]; then
        ok "agentsocx-whatsapp/server.js found"
    elif [ -f "$PROJECT_DIR/agentsocx-whatsapp_backup/server.js" ]; then
        warn "Only backup WhatsApp server found"
    else
        warn "WhatsApp server not found"
    fi

    # Ports
    echo
    echo "[11] PORT CHECK"

    for PORT in 5000 8501 11434; do
        if check_port "$PORT"; then
            ok "Port $PORT active"
        else
            info "Port $PORT free"
        fi
    done

    echo
    echo "=================================================="
    echo "       ENVIRONMENT CHECK COMPLETED"
    echo "=================================================="

    return 0
}

# ============================================================
# 2. START SERVICES
# ============================================================

start_agentsocx() {

    echo
    echo "=================================================="
    echo "          AgentSOC-X STARTUP"
    echo "=================================================="

    if [ ! -d "$PROJECT_DIR" ]; then
        fail "Project directory missing"
        return 1
    fi

    cd "$PROJECT_DIR" || return 1

    # Python environment
    if [ -f "$PROJECT_DIR/venv/bin/activate" ]; then
        source "$PROJECT_DIR/venv/bin/activate"
    elif [ -f "$PROJECT_DIR/.venv/bin/activate" ]; then
        source "$PROJECT_DIR/.venv/bin/activate"
    else
        fail "Python virtual environment missing"
        return 1
    fi

    # Python dependencies
    if ! python -c "import fastapi, uvicorn" 2>/dev/null; then
        fail "FastAPI/Uvicorn missing. Resolve dependencies first."
        return 1
    fi

    ok "Python environment ready"

    # Ollama
    echo
    info "Starting AI engine"

    if ! curl -fsS "http://127.0.0.1:$OLLAMA_PORT/api/tags" >/dev/null 2>&1; then
        sudo systemctl start ollama 2>/dev/null || true
        sleep 5
    fi

    if ! curl -fsS "http://127.0.0.1:$OLLAMA_PORT/api/tags" >/dev/null 2>&1; then
        fail "Ollama unavailable"
        return 1
    fi

    if ! ollama list | grep -q "$MODEL"; then
        fail "$MODEL not installed. Run ollama pull $MODEL"
        return 1
    fi

    ok "Ollama and $MODEL ready"

    # AI test
    info "Testing AI model"

    if ollama run "$MODEL" "Reply exactly: AgentSOC-X READY" \
        > "$LOG_DIR/ollama-test.log" 2>&1; then
        ok "AI model test completed"
    else
        warn "AI model test failed; see logs/ollama-test.log"
    fi

    # ML model
    if [ -f "$PROJECT_DIR/agents/intelligence/ml_models/risk_model.pkl" ]; then
        ok "ML risk model found"
    else
        warn "ML risk model missing"
    fi

    # FastAPI
    echo
    info "Starting FastAPI"

    if curl -fsS "http://127.0.0.1:$API_PORT/openapi.json" >/dev/null 2>&1; then
        ok "FastAPI already responding"
    elif check_port "$API_PORT"; then
        fail "Port $API_PORT is occupied by another process"
    else
        start_service "fastapi" \
            "cd '$PROJECT_DIR' && source '$PROJECT_DIR/venv/bin/activate' && exec uvicorn api.webhook:app --host 0.0.0.0 --port $API_PORT" \
            "$LOG_DIR/fastapi.log" "$PID_DIR/fastapi.pid"
    fi

    # WhatsApp
    echo
    info "Starting WhatsApp service"

    WA_DIR=""

    if [ -f "$PROJECT_DIR/agentsocx-whatsapp/server.js" ]; then
        WA_DIR="$PROJECT_DIR/agentsocx-whatsapp"
    elif [ -f "$PROJECT_DIR/agentsocx-whatsapp_backup/server.js" ]; then
        WA_DIR="$PROJECT_DIR/agentsocx-whatsapp_backup"
    fi

    if [ -n "$WA_DIR" ]; then
        if [ ! -d "$WA_DIR/node_modules" ]; then
            warn "WhatsApp node_modules missing. Run npm install manually in $WA_DIR"
        elif [ -f "$WA_DIR/package.json" ]; then
            if node -e "process.exit(require('./$WA_DIR/package.json').scripts?.start ? 0 : 1)" 2>/dev/null; then
                start_service "whatsapp" \
                    "cd '$WA_DIR' && npm start" \
                    "$LOG_DIR/whatsapp.log" "$PID_DIR/whatsapp.pid"
            else
                warn "No npm start script. WhatsApp not started."
            fi
        fi
    else
        warn "WhatsApp server not found"
    fi

    # Dashboard
    echo
    info "Starting web dashboard"

    if [ -f "$PROJECT_DIR/webView/app.py" ]; then
        if python -c "import streamlit" >/dev/null 2>&1; then
            if curl -fsS "http://127.0.0.1:$DASHBOARD_PORT/" >/dev/null 2>&1; then
                ok "Dashboard already responding"
            elif check_port "$DASHBOARD_PORT"; then
                warn "Dashboard port occupied"
            else
                start_service "dashboard" \
                    "cd '$PROJECT_DIR' && source '$PROJECT_DIR/venv/bin/activate' && exec streamlit run webView/app.py --server.address 0.0.0.0 --server.port $DASHBOARD_PORT" \
                    "$LOG_DIR/dashboard.log" "$PID_DIR/dashboard.pid"
            fi
        else
            warn "Streamlit not installed in active Python environment"
        fi
    else
        warn "webView/app.py missing"
    fi

    # Final health check
    echo
    echo "=================================================="
    echo "           AGENTSOC-X HEALTH STATUS"
    echo "=================================================="

    for PORT in "$OLLAMA_PORT" "$API_PORT" "$DASHBOARD_PORT"; do
        if check_port "$PORT"; then
            ok "Port $PORT ACTIVE"
        else
            warn "Port $PORT NOT ACTIVE"
        fi
    done

    echo
    echo "API:       http://localhost:$API_PORT/docs"
    echo "Dashboard: http://localhost:$DASHBOARD_PORT"
    echo "Ollama:    http://localhost:$OLLAMA_PORT"
    echo "Logs:      $LOG_DIR"
    echo
    echo "Startup attempt completed."
    echo "End-to-end incident response still requires testing."
}

# ============================================================
# 3. STOP SERVICES
# ============================================================

stop_agentsocx() {

    echo
    echo "=================================================="
    echo "          STOPPING AgentSOC-X"
    echo "=================================================="

    for SERVICE in dashboard whatsapp fastapi; do

        PIDFILE="$PID_DIR/$SERVICE.pid"

        if [ -f "$PIDFILE" ]; then

            PID=$(cat "$PIDFILE")

            if kill -0 "$PID" 2>/dev/null; then
                kill "$PID"
                ok "$SERVICE stopped"
            else
                warn "$SERVICE was not running"
            fi

            rm -f "$PIDFILE"

        else
            info "$SERVICE has no recorded PID"
        fi
    done

    echo
    info "Ollama and Wazuh system services were not stopped."
}

# ============================================================
# 4. SERVICE STATUS
# ============================================================

show_status() {

    echo
    echo "=================================================="
    echo "             AGENTSOC-X STATUS"
    echo "=================================================="

    for SERVICE in fastapi whatsapp dashboard; do
        if service_alive "$SERVICE"; then
            ok "$SERVICE process running"
        else
            warn "$SERVICE process not confirmed"
        fi
    done

    for PORT in "$OLLAMA_PORT" "$API_PORT" "$DASHBOARD_PORT"; do
        if check_port "$PORT"; then
            ok "Port $PORT active"
        else
            warn "Port $PORT inactive"
        fi
    done

    echo
    echo "FastAPI: http://localhost:$API_PORT/docs"
    echo "Dashboard: http://localhost:$DASHBOARD_PORT"
    echo "Logs: $LOG_DIR"
}

# ============================================================
# 5. LOG VIEWER
# ============================================================

show_logs() {

    SERVICE="${2:-fastapi}"

    case "$SERVICE" in
        fastapi|whatsapp|dashboard|ollama-test)
            LOGFILE="$LOG_DIR/$SERVICE.log"
            ;;
        *)
            fail "Unknown log name"
            echo "Available: fastapi whatsapp dashboard ollama-test"
            return 1
            ;;
    esac

    if [ -f "$LOGFILE" ]; then
        tail -n 60 -f "$LOGFILE"
    else
        fail "Log file not found: $LOGFILE"
    fi
}

# ============================================================
# MAIN COMMAND HANDLER
# ============================================================

case "${1:-menu}" in

    check)
        check_environment
        ;;

    start)
        check_environment || exit 1
        start_agentsocx
        ;;

    stop)
        stop_agentsocx
        ;;

    status)
        show_status
        ;;

    logs)
        show_logs "$@"
        ;;

    menu|*)
        echo
        echo "=================================================="
        echo "          AgentSOC-X MANAGEMENT"
        echo "=================================================="
        echo
        echo "Usage:"
        echo "  ./agentsocx.sh check"
        echo "  ./agentsocx.sh start"
        echo "  ./agentsocx.sh stop"
        echo "  ./agentsocx.sh status"
        echo "  ./agentsocx.sh logs fastapi"
        echo "  ./agentsocx.sh logs whatsapp"
        echo "  ./agentsocx.sh logs dashboard"
        echo
        ;;
esac

