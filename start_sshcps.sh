#!/bin/bash

set -u

cd /home/varun/SSHCPS || exit 1

PROJECT="$PWD"
PYTHON="$PROJECT/.venv/bin/python"
LOGS="$PROJECT/service_logs"

mkdir -p "$LOGS"

exec 9>"$PROJECT/.startup.lock"
flock -n 9 || exit 1

FAILED=0

echo "======================================"
echo " SSHCPS AUTOMATIC SERVICE MANAGER"
echo "======================================"

start_system_service() {
    local name="$1"

    if systemctl is-active --quiet "$name"; then
        echo "[RUNNING] $name"
    elif sudo systemctl start "$name"; then
        echo "[STARTED] $name"
    else
        echo "[FAILED] $name"
        FAILED=1
    fi
}

is_running() {
    pgrep -f "^([^ ]*/)?python(3(\.[0-9]+)?)? -u (${PROJECT}/)?${1//./\\.}$" >/dev/null
}

start_python_service() {
    local script="$1"
    local mode="$2"

    if is_running "$script"; then
        echo "[RUNNING] $script"
        return
    fi

    if [ ! -f "$PROJECT/$script" ]; then
        echo "[MISSING] $script"
        FAILED=1
        return
    fi

    if [ "$mode" = "root" ]; then
        sudo -v || { FAILED=1; return; }
        sudo -n sh -c 'nohup "$1" -u "$2" </dev/null >>"$3" 2>&1 & ' \
            sh "$PYTHON" "$PROJECT/$script" "$LOGS/${script%.py}.log" 9>&-
    else
        nohup "$PYTHON" -u "$PROJECT/$script" \
            </dev/null >>"$LOGS/${script%.py}.log" 9>&- 2>&1 &
    fi

    sleep 2

    if is_running "$script"; then
        echo "[STARTED] $script"
    else
        echo "[FAILED] $script"
        FAILED=1
    fi
}

start_system_service nginx
start_system_service postgresql

start_python_service app.py user
start_python_service secure_apps.py user
start_python_service collector.py root
start_python_service packet_collector.py root
start_python_service threat_monitor.py root
start_python_service browser_monitor.py user
start_python_service ai_scheduler.py user
start_python_service browser_ai_scheduler.py user
start_python_service response_engine.py root
start_python_service browser_response_engine.py user
start_python_service dashboard.py user

echo "======================================"
echo " DASHBOARD HEALTH CHECK"
echo "======================================"

if curl -fsS --max-time 10 \
    http://127.0.0.1:5001/api/health >/dev/null; then
    echo "[ONLINE] SSHCPS Dashboard"
else
    echo "[FAILED] Dashboard health check"
    FAILED=1
fi

echo "Logs: $LOGS"
exit "$FAILED"
