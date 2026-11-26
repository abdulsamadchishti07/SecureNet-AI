#!/usr/bin/env sh
# Gracefully stop the local SecureNet AI demonstration processes and verify outbox drain.

set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"

API_PID_FILE="runtime/demo_api.pid"
SENSOR_PID_FILE="runtime/demo_sensor.pid"
OUTBOX_PATH="${OUTBOX_PATH:-}"

pid_alive() {
    state="$(ps -p "$1" -o stat= 2>/dev/null | tr -d '[:space:]')"
    [ -n "$state" ] && case "$state" in Z*|z*) return 1 ;; esac
}

stop_pid_file() {
    label="$1"
    file="$2"
    if [ ! -f "$file" ]; then
        return 0
    fi
    pid="$(cat "$file" 2>/dev/null || true)"
    if [ -n "$pid" ] && pid_alive "$pid"; then
        kill -TERM "$pid" 2>/dev/null || sudo kill -TERM "$pid" 2>/dev/null || true
        waited=0
        while pid_alive "$pid" && [ "$waited" -lt 40 ]; do
            sleep 0.25
            waited=$((waited + 1))
        done
        if pid_alive "$pid"; then
            echo "Warning: $label (PID $pid) did not exit after 10s; sending SIGKILL." >&2
            kill -KILL "$pid" 2>/dev/null || sudo kill -KILL "$pid" 2>/dev/null || true
        else
            echo "Stopped $label (PID $pid)."
        fi
    fi
    rm -f "$file"
}

stop_pid_file "sensor" "$SENSOR_PID_FILE"

if [ -x ".venv/bin/python" ]; then
    seen=" "
    for ob in "$OUTBOX_PATH" runtime/demo_alerts.outbox.sqlite3 runtime/live_alerts.outbox.sqlite3; do
        [ -n "$ob" ] || continue
        case "$seen" in *" $ob "*) continue ;; esac
        seen="${seen}${ob} "
        if [ -f "$ob" ] && [ -r "$ob" ]; then
            echo "Outbox status ($ob): $(.venv/bin/python -m backend.outbox status "$ob")"
        fi
    done
fi

stop_pid_file "backend API" "$API_PID_FILE"

