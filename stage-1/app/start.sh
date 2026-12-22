#!/bin/sh
# Start script: reads PORT from the environment (default 8080)
PORT="${PORT:-8080}"
exec uvicorn app.main:app --host 0.0.0.0 --port "$PORT"
