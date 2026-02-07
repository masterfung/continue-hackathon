#!/bin/sh
# Start Citadel Go binary in the background
echo "Starting Citadel on port 9090..."
citadel serve 9090 &
CITADEL_PID=$!

# Wait for Citadel to be ready
sleep 2

# On Render, PUBLIC_URL is set from the external URL
# Plivo webhooks need this to know where to call back
export PUBLIC_URL="${PUBLIC_URL:-${RENDER_EXTERNAL_URL:-}}"

# Start the Python server
echo "Starting Sentinel server on port ${SERVER_PORT:-${PORT:-5000}}..."
exec python server.py
