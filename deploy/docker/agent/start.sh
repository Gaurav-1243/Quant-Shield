#!/bin/sh
# Enrol the Linux server agent on first start, then run its telemetry loop.
#
# The enrolment token is written by the control-plane bootstrap into the shared
# data volume (/data/dev/agent.json). No secret is baked into the image.
set -eu

STATE_DIR="${QS_AGENT_STATE_DIR:-/state}"
STATE="${STATE_DIR}/agent.json"
CONTROL_PLANE="${QS_AGENT_CONTROL_PLANE:-http://control-plane:8000}"

mkdir -p "$STATE_DIR"

if [ ! -f "$STATE" ]; then
  TOKEN_FILE="${QS_AGENT_ENROLMENT_FILE:-/data/dev/agent.json}"
  if [ ! -f "$TOKEN_FILE" ]; then
    echo "waiting for the control plane to publish an enrolment token at $TOKEN_FILE" >&2
    for _ in $(seq 1 60); do
      sleep 2
      [ -f "$TOKEN_FILE" ] && break
    done
  fi
  [ -f "$TOKEN_FILE" ] || { echo "no enrolment token found; cannot enrol" >&2; exit 1; }
  TOKEN=$(python -c "import json,sys; print(json.load(open(sys.argv[1]))['enrollment_token'])" "$TOKEN_FILE")
  quantshield-agent enroll --control-plane "$CONTROL_PLANE" --token "$TOKEN" --state "$STATE" --label env=docker --label role=server
fi

exec quantshield-agent run --state "$STATE" --interval "${QS_AGENT_INTERVAL:-60}"
