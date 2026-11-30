#!/bin/sh
# Runs one Copilot CLI prompt in the task 0 workspace against the scripted
# model on 127.0.0.1:18765 (model_stub.py), offline, with a 120 s cap.
# Usage: run.sh "<prompt>" [extra copilot args...]
T=$(cd "$(dirname "$0")" && pwd)
PROMPT="$1"; shift
export COPILOT_HOME="$T/home" COPILOT_OFFLINE=true \
       COPILOT_PROVIDER_BASE_URL=http://127.0.0.1:18765/v1 COPILOT_MODEL=gpt-4o \
       COPILOT_ALLOW_ALL=true
mkdir -p "$COPILOT_HOME"
cd "$T/ws" || exit 1
perl -e 'alarm shift; exec @ARGV' 120 copilot -p "$PROMPT" --allow-all "$@" 2>&1
echo "copilot exit=$?"
