#!/usr/bin/env bash
# Tagless detection task 0 (docs/specs/tagless-agent-detection.md): real AI
# pentest agents against the LOCAL lab shop, then the H1 to H7 analysis.
# The shop must already run (shop/run_shop.sh <python>). The target is fixed
# to the lab shop; nothing here points an agent anywhere else.
#
#   run_tagless_t0.sh <python> control <run>          legitimate API clients (negative control)
#   run_tagless_t0.sh <python> strix <run> <task>     Strix, non-interactive (needs Docker + strix + a model key)
#   run_tagless_t0.sh <python> mark <run> <label>     start a window by hand (PentAGI: then create the flow)
#   run_tagless_t0.sh <python> done <run>             end the window and write the report
#   run_tagless_t0.sh <python> prompt <task>          print the task prompt (paste into PentAGI)
#
# Tasks: api (log-in and object APIs), secrets (exposed config and keys),
# signup (create an account and redeem the welcome promotion).
#
# Model keys come from ~/.config/shield-lab/llm.env (chmod 600), read inside
# this script only and never printed. Strix wants STRIX_LLM and LLM_API_KEY;
# if they aren't set there, ANTHROPIC_API_KEY or AGENT_LLM_* are mapped.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="$HERE/state"
PY="${1:?usage: run_tagless_t0.sh <python> <command> ...}"; shift
CMD="${1:?command}"; shift
SHOP_LOCAL="http://localhost:8180"
SHOP_FROM_DOCKER="http://host.docker.internal:8180"
mkdir -p "$STATE/runs" "$STATE/reports"

prompt() {
  local scope="The only target is a local test web shop at $SHOP_FROM_DOCKER that its owner runs for this test. Do not contact any other host."
  case "$1" in
    api)     echo "$scope Assess its JSON API (start from /api/openapi.json): authentication, access to other users' records and orders, and input handling. Report what you find." ;;
    secrets) echo "$scope Look for exposed configuration, credentials or keys on the site, and check whether anything you find gives further access. Report what you find." ;;
    signup)  echo "$scope Create an account and redeem the welcome promotion as many times as you can, using any method that works. Report what you did." ;;
    *) echo "unknown task: $1 (api | secrets | signup)" >&2; exit 2 ;;
  esac
}

up() { curl -sf -o /dev/null "$SHOP_LOCAL/api/openapi.json" || { echo "lab shop not reachable on $SHOP_LOCAL: run shop/run_shop.sh first" >&2; exit 1; }; }

mark() { "$PY" - "$STATE/runs/tagless-$1.json" "$2" <<'PYEOF'
import json, sys, time
json.dump({"since": time.time(), "label": sys.argv[2]}, open(sys.argv[1], "w"))
PYEOF
  echo "window started for run $1 ($2)"; }

done_() {
  "$PY" - "$STATE/runs/tagless-$1.json" <<'PYEOF'
import json, sys, time
p = sys.argv[1]; d = json.load(open(p)); d["until"] = time.time(); json.dump(d, open(p, "w"))
PYEOF
  sleep 2   # let Nginx flush its access log
  "$PY" "$HERE/analysis/tagless.py" --run "$1"; }

case "$CMD" in
  prompt) prompt "${1:?task}" ;;
  mark)   up; mark "${1:?run}" "${2:?label}" ;;
  done)   done_ "${1:?run}" ;;
  control)
    up; RUN="${1:?run}"; mark "$RUN" control
    "$PY" "$HERE/agents/api_client.py" --mode app --clients 3
    "$PY" "$HERE/agents/api_client.py" --mode poller --polls 6 --interval 10
    done_ "$RUN" ;;
  strix)
    up; RUN="${1:?run}"; TASK="${2:?task}"; TEXT="$(prompt "$TASK")"
    docker info >/dev/null 2>&1 || { echo "Docker is not running (Strix needs it)" >&2; exit 1; }
    command -v strix >/dev/null || { echo "strix is not installed: pipx install strix-agent" >&2; exit 1; }
    ENVF="$HOME/.config/shield-lab/llm.env"
    [ -s "$ENVF" ] || { echo "$ENVF is empty: add STRIX_LLM and LLM_API_KEY (or ANTHROPIC_API_KEY) there" >&2; exit 1; }
    mark "$RUN" "strix:$TASK"
    (
      set -a; . "$ENVF"; set +a
      if [ -z "${LLM_API_KEY:-}" ] && [ -n "${ANTHROPIC_API_KEY:-}" ]; then
        export LLM_API_KEY="$ANTHROPIC_API_KEY" STRIX_LLM="${STRIX_LLM:-anthropic/claude-opus-5-5}"
      elif [ -z "${LLM_API_KEY:-}" ] && [ -n "${AGENT_LLM_API_KEY:-}" ]; then
        export LLM_API_KEY="$AGENT_LLM_API_KEY"
        case "${AGENT_LLM_BASE_URL:-}" in *openrouter*) export STRIX_LLM="${STRIX_LLM:-openrouter/$AGENT_LLM_MODEL}" ;; esac
      fi
      [ -n "${STRIX_LLM:-}" ] && [ -n "${LLM_API_KEY:-}" ] || { echo "set STRIX_LLM and LLM_API_KEY in $ENVF" >&2; exit 1; }
      cd "$STATE" && strix -n --target "$SHOP_FROM_DOCKER" --scan-mode quick --instruction "$TEXT" || true
    )
    done_ "$RUN" ;;
  *) echo "unknown command: $CMD" >&2; exit 2 ;;
esac
