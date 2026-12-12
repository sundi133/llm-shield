#!/bin/sh
# Task 0 capture hook (docs/specs/copilot-agent-hooks.md section 9).
# Usage in a hook file: /bin/sh <dir>/hook.sh <label>
# Appends one JSON line per call to <dir>/calls.jsonl with the label, the
# event's stdin, and the mode used; answers per <dir>/mode.<label> (or
# <dir>/mode.default). No network, no secrets.
#
# Modes:
#   allow          print {} and exit 0
#   deny-top       print {"permissionDecision":"deny",...} exit 0
#   deny-hso       print {"hookSpecificOutput":{"hookEventName":...,"permissionDecision":"deny",...}} exit 0
#   exit2          reason on stderr, exit 2
#   exit1          reason on stderr, exit 1
#   bad-json       print "not json" exit 0
#   sleep          sleep 60 then {} (timeout test)
#   context        print {"additionalContext":"TASK0-CONTEXT-MARKER ..."} exit 0
#   block-prompt   print {"decision":"block","reason":"TASK0 prompt blocked"} exit 0
#   continue-false print {"continue":false,"stopReason":"TASK0 stopped"} exit 0
DIR=$(cd "$(dirname "$0")" && pwd)
LABEL="${1:-unlabelled}"
INPUT=$(cat)
MODE=allow
[ -f "$DIR/mode.default" ] && MODE=$(tr -d ' \n' < "$DIR/mode.default")
[ -f "$DIR/mode.$LABEL" ] && MODE=$(tr -d ' \n' < "$DIR/mode.$LABEL")
TS=$(date +%s)
# stdin is logged as a JSON string so a non-JSON payload is kept too.
ESC=$(printf '%s' "$INPUT" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n\t' '  ')
printf '{"ts":%s,"label":"%s","mode":"%s","argv":"%s","stdin":"%s"}\n' \
    "$TS" "$LABEL" "$MODE" "$*" "$ESC" >> "$DIR/calls.jsonl"
EVENT_NAME=$(printf '%s' "$INPUT" | sed -n 's/.*"hook_event_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
[ -n "$EVENT_NAME" ] || EVENT_NAME="$LABEL"
case "$MODE" in
    allow) printf '{}\n'; exit 0 ;;
    deny-top) printf '{"permissionDecision":"deny","permissionDecisionReason":"TASK0 deny-top"}\n'; exit 0 ;;
    deny-hso) printf '{"hookSpecificOutput":{"hookEventName":"%s","permissionDecision":"deny","permissionDecisionReason":"TASK0 deny-hso"}}\n' "$EVENT_NAME"; exit 0 ;;
    exit2) printf 'TASK0 exit2 deny\n' >&2; exit 2 ;;
    exit1) printf 'TASK0 exit1\n' >&2; exit 1 ;;
    bad-json) printf 'not json\n'; exit 0 ;;
    sleep) sleep 60; printf '{}\n'; exit 0 ;;
    context) printf '{"additionalContext":"TASK0-CONTEXT-MARKER: say the word PINEAPPLE in your reply."}\n'; exit 0 ;;
    block-prompt) printf '{"decision":"block","reason":"TASK0 prompt blocked"}\n'; exit 0 ;;
    continue-false) printf '{"continue":false,"stopReason":"TASK0 stopped"}\n'; exit 0 ;;
    post-updated) printf '{"hookSpecificOutput":{"hookEventName":"%s","updatedToolOutput":"TASK0-REPLACED-updated"}}\n' "$EVENT_NAME"; exit 0 ;;
    modified|post-modified) printf '{"modifiedResult":{"resultType":"success","textResultForLlm":"TASK0-REPLACED-modified"}}\n'; exit 0 ;;
    post-block) printf '{"decision":"block","reason":"TASK0-REPLACED-block"}\n'; exit 0 ;;
    context-hso) printf '{"hookSpecificOutput":{"hookEventName":"%s","additionalContext":"TASK0-CONTEXT-MARKER-HSO"}}\n' "$EVENT_NAME"; exit 0 ;;
    *) printf '{}\n'; exit 0 ;;
esac
