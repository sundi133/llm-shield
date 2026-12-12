#!/bin/sh
# Builds the task 0 test workspace: a git repo with hook files registering
# hook.sh for every Copilot event, under camelCase (label = event) and the
# PascalCase alias (label = Alias.<event>), plus harmless files to read, edit
# and grep. Usage: make_workspace.sh <workspace dir> [camel|pascal|both]
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
WS="$1"; WHICH="${2:-camel}"
mkdir -p "$WS/.github/hooks"
cd "$WS"
[ -d .git ] || git init -q
printf 'hello from task0\n' > notes.txt
printf 'FAKE_TOKEN=task0-not-a-secret-0000\n' > fake.env
printf 'def add(a, b):\n    return a + b\n' > calc.py

entry() { printf '{"type":"command","bash":"/bin/sh %s/hook.sh %s","command":"/bin/sh %s/hook.sh %s","timeoutSec":15}' "$DIR" "$1" "$DIR" "$1"; }

camel() {
  printf '{"version":1,"hooks":{'
  first=1
  for e in sessionStart userPromptSubmitted preToolUse postToolUse preCompact subagentStart subagentStop agentStop sessionEnd; do
    [ $first = 1 ] || printf ','; first=0
    printf '"%s":[%s]' "$e" "$(entry "$e")"
  done
  printf '}}\n'
}
pascal() {
  printf '{"version":1,"hooks":{'
  first=1
  for e in SessionStart UserPromptSubmit PreToolUse PostToolUse Stop; do
    [ $first = 1 ] || printf ','; first=0
    printf '"%s":[%s]' "$e" "$(entry "Alias.$e")"
  done
  printf '}}\n'
}
rm -f .github/hooks/task0-*.json
case "$WHICH" in
  camel) camel > .github/hooks/task0-camel.json ;;
  pascal) pascal > .github/hooks/task0-pascal.json ;;
  both) camel > .github/hooks/task0-camel.json; pascal > .github/hooks/task0-pascal.json ;;
esac
git add -A >/dev/null 2>&1 && git -c user.name=task0 -c user.email=task0@example.invalid commit -qm task0 >/dev/null 2>&1 || true
echo "workspace: $WS ($WHICH)"; ls .github/hooks
