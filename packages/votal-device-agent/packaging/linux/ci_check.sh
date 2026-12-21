#!/bin/bash
# CI: checks an installed .deb or .rpm in a container without a running
# systemd (docs/specs/linux-vdi-agent.md §8). Run as root from the repo root.
set -euo pipefail
WANT=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' packages/votal-device-agent/votal_device_agent/_version.py)
BIN=/usr/bin/votal-device-agent

test "$("$BIN" version)" = "$WANT"
test -x /opt/votal/device-agent/bin/votal-native-host
printf '\x11\x00\x00\x00{"type": "hello"}' | /opt/votal/device-agent/bin/votal-native-host --config=/nonexistent | tail -c +5
echo
systemd-analyze verify /usr/lib/systemd/system/votal-device-agent.service
"$BIN" notify-check | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['sender'] == 'linux', d" 2>/dev/null \
  || "$BIN" notify-check | grep -q '"sender": "linux"'
# The Claude Code hook scripts are in the frozen binary (agent_hooks.py).
"$BIN" claude-code-hook | grep -q sh_sha256

# Settings: a world-readable managed.json is refused; a 0600 one applies.
CONF=/etc/votal/device-agent/managed.json
cat > "$CONF" <<'EOF'
{"ShieldURL": "https://shield.example.invalid", "TenantID": "ci", "Fleet": "ci",
 "PinnedPublicKey": "abababababababababababababababababababababababababababababababab",
 "EnrollmentToken": "vde.ci", "IncludeProxy": true, "IncludeFirefox": true,
 "ExtensionIDs": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
 "ExtensionUpdateURL": "https://shield.example.invalid/ext/updates.xml"}
EOF
chmod 644 "$CONF"
"$BIN" install-hooks | grep -q "no MDM settings yet"
chmod 600 "$CONF"
"$BIN" install-hooks
grep -q pac_script /etc/opt/chrome/policies/managed/votal-device-agent.json
grep -q ExtensionInstallForcelist /etc/opt/edge/policies/managed/votal-device-agent.json
grep -q network.http.http3.enable /etc/firefox/policies/policies.json
test -f /etc/opt/chrome/native-messaging-hosts/ai.votal.device_agent.json
"$BIN" verify || true        # not enrolled in CI: print the checks, do not fail

# Removal puts every file back.
if command -v apt-get >/dev/null; then
  apt-get remove -y -q votal-device-agent
else
  dnf remove -y votal-device-agent
fi
test ! -e /etc/opt/chrome/policies/managed/votal-device-agent.json
test ! -e /etc/firefox/policies/policies.json
test ! -e /etc/opt/chrome/native-messaging-hosts/ai.votal.device_agent.json
echo "linux package checks passed"
