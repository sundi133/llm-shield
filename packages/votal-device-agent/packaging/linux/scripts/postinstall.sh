#!/bin/sh
# After install and after every upgrade (.deb: configure; .rpm: %post).
# Applies the settings in /etc/votal/device-agent/managed.json when they are
# already there (the rollout kit's install.sh puts them first), then starts
# the service. Without systemd (a container build) only the files are laid
# down; the service starts at the next boot.
set -e
AGENT=/opt/votal/device-agent/bin/votal-device-agent
install -d -m 0755 /etc/votal/device-agent /var/lib/votal/device-agent/state /var/log/votal
"$AGENT" install-hooks >/dev/null 2>&1 || echo "votal-device-agent: install-hooks did not finish; the service applies the settings when it starts" >&2
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl enable votal-device-agent.service >/dev/null 2>&1 || true
  systemctl restart votal-device-agent.service || true
fi
exit 0
