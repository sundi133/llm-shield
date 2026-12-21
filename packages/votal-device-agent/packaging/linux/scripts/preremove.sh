#!/bin/sh
# Before the files go (.deb: prerm; .rpm: %preun). On an upgrade nothing is
# undone: the new package's postinstall restarts the service with the same
# state. On a removal the service stops, tells Shield it is being uninstalled,
# and puts back every browser policy, CA and shell file it wrote.
#   .deb: $1 = remove | upgrade | deconfigure | failed-upgrade
#   .rpm: $1 = 0 (erase) | 1 or more (upgrade)
set -e
case "$1" in
  upgrade|failed-upgrade|1|2|3) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
  systemctl stop votal-device-agent.service >/dev/null 2>&1 || true
  systemctl disable votal-device-agent.service >/dev/null 2>&1 || true
fi
/opt/votal/device-agent/bin/votal-device-agent uninstall-hooks >/dev/null 2>&1 || true
exit 0
