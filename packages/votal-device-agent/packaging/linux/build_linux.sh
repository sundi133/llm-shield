#!/bin/bash
# Build the Linux packages: PyInstaller (onedir), then nfpm for .deb and .rpm
# (docs/specs/linux-vdi-agent.md §6). One build serves Ubuntu, Debian, RHEL,
# Rocky and SUSE on x86_64: build on the oldest glibc we support (the release
# job runs in a manylinux_2_28 / RHEL 8 container).
#
#   ./build_linux.sh                 (version from votal_device_agent/_version.py)
#   VERSION=0.18.0 ./build_linux.sh  (override)
#
# Needs python3 with requirements.txt and pyinstaller, and nfpm on PATH.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PKG_ROOT="$(cd "$HERE/../.." && pwd)"            # packages/votal-device-agent
REPO="$(cd "$PKG_ROOT/../.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$PKG_ROOT/votal_device_agent/_version.py")}"
OUT="${OUT:-$PKG_ROOT/dist}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

python3 -m PyInstaller --noconfirm --clean --onedir --name votal-device-agent \
  --distpath "$WORK/dist" --workpath "$WORK/build" --specpath "$WORK" \
  --paths "$PKG_ROOT" --paths "$REPO" --paths "$REPO/packages/shield-mavlink" \
  --collect-submodules votal_device_agent --collect-submodules icap \
  --collect-submodules shield_mavlink --collect-all mitmproxy \
  --collect-data certifi \
  "$HERE/../entry.py"

mkdir -p "$OUT"
cd "$HERE"
# The names the rollout kit's install.sh downloads (rollout_kit.linux_packages).
DEB="votal-device-agent_${VERSION}_amd64.deb"
RPM="votal-device-agent-${VERSION}-1.x86_64.rpm"
# nfpm expands variables in `version` but not in a file's `src`: write the
# config with both filled in. Relative srcs resolve from here ($HERE).
sed -e "s|\${STAGE}|$WORK/dist|g" -e "s|\${VERSION}|$VERSION|g" nfpm.yaml > "$WORK/nfpm.yaml"
if grep -q '\${' "$WORK/nfpm.yaml"; then
  echo "nfpm.yaml: a variable was left unfilled" >&2; exit 1
fi
nfpm pkg --config "$WORK/nfpm.yaml" --packager deb --target "$OUT/$DEB"
nfpm pkg --config "$WORK/nfpm.yaml" --packager rpm --target "$OUT/$RPM"
ls -1 "$OUT/$DEB" "$OUT/$RPM"
