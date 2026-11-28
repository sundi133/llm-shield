#!/bin/sh
# Writes a macOS configuration profile that sets who and which device the
# VotalAI Guardrails extension reports (the extension reads userId and
# deviceId from browser policy only). Firefox always; Chrome and Edge when
# their extension ID is given.
#
#   sh make-extension-profile.sh [-c <chrome-edge-extension-id>] [-u <user-id>]
#                                [-d <device-id>] [-o <file>]
#
# -c: chrome://extensions, Developer mode on, the "ID" line under VotalAI
#     Guardrails (it depends on the folder an unpacked extension was loaded
#     from; a force-installed CRX has the ID scripts/pack_extension.py prints).
#     Without it the profile covers Firefox only, whose add-on id is fixed.
# -u: default the macOS account signed in at the screen.
# -d: default the computer name.
# -o: default votal-guardrails-extension-identity.mobileconfig
#
# Install: double-click the .mobileconfig, then System Settings, Privacy &
# Security (or General), Profiles / Device Management, Install. With MDM, push
# the same payloads instead. Only the user and device names go in the
# profile, never the tenant key.
set -eu

# The Firefox add-on id (scripts/pack_extension.py GECKO_ID).
FIREFOX_ID="{6080efd5-81dd-480f-af95-2d1b30ea020b}"

ID="" USER_ID="" DEVICE_ID="" OUT="votal-guardrails-extension-identity.mobileconfig"
while getopts c:u:d:o: opt; do
    case $opt in
        c) ID=$OPTARG ;;
        u) USER_ID=$OPTARG ;;
        d) DEVICE_ID=$OPTARG ;;
        o) OUT=$OPTARG ;;
        *) echo "usage: sh make-extension-profile.sh [-c id] [-u user] [-d device] [-o file]" >&2; exit 2 ;;
    esac
done
if [ -n "$ID" ]; then
    case $ID in *[!a-p]*) echo "The Chrome/Edge extension ID is 32 letters a to p." >&2; exit 1 ;; esac
    [ ${#ID} -eq 32 ] || { echo "The Chrome/Edge extension ID is 32 letters a to p." >&2; exit 1; }
fi
[ -n "$USER_ID" ] || USER_ID=$(stat -f%Su /dev/console)
[ -n "$DEVICE_ID" ] || DEVICE_ID=$(scutil --get ComputerName)

xml() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
U=$(xml "$USER_ID"); D=$(xml "$DEVICE_ID")
uuid() { uuidgen | tr 'A-F' 'a-f'; }

header() { # payload type
    printf '    <dict>\n'
    printf '      <key>PayloadType</key><string>%s</string>\n' "$1"
    printf '      <key>PayloadIdentifier</key><string>ai.votal.guardrails.extension.%s</string>\n' "$1"
    printf '      <key>PayloadUUID</key><string>%s</string>\n' "$(uuid)"
    printf '      <key>PayloadVersion</key><integer>1</integer>\n'
    printf '      <key>PayloadDisplayName</key><string>VotalAI Guardrails extension identity</string>\n'
}
identity() {
    printf '%s<key>userId</key><string>%s</string>\n' "$1" "$U"
    printf '%s<key>deviceId</key><string>%s</string>\n' "$1" "$D"
}

# Chrome and Edge read an extension's policy from its own preference domain.
chromium() {
    header "$1"
    identity "      "
    printf '    </dict>\n'
}

# Firefox reads all of its policies from org.mozilla.firefox; an extension's
# own values sit under 3rdparty > Extensions > <add-on id>.
firefox() {
    header "org.mozilla.firefox"
    printf '      <key>EnterprisePoliciesEnabled</key><true/>\n'
    printf '      <key>3rdparty</key>\n      <dict>\n        <key>Extensions</key>\n        <dict>\n'
    printf '          <key>%s</key>\n          <dict>\n' "$FIREFOX_ID"
    identity "            "
    printf '          </dict>\n        </dict>\n      </dict>\n    </dict>\n'
}

{
    printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    printf '<plist version="1.0">\n<dict>\n'
    printf '  <key>PayloadType</key><string>Configuration</string>\n'
    printf '  <key>PayloadIdentifier</key><string>ai.votal.guardrails.extension.identity</string>\n'
    printf '  <key>PayloadUUID</key><string>%s</string>\n' "$(uuid)"
    printf '  <key>PayloadVersion</key><integer>1</integer>\n'
    printf '  <key>PayloadScope</key><string>User</string>\n'
    printf '  <key>PayloadDisplayName</key><string>VotalAI Guardrails extension identity (%s)</string>\n' "$U"
    printf '  <key>PayloadDescription</key><string>Tells the VotalAI Guardrails browser extension which user and device it reports. Contains no keys.</string>\n'
    printf '  <key>PayloadContent</key>\n  <array>\n'
    if [ -n "$ID" ]; then
        chromium "com.google.Chrome.extensions.$ID"
        chromium "com.microsoft.Edge.extensions.$ID"
    fi
    firefox
    printf '  </array>\n</dict>\n</plist>\n'
} > "$OUT"
if command -v plutil >/dev/null 2>&1; then plutil -lint "$OUT" >/dev/null; fi
printf 'Wrote %s (userId=%s, deviceId=%s; %s).\n' "$OUT" "$USER_ID" "$DEVICE_ID" \
    "$([ -n "$ID" ] && echo "Chrome, Edge and Firefox" || echo "Firefox only")"
echo "Double-click it and approve it in System Settings. Chrome and Edge: open"
echo "chrome://policy (edge://policy), Reload policies. Firefox: restart it."
