#!/bin/sh
# Is VotalAI Guardrails forced in Chrome and Edge on this Mac?
# Reads the managed preferences the MDM profile installs. Prints
# <result>installed</result> (Jamf extension attribute format) and exits 0,
# or <result>missing: ...</result> and exits 1.
#
#   Jamf Pro: Settings > Computer inventory collection > Extension attributes,
#             input type Script.
#   Kandji:   the audit script of a Custom Script library item.
#   Intune:   Devices > macOS > Custom attributes.
#
# Never prints the tenant key.
EXT_ID="gcbcablddjeicimnfipalnckffoiihnb"
MANAGED="${VOTAL_MANAGED_PREFS:-/Library/Managed Preferences}"   # tests point it elsewhere
missing=""

for pair in "Chrome:com.google.Chrome" "Edge:com.microsoft.Edge"; do
    name="${pair%%:*}"
    domain="${pair#*:}"
    if ! /usr/bin/defaults read "$MANAGED/$domain" ExtensionInstallForcelist 2>/dev/null | grep -q "$EXT_ID;"; then
        missing="$missing $name:not-forced"
    fi
    key=$(/usr/bin/defaults read "$MANAGED/$domain.extensions.$EXT_ID" tenantKey 2>/dev/null)
    if [ -z "$key" ]; then
        missing="$missing $name:no-tenant-key"
    fi
done

if [ -n "$missing" ]; then
    echo "<result>missing:$missing</result>"
    exit 1
fi
echo "<result>installed</result>"
exit 0
