#!/bin/sh
# Is VotalAI Guardrails forced in Chrome and Edge on this Mac (and in Firefox,
# with the "firefox" argument)?
# Reads the managed preferences the MDM profiles install. Prints
# <result>installed</result> (Jamf extension attribute format) and exits 0,
# or <result>missing: ...</result> and exits 1.
#
#   sh detect-macos.sh            Chrome and Edge (the output is the same as
#                                 before Firefox profiles existed)
#   sh detect-macos.sh firefox    Chrome, Edge and Firefox; a Mac without
#                                 Firefox is not counted as missing
#
#   Jamf Pro: Settings > Computer inventory collection > Extension attributes,
#             input type Script.
#   Kandji:   the audit script of a Custom Script library item.
#   Intune:   Devices > macOS > Custom attributes.
#
# Never prints the tenant key.
EXT_ID="gcbcablddjeicimnfipalnckffoiihnb"
# The Firefox add-on id (scripts/pack_extension.py GECKO_ID).
GECKO_ID="{6080efd5-81dd-480f-af95-2d1b30ea020b}"
MANAGED="${VOTAL_MANAGED_PREFS:-/Library/Managed Preferences}"   # tests point it elsewhere
FIREFOX_APP="${VOTAL_FIREFOX_APP:-/Applications/Firefox.app}"
missing=""
note=""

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

if [ "${1:-}" = "firefox" ]; then
    if [ ! -d "$FIREFOX_APP" ]; then
        note=" (firefox:not-installed)"
    else
        ff="$MANAGED/org.mozilla.firefox.plist"
        get() { /usr/bin/plutil -extract "$1" raw -o - "$ff" 2>/dev/null; }
        if [ "$(get EnterprisePoliciesEnabled)" != "true" ]; then
            missing="$missing Firefox:policies-off"
        fi
        if [ "$(get "ExtensionSettings.$GECKO_ID.installation_mode")" != "force_installed" ]; then
            missing="$missing Firefox:not-forced"
        fi
        if [ -z "$(get "3rdparty.Extensions.$GECKO_ID.tenantKey")" ]; then
            missing="$missing Firefox:no-tenant-key"
        fi
    fi
fi

if [ -n "$missing" ]; then
    echo "<result>missing:$missing$note</result>"
    exit 1
fi
echo "<result>installed$note</result>"
exit 0
