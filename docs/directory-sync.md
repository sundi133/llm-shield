# Directory sync: email, department and groups for each laptop user

With the device agent recording who is signed in (`capture_user`, agent 0.11.0),
Devices and Telemetry name an account such as `NDML\jdoe`. Directory sync adds who
that account is: work email, display name, department, job title, whether the
account is enabled, and the groups it belongs to. Telemetry can then be filtered by
department, and searched by email or name.

There are two ways to fill the directory. Use one, not both:

| Source | Best for | How it stays current |
|---|---|---|
| **Microsoft Entra ID** | Organizations whose users are in Entra ID (cloud only, or synced from on-premises AD with Entra Connect) | Shield reads changes from Microsoft Graph every 15 minutes (5 to 60, your choice) and does a full read once a day |
| **CSV from Active Directory** | On-premises AD with no Entra ID, or a quick start before the app registration is approved | You upload a new export whenever you want; each upload replaces the previous one |

Nothing changes until you connect a source or upload a file. Without one, Devices
and Telemetry look exactly as before.

## Connect Microsoft Entra ID

You need someone who can create an app registration and grant admin consent in
Entra ID (Application Administrator plus a Privileged Role Administrator or Global
Administrator for the consent). The registration is free.

### 1. Register an app

1. Open the Microsoft Entra admin center and go to **Identity > Applications > App
   registrations > New registration**.
2. Name it, for example `Votal Shield directory sync`.
3. Supported account types: **Accounts in this organizational directory only**.
4. Leave Redirect URI empty. Select **Register**.
5. On the Overview page, copy the **Application (client) ID** and the **Directory
   (tenant) ID**.

### 2. Grant two read-only permissions

1. Go to **API permissions > Add a permission > Microsoft Graph > Application
   permissions**.
2. Add exactly these two:

   | Permission | Why |
   |---|---|
   | `User.Read.All` | Read each user's name, email, department, title, enabled flag and on-premises SID |
   | `GroupMember.Read.All` | Read group names and who is in each group |

3. Remove `User.Read` (delegated) if it was added by default. Shield does not use it.
4. Select **Grant admin consent for <your organization>** and confirm. Both rows
   must show a green check under Status.

Shield asks for nothing else: no mail, files, sign-in logs, devices, or write
access of any kind.

### 3. Create a client secret

1. Go to **Certificates & secrets > Client secrets > New client secret**.
2. Choose an expiry that your policy allows (Shield shows a token error when it
   expires; see the runbook).
3. Copy the secret **Value** (not the Secret ID). Entra shows it only once.

Enter the secret only in the Shield portal. Do not paste it into email, chat or a
ticket.

### 4. Connect it in Shield

1. In the portal, open **Endpoint DLP > Directory** and expand **Connect Microsoft
   Entra ID**.
2. Fill in the Directory (tenant) ID (the GUID, or a domain such as
   `contoso.onmicrosoft.com`), the Application (client) ID and the secret. Choose
   how often to sync (default 15 minutes).
3. Select **Test**. Shield gets a token and reads one user. Fix any error it shows
   before saving (the table under Errors in the runbook explains each one).
4. Select **Save and sync**. The first full read starts within 30 seconds. For a
   large organization it can take several minutes; the status line shows progress
   and the user and group counts when it finishes.

To change the secret later, type the new one and save. Leaving the secret field
empty keeps the stored one. **Disconnect** deletes the connection, the secret and
every user and group Shield copied.

## Import a CSV from Active Directory

Run this on a domain-joined machine with the RSAT Active Directory module, as an
account that can read users. It writes `shield-directory.csv` in the current
folder.

```powershell
Import-Module ActiveDirectory
Get-ADUser -Filter * -Properties mail, displayName, department, title, memberOf |
  Select-Object `
    @{n='sid';        e={$_.SID.Value}},
    @{n='upn';        e={$_.UserPrincipalName}},
    @{n='mail';       e={$_.mail}},
    @{n='display';    e={$_.displayName}},
    @{n='department'; e={$_.department}},
    @{n='title';      e={$_.title}},
    @{n='enabled';    e={$_.Enabled}},
    @{n='groups';     e={($_.memberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ';'}} |
  Export-Csv -Path .\shield-directory.csv -NoTypeInformation -Encoding UTF8
```

To limit it to one part of the directory, add
`-SearchBase "OU=Staff,DC=ndml,DC=local"` after `-Filter *`.

Then in the portal, open **Endpoint DLP > Directory > Import a CSV**, choose the
file and select **Import**. Shield reports how many users were added, updated,
unchanged, removed and disabled, and lists up to 100 rows it could not read (with
the reason). Or upload it from a script:

```bash
curl -X POST "$SHIELD_URL/v1/tenant/me/directory/import" \
  -H "X-API-Key: $SHIELD_ADMIN_KEY" -H "Content-Type: text/csv" \
  --data-binary @shield-directory.csv
```

**The file.** UTF-8 (with or without a BOM) or UTF-16, up to 20 MB and 100,000
users. The header row names the columns; order does not matter and unknown
columns are ignored.

| Column | Required | Notes |
|---|---|---|
| `sid` | One of `sid` or `upn` | The account's SID, as `Get-ADUser` gives it |
| `upn` | One of `sid` or `upn` | The user principal name |
| `mail` | No | Work email |
| `display` | No | Display name |
| `department` | No | Used by the Telemetry Department filter |
| `title` | No | Job title |
| `enabled` | No | `False`, `0`, `no`, `disabled` or `n` mark a disabled account; anything else (or empty) is enabled |
| `groups` | No | Group names separated by `;` |

Each import replaces the previous one: users missing from the new file are marked
removed, groups missing from it are deleted. While an Entra ID connection is
enabled, CSV imports are refused (disconnect Entra first, or keep using Entra).

## How laptop users are matched

The agent reports each signed-in account with its SID, and the UPN when Windows has
it. Shield matches in this order:

1. **SID.** An on-premises AD account matches the directory user with that SID
   (`onPremisesSecurityIdentifier` in Entra, the `sid` column in a CSV). An Entra
   joined laptop's `AzureAD\` account matches by the SID Windows derives from the
   Entra object id, which Shield computes for every Entra user.
2. **UPN.** Only when no SID matches, the laptop's UPN selects a directory user by
   UPN or email. The row is marked as a UPN match, because the UPN comes from the
   laptop. Policies that act on department or group (workstream 3b) use SID
   matches only.

Macs report a local account with no SID, so they match by UPN when the agent can
read one, otherwise not at all. Endpoint DLP > Directory lists laptop users of the
last 30 days that matched no one, so you can see what is missing.

## What Shield stores

| Stored | Where |
|---|---|
| Per user: Entra object id (or a hash for CSV rows), UPN, email, display name, department, job title, enabled flag, on-premises SID, sAMAccountName and domain, direct group ids | Redis, under the tenant's own keys |
| Per group: id, name, SID, whether it is a security group, its parent groups | Redis, under the tenant's own keys |
| The client secret | The secret vault when it is enabled (`SECRET_VAULT_ENABLED`), bound to `login.microsoftonline.com`; otherwise Redis, as SIEM tokens are. Never returned by any API, never logged |
| Sync status, counts, last error, the Graph delta cursor | Redis |

Shield does not store phone numbers, addresses, managers, photos, sign-in activity
or anything outside the list above. Directory facts are looked up when Telemetry
and Devices are read; they are not copied into telemetry rows, so a renamed or
moved person shows their current details on old rows.

## Privacy

Directory sync joins laptop activity to named people with their department and
groups. Before connecting it:

- Tell employees, and check it with your privacy office, DPO or works council, as
  you did for recording the signed-in user.
- Copy only what you need. A CSV export can be limited to an OU with
  `-SearchBase`. The Entra connection reads every user and group in the tenant.
- Disabled accounts are kept and shown as disabled. Users removed from the
  directory are marked removed and deleted after 30 days.
- **Disconnect** (or `DELETE /v1/tenant/me/directory/source`) deletes everything
  Shield copied and the secret, at once.

## Switches

| Variable | Default | Effect |
|---|---|---|
| `SHIELD_DIRECTORY` | `on` | `off` turns the feature off: the directory routes answer 503, rows are not enriched, the sync stops |
| `SHIELD_DIRECTORY_SYNC` | `on` | `off` stops only the background sync on this admin replica (for example to run it on one replica only); imports and reads still work |

The sync runs on the admin plane only. Nothing on the guard path
(`/guardrails/*`, `cap/mint`, `tools/call`) reads the directory.
