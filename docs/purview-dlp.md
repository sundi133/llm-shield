---
title: Microsoft Purview DLP
layout: default
nav_order: 88
permalink: /purview-dlp/
description: Bring your Microsoft Purview sensitivity labels and DLP rules to AI traffic in Shield, without retyping a rule.
---

# Microsoft Purview DLP
{: .no_toc }

If you already run Microsoft Purview DLP, Shield can apply the same rules to
prompts and file uploads sent to AI services. You don't retype anything:
export once, upload one file, review what maps, and apply. Shield also acts on
the Purview **sensitivity label** inside a document (for example "Highly
Restricted") and on documents it cannot read because Purview encrypted them.

1. TOC
{:toc}

## What you get

- **Your DLP rules on AI traffic.** Purview rules built from sensitive
  information types (credit card numbers, national IDs, your custom types)
  run on prompts and on the text Shield extracts from uploaded files. A rule
  that needs "5 or more card numbers" fires on 5 valid ones and not on 4, and
  a number that fails its checksum does not count.
- **Labels on files.** A `.docx`, `.xlsx`, `.pptx` or `.pdf` carrying a label
  you set to block is stopped before Shield reads its text.
- **Encrypted files.** A file Purview encrypted cannot be read by anyone
  without the key, Shield included. You choose what happens to it: record it,
  warn, or block.
- **Visible.** Every verdict names the Purview rule or label that fired, in
  Telemetry, your SIEM and ASIM. Matched values are never recorded.

Nothing runs until you apply an import, and an import starts in **monitor**,
so you can compare Shield's findings with Purview's before anything is
blocked.

## Step 1: export from Purview

You need an account that can read sensitivity labels and DLP policies in the
Microsoft Purview portal (for example Compliance Administrator), and the
ExchangeOnlineManagement PowerShell module.

1. In the Shield portal, open **Data Policies**, then **Microsoft Purview**,
   and click **Download Export-ShieldPurview.ps1**.
2. In PowerShell:

   ```powershell
   Install-Module ExchangeOnlineManagement -Scope CurrentUser
   .\Export-ShieldPurview.ps1 -UserPrincipalName admin@yourcompany.com
   ```

The script only reads (it calls `Get-Label`, `Get-DlpCompliancePolicy`,
`Get-DlpComplianceRule` and `Get-DlpSensitiveInformationTypeRulePackage`).
Nothing in Purview changes. It writes `shield-purview-export.json`, which
holds label names, DLP rule conditions and the patterns of your sensitive
information types. It holds no document content and no Exact Data Match
values. Treat it as internal.

## Step 2: upload and review

Choose the file in **Data Policies > Microsoft Purview** and click
**Upload and preview**. Every label, rule and sensitive information type in
the export is listed with what happened to it:

| Result | Meaning |
|---|---|
| mapped | Shield runs it as Purview does |
| approximated | Shield runs it, with a difference named in the "Why" column (for example a location condition that does not apply to AI traffic) |
| skipped | Shield cannot run it, and says why (for example a trainable classifier, which Microsoft does not export) |
| unused | A sensitive information type no rule uses, so it is not imported |

In the label table, choose an action for each label: **block**, **warn**,
**monitor** or **allow**. A sublabel left at "as parent" takes its parent's
action.

Then click **Apply in monitor**.

## Step 3: monitor, then enforce

In monitor, every Purview rule or label that fires shows in Telemetry as
`purview_dlp`, and nothing is blocked. Compare it with Purview's own Activity
explorer for a week or so. When they agree, click **Switch to enforce**.

In enforce:

- a rule whose Purview action blocks access blocks;
- a rule that only notifies the user warns;
- a rule Purview has in a test mode stays in monitor, whatever Shield's mode.

If your whole tenant is in monitor (shadow) mode, that still wins: nothing is
blocked.

**Test a file or text** shows what Shield would decide, against the active
import or a preview, without recording anything.

## Updating and undoing

The import is a snapshot. When your Purview rules change, export and upload
again. The new import replaces the old one.

- **Roll back** returns to the import before the current one.
- **Turn off** stops Purview rules from running and keeps the import.
- **Remove** deletes the active import. Roll back brings it back.

## What Shield does not do

- **Call Microsoft at request time.** Shield works from your export.
- **Read encrypted files.** It only detects them.
- **Trainable classifiers, document fingerprints and Exact Data Match.**
  Microsoft does not export these. They are listed as skipped. For Exact Data
  Match, upload the values to Shield's own exact-match lists.
- **Location conditions** (Exchange, SharePoint, OneDrive, Teams). Shield
  applies a rule to AI traffic. The preview notes each dropped condition.
- **The device agent's offline engine and ICAP.** Purview rules run on Shield's
  servers: prompts and uploads that reach `/guardrails/input` and
  `/guardrails/file`, which includes the browser extension and the device
  agent when it asks Shield.
- **Legacy `.doc`, `.xls`, `.ppt`** files have no label Shield can read.

## For administrators

| Setting | Default | What it does |
|---|---|---|
| `SHIELD_PURVIEW_DLP` | `on` | `off` turns Purview rules and label checks off for every tenant. The import API still works |
| `SHIELD_PURVIEW_SCAN_DEADLINE_MS` | `25` | Time limit for one check. When it runs out the check passes, unless the import has `fail_closed` on |
| `SHIELD_PURVIEW_IMPORT_MAX_BYTES` | 20 MB | Largest export the portal accepts |
| `SHIELD_PURVIEW_CACHE_TTL_S` | `30` | How long a server keeps a tenant's import in memory. A change in the portal applies within this time |

Every import, apply, change, rollback and removal is in the admin audit log.
Changing an import needs an admin key or a portal administrator, like other
configuration changes.
