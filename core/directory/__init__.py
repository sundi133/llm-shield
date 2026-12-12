"""The tenant's directory: users and groups from Microsoft Entra ID or a CSV
export of AD, joined to the users laptops report (docs/specs/directory-ad-sync.md).

Admin-plane sync and read routes only. Nothing on the guard path
(/guardrails/*, cap/mint, tools/call) imports this package."""
