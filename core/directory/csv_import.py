"""The directory from a CSV export of AD (docs/specs/directory-ad-sync.md, section 4).

Columns (header row, any order, case ignored): sid, upn, mail, display,
department, title, enabled, groups (";"-separated names). Each row needs a
valid sid or upn. Cells are data: nothing is evaluated, and every field is
length-capped and made printable by the store.

An import replaces the previous CSV import: its users missing from the new
file are marked removed, its groups missing from the new file are deleted.
"""

from __future__ import annotations

import csv
import hashlib
import io
import time

from core.directory import store as st

MAX_BYTES = 20 * 1024 * 1024
MAX_ROWS = st.USERS_MAX
ERRORS_MAX = 100
COLUMNS = ("sid", "upn", "mail", "display", "department", "title", "enabled", "groups")
_FALSE = {"false", "0", "no", "disabled", "n"}


def _id(prefix: str, value: str) -> str:
    return prefix + hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]


def user_id(sid: str, upn: str) -> str:
    return _id("csv:", f"sid:{sid}" if sid else f"upn:{upn.lower()}")


def group_id(name: str) -> str:
    return _id("csvg:", name.lower())


def parse(raw: bytes) -> tuple[list[dict], dict[str, str], list[dict]]:
    """(users, {group id: name}, errors). Raises DirectoryError on a file that
    cannot be read at all."""
    if len(raw) > MAX_BYTES:
        raise st.DirectoryError(f"file over {MAX_BYTES // (1024 * 1024)} MB", 413)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("utf-16")        # Export-Csv's default on Windows PowerShell 5
        except UnicodeError:
            raise st.DirectoryError("the file is not UTF-8 or UTF-16 text")
    reader = csv.reader(io.StringIO(text))
    try:
        header = [h.strip().lower() for h in next(reader)]
    except StopIteration:
        raise st.DirectoryError("the file is empty")
    if not ({"sid", "upn"} & set(header)):
        raise st.DirectoryError("the header needs a sid or a upn column")
    col = {c: header.index(c) for c in COLUMNS if c in header}
    users: dict[str, dict] = {}
    groups: dict[str, str] = {}
    errors: list[dict] = []

    def err(line: int, reason: str) -> None:
        if len(errors) < ERRORS_MAX:
            errors.append({"line": line, "reason": reason})

    for n, row in enumerate(reader, start=2):
        if not any(cell.strip() for cell in row):
            continue
        if len(users) >= MAX_ROWS:
            err(n, f"more than {MAX_ROWS} users; the rest were skipped")
            break

        def cell(c: str) -> str:
            i = col.get(c)
            return row[i].strip() if i is not None and i < len(row) else ""
        sid, upn = cell("sid"), cell("upn").lower()
        why = []
        if sid and not st.valid_sid(sid):
            why.append("sid is not a Windows SID (S-1-...)")
            sid = ""
        if upn and not st.valid_upn(upn):
            why.append("upn is not name@domain")
            upn = ""
        if not sid and not upn:
            err(n, "; ".join(why) or "no sid or upn")
            continue
        if why:
            err(n, "; ".join(why) + " (imported without it)")
        names = [st.clean(g) for g in cell("groups").split(";")]
        gids = []
        for name in names:
            if name:
                gid = group_id(name)
                groups.setdefault(gid, name)
                gids.append(gid)
        mail = cell("mail").lower()
        uid = user_id(sid, upn)
        users[uid] = {
            "id": uid, "sid": sid, "upn": upn,
            "mail": mail if st.valid_upn(mail) else "",
            "display": cell("display"), "department": cell("department"), "title": cell("title"),
            "enabled": cell("enabled").lower() not in _FALSE, "groups": gids}
    return list(users.values()), groups, errors


def import_csv(tenant_id: str, raw: bytes, actor: str = "") -> dict:
    """Parse, then replace the tenant's CSV directory. Refused while an Entra
    source is enabled: one source owns the directory at a time."""
    src = st.get_source(tenant_id)
    if src and src.get("kind") == "entra" and src.get("enabled", True):
        raise st.DirectoryError("an Entra ID connection owns this directory; turn it off "
                                "before importing a CSV", 409)
    users, groups, errors = parse(raw)
    if not users:
        raise st.DirectoryError("no valid rows", 400)
    before = {u["id"]: u for u in st.hgetall(st.k_users(tenant_id)).values() if u.get("src") == "csv"}
    added = sum(1 for u in users if u["id"] not in before)
    changed =[u for u in users if not (u["id"] in before and _same(before[u["id"]], u))]
    res = st.put_users(tenant_id, changed, "csv")
    new_ids = {u["id"] for u in users}
    removed = st.mark_removed(tenant_id, [i for i in before if i not in new_ids])
    old_groups = [g for g, rec in st.hgetall(st.k_groups(tenant_id)).items() if rec.get("src") == "csv"]
    st.delete_groups(tenant_id, [g for g in old_groups if g not in groups])
    members: dict[str, int] = {}
    for u in users:
        for g in u["groups"]:
            members[g] = members.get(g, 0) + 1
    st.put_groups(tenant_id, [{"id": g, "name": name, "members_n": members.get(g, 0)}
                              for g, name in groups.items()], "csv")
    now = int(time.time())
    c = st.counts(tenant_id)
    from core.directory import chains
    chains.request(tenant_id)
    st.update_meta(tenant_id, source="csv", status="ok", error_code="", error_detail="",
                   last_full=now, last_import_by=actor[:200], dup_keys=res["dup_keys"], **c)
    if not src or src.get("kind") != "csv":
        st.put_source(tenant_id, {"kind": "csv", "enabled": True, "created_by": actor[:200],
                                  "created_at": now})
    return {"added": added, "updated": len(changed) - added, "unchanged": len(users) - len(changed),
            "removed": removed, "disabled": sum(1 for u in users if not u["enabled"]),
            "groups": len(groups), "dup_keys": res["dup_keys"], "errors": errors}


def _same(prev: dict, u: dict) -> bool:
    if prev.get("removed_at"):
        return False
    norm = st._normalize(u, "csv", 0)
    return all((prev.get(f) or "") == (norm.get(f) or "")
               for f in ("sid", "upn", "mail", "display", "department", "title")) \
        and prev.get("enabled", True) == norm["enabled"] and prev.get("groups", []) == norm["groups"]
