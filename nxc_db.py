"""Read-only access to the nxc engagement databases (nxcdb workspaces).

nxc stores everything it discovers — hosts, credentials, shares, sessions,
admin relations, dumped secrets — in per-protocol SQLite databases under
``~/.nxc/workspaces/<workspace>/<protocol>.db``.  This module exposes that data
read-only so the UI can act as an engagement dashboard, and so a stored
credential's ``id`` can be fed back to nxc via ``-id``.

Every connection is opened ``mode=ro``: this browser can never modify or corrupt
an engagement database.
"""
from __future__ import annotations

import os
import re
import sqlite3
import configparser

PROTOCOLS = ["winrm", "ssh", "ldap", "rdp", "wmi", "nfs", "smb", "mssql", "vnc", "ftp"]
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")          # SQL table/identifier names
_WS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")     # workspace names (matches create rules)


def nxc_root() -> str:
    env = os.environ.get("NXC_PATH")
    return os.path.normpath(env) if env else os.path.normpath(os.path.expanduser("~/.nxc"))


def _workspace_dir() -> str:
    return os.path.join(nxc_root(), "workspaces")


def _config_defaults() -> dict:
    """Read nxc.conf for the active workspace / last used protocol."""
    out = {"workspace": "default", "last_used_db": None}
    cfg = os.path.join(nxc_root(), "nxc.conf")
    if os.path.exists(cfg):
        cp = configparser.ConfigParser()
        try:
            cp.read(cfg)
            if cp.has_section("nxc"):
                out["workspace"] = cp.get("nxc", "workspace", fallback="default")
                out["last_used_db"] = cp.get("nxc", "last_used_db", fallback=None)
        except configparser.Error:
            pass
    return out


def list_workspaces() -> dict:
    wd = _workspace_dir()
    names = []
    if os.path.isdir(wd):
        names = sorted(n for n in os.listdir(wd) if os.path.isdir(os.path.join(wd, n)))
    defaults = _config_defaults()
    return {
        "workspaces": names,
        "default": defaults["workspace"] if defaults["workspace"] in names else (names[0] if names else None),
        "last_used_db": defaults["last_used_db"],
    }


def delete_workspace(name: str) -> None:
    """Delete a workspace directory (the whole project).  Guarded: valid name,
    never 'default', and the resolved path must sit directly in WORKSPACE_DIR."""
    import shutil
    if not _WS.match(name or ""):
        raise ValueError("invalid workspace name")
    if name == "default":
        raise ValueError("the default workspace cannot be deleted")
    wd = _workspace_dir()
    path = os.path.realpath(os.path.join(wd, name))
    if os.path.dirname(path) != os.path.realpath(wd) or not os.path.isdir(path):
        raise FileNotFoundError(f"no such workspace: {name}")
    shutil.rmtree(path)


def _db_path(workspace: str, protocol: str) -> str:
    if not _WS.match(workspace or "") or protocol not in PROTOCOLS:
        raise ValueError("invalid workspace or protocol")
    path = os.path.join(_workspace_dir(), workspace, f"{protocol}.db")
    if not os.path.isfile(path):
        raise FileNotFoundError(f"no {protocol} database in workspace '{workspace}'")
    return path


def _connect_ro(path: str) -> sqlite3.Connection:
    uri = "file:" + os.path.abspath(path).replace("?", "%3f").replace("#", "%23") + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    return con


def _table_names(con: sqlite3.Connection) -> list[str]:
    return [r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    )]


def list_tables(workspace: str, protocol: str) -> list[dict]:
    path = _db_path(workspace, protocol)
    con = _connect_ro(path)
    try:
        out = []
        for t in _table_names(con):
            cols = [c["name"] for c in con.execute(f'PRAGMA table_info("{t}")')]
            n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            out.append({"name": t, "rows": n, "columns": cols})
        return out
    finally:
        con.close()


def dump_table(workspace: str, protocol: str, table: str,
               limit: int = 200, offset: int = 0) -> dict:
    path = _db_path(workspace, protocol)
    con = _connect_ro(path)
    try:
        if table not in _table_names(con):
            raise ValueError(f"no such table: {table}")
        cols = [c["name"] for c in con.execute(f'PRAGMA table_info("{table}")')]
        total = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        rows = [dict(r) for r in con.execute(
            f'SELECT * FROM "{table}" LIMIT ? OFFSET ?', (limit, offset))]
        return {"table": table, "columns": cols, "rows": rows,
                "total": total, "limit": limit, "offset": offset}
    finally:
        con.close()


def credentials(workspace: str, protocol: str) -> dict:
    """Return stored credentials with their nxc id (for use with ``-id``).

    The credential table is named ``users`` for domain protocols (smb/ldap/...)
    and ``credentials`` for others (ssh/ftp/...).
    """
    path = _db_path(workspace, protocol)
    con = _connect_ro(path)
    try:
        names = _table_names(con)
        cred_table = "users" if "users" in names else ("credentials" if "credentials" in names else None)
        if not cred_table:
            return {"table": None, "rows": []}
        cols = [c["name"] for c in con.execute(f'PRAGMA table_info("{cred_table}")')]
        rows = [dict(r) for r in con.execute(f'SELECT * FROM "{cred_table}" ORDER BY id')]
        return {"table": cred_table, "columns": cols, "rows": rows}
    finally:
        con.close()


def overview(workspace: str) -> dict:
    """Aggregate counts across every protocol DB in a workspace (for the dashboard)."""
    totals = {"hosts": 0, "credentials": 0, "shares": 0, "sessions": 0, "pwned": 0}
    per_protocol = {}
    pwned = []
    for proto in PROTOCOLS:
        try:
            s = summary(workspace, proto)
        except (ValueError, FileNotFoundError):
            continue
        per_protocol[proto] = {
            "hosts": s["hosts"], "credentials": s["credentials"],
            "shares": s["shares"], "sessions": s["sessions"], "pwned": len(s["pwned"]),
        }
        totals["hosts"] += s["hosts"]
        totals["credentials"] += s["credentials"]
        totals["shares"] += s["shares"]
        totals["sessions"] += s["sessions"]
        totals["pwned"] += len(s["pwned"])
        for p in s["pwned"]:
            pwned.append({**p, "protocol": proto})
    return {"workspace": workspace, "totals": totals, "per_protocol": per_protocol, "pwned": pwned[:200]}


def summary(workspace: str, protocol: str) -> dict:
    """High-level engagement overview for one protocol DB."""
    path = _db_path(workspace, protocol)
    con = _connect_ro(path)
    try:
        names = _table_names(con)

        def count(t):
            return con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] if t in names else 0

        hosts_total = count("hosts")
        cred_table = "users" if "users" in names else ("credentials" if "credentials" in names else None)
        creds_total = count(cred_table) if cred_table else 0

        # Best-effort "pwned" view: admin_relations links a credential to a host
        # it has admin on.  Column names differ (userid vs credid; hosts.ip vs host).
        pwned = []
        if "admin_relations" in names and "hosts" in names and cred_table:
            ar_cols = [c["name"] for c in con.execute('PRAGMA table_info("admin_relations")')]
            cred_fk = "userid" if "userid" in ar_cols else ("credid" if "credid" in ar_cols else None)
            host_cols = [c["name"] for c in con.execute('PRAGMA table_info("hosts")')]
            host_ip = "ip" if "ip" in host_cols else ("host" if "host" in host_cols else "id")
            host_name = "hostname" if "hostname" in host_cols else host_ip
            if cred_fk:
                q = (
                    f'SELECT h."{host_ip}" AS host, h."{host_name}" AS hostname, '
                    f'c.username AS username, c.domain AS domain '
                    if "domain" in [c["name"] for c in con.execute(f'PRAGMA table_info("{cred_table}")')]
                    else f'SELECT h."{host_ip}" AS host, h."{host_name}" AS hostname, '
                         f'c.username AS username, NULL AS domain '
                )
                q += (
                    f'FROM admin_relations ar '
                    f'JOIN hosts h ON h.id = ar.hostid '
                    f'JOIN "{cred_table}" c ON c.id = ar."{cred_fk}" '
                    f'LIMIT 500'
                )
                try:
                    pwned = [dict(r) for r in con.execute(q)]
                except sqlite3.Error:
                    pwned = []

        return {
            "protocol": protocol,
            "hosts": hosts_total,
            "credentials": creds_total,
            "shares": count("shares"),
            "sessions": count("loggedin_relations"),
            "dpapi_secrets": count("dpapi_secrets"),
            "pwned": pwned,
            "tables": names,
        }
    finally:
        con.close()
