"""Enumerate the installed nxc modules and their metadata, grouped by protocol.

Runs under nxc's own interpreter (it imports nxc and each module).  For every
module it captures name, description, category, admin requirement, the
protocols it supports, and the free-text docstring of its ``options()`` method
(nxc's own documentation of the ``-o KEY=value`` options the module accepts).

Output: JSON  {"modules": {name: {...}}, "by_protocol": {proto: [names]}}
"""
import importlib.util  # noqa: F401 - ensures importlib.util is populated for nxc's loader
import json
import os
import sys
import textwrap


def _module_dirs():
    import nxc
    from nxc.paths import NXC_PATH
    return [
        os.path.join(os.path.dirname(nxc.__file__), "modules"),
        os.path.join(NXC_PATH, "modules"),
    ]


def _options_doc(mod_cls):
    try:
        doc = mod_cls.options.__doc__ or ""
    except Exception:
        doc = ""
    return textwrap.dedent(doc).strip()


def main():
    from nxc.loaders.moduleloader import ModuleLoader

    modules = {}
    for mdir in _module_dirs():
        if not os.path.isdir(mdir):
            continue
        for fname in sorted(os.listdir(mdir)):
            if not fname.endswith(".py") or fname == "example_module.py":
                continue
            path = os.path.join(mdir, fname)
            try:
                spec = ModuleLoader.load_module_file(path).NXCModule
            except Exception as exc:  # noqa: BLE001 - a broken/optional module
                continue
            try:
                protos = list(getattr(spec, "supported_protocols", []) or [])
                cat = getattr(spec, "category", None)
                cat = getattr(cat, "value", None) or (str(cat) if cat else None)
                name = spec.name
                modules[name] = {
                    "name": name,
                    "description": getattr(spec, "description", "") or "",
                    "supported_protocols": protos,  # [] means all protocols
                    "category": cat,
                    "requires_admin": bool(
                        hasattr(spec, "on_admin_login")
                        and callable(getattr(spec, "on_admin_login"))
                    ),
                    "options_doc": _options_doc(spec),
                    "multiple_hosts": getattr(spec, "multiple_hosts", True),
                }
            except Exception:
                continue

    # Build per-protocol index. An empty supported_protocols list in nxc means
    # the module works with every protocol.
    all_protocols = ["winrm", "ssh", "ldap", "rdp", "wmi", "nfs", "smb", "mssql", "vnc", "ftp"]
    by_protocol = {p: [] for p in all_protocols}
    for name, m in modules.items():
        protos = m["supported_protocols"] or all_protocols
        for p in protos:
            if p in by_protocol:
                by_protocol[p].append(name)
    for p in by_protocol:
        by_protocol[p].sort(key=str.casefold)

    json.dump({"modules": modules, "by_protocol": by_protocol}, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
