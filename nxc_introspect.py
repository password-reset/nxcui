"""Capture nxc's fully-built argparse parser and dump its option tree as JSON."""
import argparse, json, sys


class _Captured(Exception):
    def __init__(self, parser):
        self.parser = parser


def main():
    # Intercept the final parser.parse_args() in gen_cli_args to grab the live parser.
    orig = argparse.ArgumentParser.parse_args

    def fake_parse_args(self, *a, **k):
        raise _Captured(self)

    argparse.ArgumentParser.parse_args = fake_parse_args
    # argparse.parse_known_args is used earlier internally and must keep working.
    sys.argv = ["nxc"]  # avoid argcomplete / len(argv) side effects

    from nxc.cli import gen_cli_args
    top = None
    try:
        gen_cli_args()
    except _Captured as c:
        top = c.parser
    finally:
        argparse.ArgumentParser.parse_args = orig

    if top is None:
        print("failed to capture parser", file=sys.stderr)
        sys.exit(1)

    def action_to_dict(act):
        if isinstance(act, argparse._HelpAction):
            return None
        if isinstance(act, argparse._SubParsersAction):
            return None
        cls = type(act).__name__
        # Determine widget kind
        if isinstance(act, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
            kind = "flag"
        elif act.choices:
            kind = "choice"
        else:
            kind = "value"
        return {
            "kind": kind,
            "cls": cls,
            "option_strings": list(act.option_strings),      # e.g. ["-u","--username"]; [] => positional
            "dest": act.dest,
            "nargs": act.nargs,
            "metavar": act.metavar if isinstance(act.metavar, str) else (
                list(act.metavar) if act.metavar else None),
            "choices": [str(c) for c in act.choices] if act.choices else None,
            "default": None if act.default in (None, argparse.SUPPRESS) else _jsonable(act.default),
            "required": bool(act.required),
            "help": act.help or "",
            "type": getattr(act.type, "__name__", None) if act.type else None,
            "const": _jsonable(act.const) if act.const is not None else None,
        }

    def _jsonable(v):
        try:
            json.dumps(v)
            return v
        except Exception:
            return str(v)

    def parser_groups(p):
        """Return list of {title, options:[...]} preserving argparse group order.

        Each option gets a `mutex` id (or None) identifying which mutually
        exclusive group it belongs to, so the UI can warn if two conflict.
        """
        # Map each action object -> mutex group index for this parser.
        mutex_of = {}
        for i, mg in enumerate(getattr(p, "_mutually_exclusive_groups", [])):
            for act in mg._group_actions:
                mutex_of[id(act)] = f"{p.prog}:mx{i}"
        groups = []
        for g in p._action_groups:
            opts = []
            for act in g._group_actions:
                d = action_to_dict(act)
                if d is not None:
                    d["mutex"] = mutex_of.get(id(act))
                    opts.append(d)
            if opts:
                groups.append({"title": g.title, "options": opts})
        return groups

    out = {"version": None, "global": parser_groups(top), "protocols": {}}

    # version
    try:
        import importlib.metadata
        out["version"] = importlib.metadata.version("netexec")
    except Exception:
        pass

    # find the subparsers action
    for act in top._actions:
        if isinstance(act, argparse._SubParsersAction):
            for name, sub in act.choices.items():
                out["protocols"][name] = parser_groups(sub)

    json.dump(out, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
