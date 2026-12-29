"""Build nxc argv from a spec + submitted values, and run it with live streaming.

Security model
--------------
* The command line is always assembled as a Python list and executed with
  ``shell=False``.  No string is ever handed to a shell, so there is no shell
  injection surface and values containing spaces / quotes are passed verbatim.
* The *spec* (introspected from the installed nxc) is authoritative.  The client
  only supplies values keyed by ``dest``; the server decides, per option, how
  (and whether) to place it on the command line.  Unknown keys are ignored.
"""
from __future__ import annotations

import itertools
import os
import queue
import shutil
import signal
import subprocess
import threading
import time
import uuid


# --------------------------------------------------------------------------- #
# argv construction
# --------------------------------------------------------------------------- #
def _primary_flag(option_strings):
    """Prefer the long form (``--username``) over the short (``-u``)."""
    longs = [o for o in option_strings if o.startswith("--")]
    return longs[0] if longs else option_strings[0]


def _as_list(v):
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x) for x in v if str(x) != ""]
    s = str(v)
    return [s] if s != "" else []


def _iter_options(proto_spec):
    for group in proto_spec:
        for opt in group["options"]:
            yield opt


class BuildError(ValueError):
    pass


def build_argv(spec, protocol, values):
    """Return the full argv list for ``nxc <protocol> ...``.

    ``values`` maps option ``dest`` -> submitted value.  The expected shape per
    option kind:
      * flag                -> bool
      * value, nargs None   -> str
      * value, nargs +/*    -> list[str]
      * value, nargs int N  -> list[str] of length N
      * value, nargs '?'    -> {"enabled": bool, "value": str}
      * choice, nargs '?'   -> {"enabled": bool, "value": str}
      * choice, nargs None  -> str   ('' omits)
    Positional ``target`` is taken from values['target'] (list or str).
    """
    nxc = shutil.which("nxc")
    if not nxc:
        raise BuildError("nxc executable not found on PATH")
    if protocol not in spec["protocols"]:
        raise BuildError(f"unknown protocol: {protocol}")

    proto_spec = spec["protocols"][protocol]

    # Targets go FIRST (right after the protocol), before any optional flags.
    # Several options (-u/--username, -p/--password, -H/--hash, ...) use
    # nargs='+', which is greedy: if a target followed such a flag it would be
    # swallowed as another value for it, and argparse would then report the
    # positional target as missing. nxc's own docs put the target first, e.g.
    #   nxc smb 10.0.0.0/24 -u user -p pass
    argv = [nxc, protocol]
    positional = None
    seen_mutex = {}

    targets = _as_list(values.get("target"))
    argv.extend(targets)

    for opt in _iter_options(proto_spec):
        dest = opt["dest"]
        is_positional = not opt["option_strings"]
        if is_positional:
            positional = opt
            continue
        if dest not in values:
            continue

        val = values[dest]
        kind = opt["kind"]
        nargs = opt["nargs"]
        flag = _primary_flag(opt["option_strings"])

        emitted = False

        if kind == "flag":
            if bool(val):
                argv.append(flag)
                emitted = True

        elif opt["cls"] == "_AppendAction":
            # e.g. -M/--module: repeat the flag once per value (nxc -M a -M b)
            for item in _as_list(val):
                if opt["choices"] and item not in opt["choices"]:
                    raise BuildError(f"{flag}: '{item}' not in available choices")
                argv.append(flag)
                argv.append(item)
                emitted = True

        elif nargs == "?":
            # Optional-value option: {"enabled":bool, "value":str}
            enabled = bool(val.get("enabled")) if isinstance(val, dict) else bool(val)
            inner = val.get("value", "") if isinstance(val, dict) else ""
            if enabled:
                argv.append(flag)
                if str(inner) != "":
                    argv.append(str(inner))
                emitted = True

        elif nargs == "+":
            # one-or-more: the flag is meaningless without values. Keep the list
            # as sent (do NOT drop ""), so a deliberate empty credential such as
            # a null session (-u '' -p '') is expressible.
            items = [str(x) for x in val] if isinstance(val, list) else _as_list(val)
            if items:
                argv.append(flag)
                argv.extend(items)
                emitted = True

        elif nargs == "*":
            # zero-or-more: the flag is valid on its own (e.g. --users lists all).
            # Shape: {"enabled": bool, "values": [...]}  (or a bare list).
            if isinstance(val, dict):
                enabled = bool(val.get("enabled"))
                items = [str(x) for x in (val.get("values") or [])]
            else:
                items = _as_list(val)
                enabled = bool(items)
            if enabled:
                argv.append(flag)
                for it in items:
                    if opt["choices"] and it not in opt["choices"]:
                        raise BuildError(f"{flag}: '{it}' not in {opt['choices']}")
                    argv.append(it)
                emitted = True

        elif isinstance(nargs, int):
            items = _as_list(val)
            if items:
                if len(items) != nargs:
                    raise BuildError(
                        f"{flag} expects {nargs} value(s), got {len(items)}"
                    )
                argv.append(flag)
                argv.extend(items)
                emitted = True

        else:  # single value or single choice
            s = str(val) if val is not None else ""
            if s != "":
                if opt["choices"] and s not in opt["choices"]:
                    raise BuildError(f"{flag}: '{s}' not in {opt['choices']}")
                argv.append(flag)
                argv.append(s)
                emitted = True

        if emitted and opt.get("mutex"):
            mx = opt["mutex"]
            if mx in seen_mutex:
                raise BuildError(
                    f"{flag} conflicts with {seen_mutex[mx]} (mutually exclusive)"
                )
            seen_mutex[mx] = flag

    # target(s) were already placed first; just validate presence here
    if positional is not None and positional.get("required", False) and not targets:
        # nxc target nargs is '+'/'*'; require at least one for an actual run
        raise BuildError("at least one target is required")
    return argv


# --------------------------------------------------------------------------- #
# process management + streaming
# --------------------------------------------------------------------------- #
class Job:
    def __init__(self, argv):
        self.id = uuid.uuid4().hex[:12]
        self.argv = argv
        self.q: "queue.Queue[tuple[str, object]]" = queue.Queue()
        self.proc: subprocess.Popen | None = None
        self.started = time.time()
        self.finished: float | None = None
        self.returncode: int | None = None
        self._thread: threading.Thread | None = None

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        env = dict(os.environ)
        env["PYTHONUNBUFFERED"] = "1"
        # Line-buffered, merge stderr into stdout so ordering is preserved.
        try:
            self.proc = subprocess.Popen(
                self.argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                bufsize=1,
                universal_newlines=True,
                env=env,
                start_new_session=True,  # own process group => clean kill
            )
        except Exception as exc:  # noqa: BLE001
            self.q.put(("line", f"[nxcui] failed to launch: {exc}"))
            self.q.put(("done", -1))
            self.finished = time.time()
            return

        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.q.put(("line", line.rstrip("\n")))
        self.proc.wait()
        self.returncode = self.proc.returncode
        self.finished = time.time()
        self.q.put(("done", self.returncode))

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            # escalate after a grace period
            def _kill():
                time.sleep(3)
                if self.proc and self.proc.poll() is None:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            threading.Thread(target=_kill, daemon=True).start()
            return True
        return False

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None


class JobRegistry:
    def __init__(self, max_keep=50):
        self._jobs: "dict[str, Job]" = {}
        self._order: list[str] = []
        self._lock = threading.Lock()
        self._max = max_keep

    def create(self, argv) -> Job:
        job = Job(argv)
        with self._lock:
            self._jobs[job.id] = job
            self._order.append(job.id)
            while len(self._order) > self._max:
                old = self._order.pop(0)
                j = self._jobs.pop(old, None)
                if j and j.running:
                    j.stop()
        job.start()
        return job

    def get(self, job_id) -> Job | None:
        return self._jobs.get(job_id)
