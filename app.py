"""nxcui — a Flask web frontend for NetExec (nxc).

The UI is generated from the *installed* nxc by introspecting its argparse
parser, so every option of every protocol is exposed and the form always
matches the version that is installed.

Run:
    python app.py           # http://127.0.0.1:5000
Environment:
    NXCUI_HOST (default 127.0.0.1)
    NXCUI_PORT (default 5000)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import uuid

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_file,
    stream_with_context,
)
from werkzeug.utils import secure_filename

import nxc_db
from runner import BuildError, JobRegistry, build_argv

BASE = os.path.dirname(os.path.abspath(__file__))
INTROSPECT = os.path.join(BASE, "nxc_introspect.py")
MODULES = os.path.join(BASE, "nxc_modules.py")
# Where browser uploads land and where get-file downloads are written, so the
# operator can push/pull files through the UI. Served only via /api/download.
FILES_DIR = os.path.join(nxc_db.nxc_root(), "nxcui_files")
os.makedirs(FILES_DIR, exist_ok=True)

app = Flask(__name__)
jobs = JobRegistry()

_spec_lock = threading.Lock()
_spec_cache: dict | None = None
_spec_error: str | None = None

_mods_lock = threading.Lock()
_mods_cache: dict | None = None


# --------------------------------------------------------------------------- #
# locating nxc and its interpreter
# --------------------------------------------------------------------------- #
def nxc_path() -> str | None:
    return shutil.which("nxc") or shutil.which("netexec")


WS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def nxcdb_path() -> str | None:
    """Locate the nxcdb workspace-management CLI (ships alongside nxc)."""
    p = shutil.which("nxcdb")
    if p:
        return p
    launcher = nxc_path()
    if launcher:
        guess = os.path.join(os.path.dirname(launcher), "nxcdb")
        if os.path.exists(guess):
            return guess
    return None


def _run_nxcdb(*flags) -> subprocess.CompletedProcess:
    nxcdb = nxcdb_path()
    if not nxcdb:
        raise RuntimeError("nxcdb not found (ships with netexec)")
    return subprocess.run([nxcdb, *flags], capture_output=True, text=True, timeout=120)


def nxc_python() -> str | None:
    """Return the python interpreter that can ``import nxc``.

    nxc is typically installed in its own (pipx) venv, so the system python
    running Flask usually can't import it.  We read the launcher's shebang.
    """
    launcher = nxc_path()
    if not launcher:
        return None
    try:
        with open(launcher, "r", encoding="utf-8", errors="replace") as fh:
            first = fh.readline().strip()
        if first.startswith("#!"):
            interp = first[2:].strip().split()[0]
            if os.path.exists(interp):
                return interp
    except (OSError, IndexError):
        pass
    # fallbacks
    for guess in (
        os.path.expanduser("~/.local/share/pipx/venvs/netexec/bin/python"),
        sys.executable,
    ):
        if os.path.exists(guess):
            return guess
    return None


def load_spec(force: bool = False) -> dict:
    """Introspect the installed nxc and cache the resulting spec."""
    global _spec_cache, _spec_error
    with _spec_lock:
        if _spec_cache is not None and not force:
            return _spec_cache
        py = nxc_python()
        if not py:
            _spec_error = "nxc is not installed / not found on PATH"
            raise RuntimeError(_spec_error)
        try:
            # -I: isolated, so the untrusted CWD can't inject modules.
            proc = subprocess.run(
                [py, "-I", INTROSPECT],
                capture_output=True,
                text=True,
                timeout=120,
                cwd=BASE,
            )
        except subprocess.TimeoutExpired:
            _spec_error = "introspection timed out"
            raise RuntimeError(_spec_error)
        if proc.returncode != 0:
            _spec_error = proc.stderr.strip() or "introspection failed"
            raise RuntimeError(_spec_error)
        try:
            _spec_cache = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            _spec_error = f"could not parse spec: {exc}"
            raise RuntimeError(_spec_error)
        _spec_error = None
        return _spec_cache


def load_modules(force: bool = False) -> dict:
    """Enumerate installed nxc modules (metadata + option docs), grouped by protocol."""
    global _mods_cache
    with _mods_lock:
        if _mods_cache is not None and not force:
            return _mods_cache
        py = nxc_python()
        if not py:
            raise RuntimeError("nxc is not installed / not found on PATH")
        try:
            proc = subprocess.run(
                [py, "-I", MODULES],
                capture_output=True, text=True, timeout=180, cwd=BASE,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError("module enumeration timed out")
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "module enumeration failed")
        try:
            _mods_cache = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"could not parse modules: {exc}")
        return _mods_cache


# --------------------------------------------------------------------------- #
# routes
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/spec")
def api_spec():
    force = request.args.get("refresh") == "1"
    try:
        spec = load_spec(force=force)
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503
    return jsonify({"ok": True, "spec": spec, "nxc": nxc_path()})


@app.route("/api/modules")
def api_modules():
    force = request.args.get("refresh") == "1"
    try:
        mods = load_modules(force=force)
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 503
    return jsonify({"ok": True, "modules": mods["modules"], "by_protocol": mods["by_protocol"]})


@app.route("/api/db/workspaces")
def api_db_workspaces():
    try:
        return jsonify({"ok": True, **nxc_db.list_workspaces()})
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/db/overview")
def api_db_overview():
    ws = request.args.get("workspace", "default")
    try:
        return jsonify({"ok": True, "overview": nxc_db.overview(ws)})
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/db/workspace/create", methods=["POST"])
def api_ws_create():
    name = ((request.get_json(force=True, silent=True) or {}).get("name") or "").strip()
    if not WS_NAME_RE.match(name):
        return jsonify({"ok": False, "error": "invalid name (use letters, digits, '-' or '_')"}), 400
    if name in nxc_db.list_workspaces().get("workspaces", []):
        return jsonify({"ok": False, "error": f"workspace '{name}' already exists"}), 400
    try:
        c = _run_nxcdb("-cw", name)          # create + init per-protocol DBs
        s = _run_nxcdb("-sw", name)          # make it the active workspace nxc writes to
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    log = (c.stdout or "") + (c.stderr or "") + (s.stdout or "") + (s.stderr or "")
    ws = nxc_db.list_workspaces()
    return jsonify({"ok": c.returncode == 0, "active": name, **ws, "log": log})


@app.route("/api/db/workspace/use", methods=["POST"])
def api_ws_use():
    name = ((request.get_json(force=True, silent=True) or {}).get("name") or "").strip()
    if not WS_NAME_RE.match(name):
        return jsonify({"ok": False, "error": "invalid workspace name"}), 400
    if name not in nxc_db.list_workspaces().get("workspaces", []):
        return jsonify({"ok": False, "error": f"no such workspace: {name}"}), 404
    try:
        s = _run_nxcdb("-sw", name)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    return jsonify({"ok": s.returncode == 0, "active": name,
                    "log": (s.stdout or "") + (s.stderr or "")})


@app.route("/api/db/workspace/delete", methods=["POST"])
def api_ws_delete():
    name = ((request.get_json(force=True, silent=True) or {}).get("name") or "").strip()
    if not WS_NAME_RE.match(name):
        return jsonify({"ok": False, "error": "invalid workspace name"}), 400
    if name == "default":
        return jsonify({"ok": False, "error": "the default workspace cannot be deleted"}), 400
    # If it's the active workspace, move nxc back to 'default' before removing it.
    active = nxc_db.list_workspaces().get("default")
    if active == name:
        try:
            _run_nxcdb("-sw", "default")
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            return jsonify({"ok": False, "error": f"could not switch off '{name}': {exc}"}), 500
    try:
        nxc_db.delete_workspace(name)
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    ws = nxc_db.list_workspaces()
    return jsonify({"ok": True, "active": ws.get("default"), **ws})


@app.route("/api/db/summary")
def api_db_summary():
    ws = request.args.get("workspace", "default")
    proto = request.args.get("protocol", "smb")
    try:
        return jsonify({"ok": True, "summary": nxc_db.summary(ws, proto)})
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@app.route("/api/db/tables")
def api_db_tables():
    ws = request.args.get("workspace", "default")
    proto = request.args.get("protocol", "smb")
    try:
        return jsonify({"ok": True, "tables": nxc_db.list_tables(ws, proto)})
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@app.route("/api/db/table")
def api_db_table():
    ws = request.args.get("workspace", "default")
    proto = request.args.get("protocol", "smb")
    table = request.args.get("table", "")
    limit = request.args.get("limit", 200)
    offset = request.args.get("offset", 0)
    try:
        return jsonify({"ok": True, **nxc_db.dump_table(ws, proto, table, limit, offset)})
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@app.route("/api/db/credentials")
def api_db_credentials():
    ws = request.args.get("workspace", "default")
    proto = request.args.get("protocol", "smb")
    try:
        return jsonify({"ok": True, **nxc_db.credentials(ws, proto)})
    except (ValueError, FileNotFoundError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 404


@app.route("/api/preview", methods=["POST"])
def api_preview():
    """Return the argv that *would* run, without running it."""
    data = request.get_json(force=True, silent=True) or {}
    try:
        spec = load_spec()
        argv = build_argv(spec, data.get("protocol", ""), data.get("values", {}))
    except (BuildError, RuntimeError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True, "argv": argv, "display": _display_cmd(argv)})


@app.route("/api/run", methods=["POST"])
def api_run():
    data = request.get_json(force=True, silent=True) or {}
    try:
        spec = load_spec()
        argv = build_argv(spec, data.get("protocol", ""), data.get("values", {}))
    except (BuildError, RuntimeError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    job = jobs.create(argv)
    return jsonify({"ok": True, "job_id": job.id, "display": _display_cmd(argv)})


@app.route("/api/upload", methods=["POST"])
def api_upload():
    """Receive a browser file upload; store it server-side for use as --put-file LOCAL."""
    f = request.files.get("file")
    if not f or not f.filename:
        return jsonify({"ok": False, "error": "no file"}), 400
    safe = secure_filename(f.filename) or "upload.bin"
    name = uuid.uuid4().hex[:8] + "_" + safe
    path = os.path.join(FILES_DIR, name)
    f.save(path)
    return jsonify({"ok": True, "path": path, "name": safe})


@app.route("/api/session/download", methods=["POST"])
def api_session_download():
    """Run nxc --get-file REMOTE LOCAL with LOCAL forced into FILES_DIR, as a job.

    Returns a job id to stream and a URL to later pull the file to the browser.
    """
    data = request.get_json(force=True, silent=True) or {}
    remote = (data.get("remote") or "").strip()
    if not remote:
        return jsonify({"ok": False, "error": "remote path required"}), 400
    name = secure_filename(data.get("name") or "") or ("dl_" + uuid.uuid4().hex[:8])
    local = os.path.join(FILES_DIR, name)
    values = dict(data.get("values") or {})
    values["get_file"] = [remote, local]
    try:
        spec = load_spec()
        argv = build_argv(spec, data.get("protocol", ""), values)
    except (BuildError, RuntimeError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    job = jobs.create(argv)
    return jsonify({"ok": True, "job_id": job.id, "display": _display_cmd(argv),
                    "download_url": "/api/download?name=" + name, "name": name})


@app.route("/api/download")
def api_download():
    name = secure_filename(request.args.get("name", ""))
    if not name:
        return jsonify({"ok": False, "error": "bad name"}), 400
    path = os.path.join(FILES_DIR, name)
    if not os.path.isfile(path):
        return jsonify({"ok": False, "error": "not found (did the get-file job finish?)"}), 404
    return send_file(path, as_attachment=True, download_name=name)


@app.route("/api/stream/<job_id>")
def api_stream(job_id):
    job = jobs.get(job_id)
    if not job:
        return jsonify({"ok": False, "error": "no such job"}), 404

    @stream_with_context
    def gen():
        yield _sse("start", {"argv": job.argv, "display": _display_cmd(job.argv)})
        while True:
            kind, payload = job.q.get()
            if kind == "line":
                yield _sse("line", {"text": payload})
            elif kind == "done":
                yield _sse("done", {"returncode": payload})
                break

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache",
                             "X-Accel-Buffering": "no"})


@app.route("/api/stop/<job_id>", methods=["POST"])
def api_stop(job_id):
    job = jobs.get(job_id)
    if not job:
        return jsonify({"ok": False, "error": "no such job"}), 404
    return jsonify({"ok": True, "stopped": job.stop()})


@app.route("/api/update", methods=["POST"])
def api_update():
    """Upgrade the installed nxc via pipx, then re-introspect."""
    pipx = shutil.which("pipx")
    if not pipx:
        return jsonify({"ok": False, "error": "pipx not found"}), 400
    try:
        proc = subprocess.run(
            [pipx, "upgrade", "netexec"],
            capture_output=True, text=True, timeout=600,
        )
    except subprocess.TimeoutExpired:
        return jsonify({"ok": False, "error": "pipx upgrade timed out"}), 500
    out = (proc.stdout or "") + (proc.stderr or "")
    # refresh spec regardless (version may or may not have changed)
    new_version = None
    try:
        new_version = load_spec(force=True).get("version")
    except RuntimeError:
        pass
    try:
        load_modules(force=True)
    except RuntimeError:
        pass
    return jsonify({"ok": proc.returncode == 0, "log": out, "version": new_version})


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _display_cmd(argv) -> str:
    """A copy-pasteable shell rendering (quoting only where needed).

    Note: the actual execution never uses a shell; this is for humans.
    """
    import shlex
    return " ".join(shlex.quote(a) for a in argv)


def _sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


if __name__ == "__main__":
    host = os.environ.get("NXCUI_HOST", "127.0.0.1")
    port = int(os.environ.get("NXCUI_PORT", "5000"))
    # threaded=True so SSE streams don't block other requests.
    app.run(host=host, port=port, threaded=True, debug=False)
