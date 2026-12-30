# nxcui

<img width="384" height="576" alt="nxcui-ailment-cure" src="https://github.com/user-attachments/assets/6d06cfc0-021f-41a7-9542-2771d3119041" />


I built a web UI around [NetExec](https://github.com/Pennyw0rth/NetExec) (nxc) so you can run it from a browser.

Dashboard with quick launch tasks:
<img width="1422" height="1013" alt="nxcui-1" src="https://github.com/user-attachments/assets/f48af326-c00e-4591-b992-d2315087a2e6" />

Targets view. Right click on a host and select an action:
<img width="1421" height="1024" alt="nxcui-3" src="https://github.com/user-attachments/assets/1b00ae0e-4e5c-4d62-ad3d-62e71925e137" />

Pre-defined Active Directory methodology playbooks:
<img width="1412" height="1011" alt="nxcui-2" src="https://github.com/user-attachments/assets/010e24bd-b7db-4fdf-8bed-5552ab0ec7f6" />

It introspects nxc's argparse at startup, so every protocol, option, and module from your installed version is automatically exposed.

## Features

- **Command Builder** — pick a protocol, fill in the form, click Run. Live output streams back via SSE.
- **Sessions** — open a shell-like console against any host using nxc's `-x`/`-X` execution. Upload and download files with `--put-file` / `--get-file`. Quick-command palette, cmd/PowerShell toggle, input history.
- **Playbook** — interactive AD pentest methodology (7 phases, 40+ steps) that loads directly into the command builder. One-click recon through post-exploitation.
- **Targets Grid** — read-only view of discovered hosts from the nxc database. Right-click context menu to launch actions or open a session.
- **Database Browser** — explore credentials, shares, and host data across all protocol databases.
- **Workspace Management** — create, switch, and delete nxc workspaces to isolate engagements.
- **Module Browser** — every installed nxc module listed with description, options, and one-click loading.

## Requirements

- Python 3.9+
- [NetExec](https://github.com/Pennyw0rth/NetExec) installed (typically via `pipx install netexec`)
- Flask

## Install & Run

```bash
git clone https://github.com/password-reset/nxcui.git
cd nxcui
pip install flask
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

nxcui finds your nxc installation automatically (reads the shebang from `~/.local/bin/nxc`).

## How It Works

| File | Purpose |
|---|---|
| `app.py` | Flask routes — API for spec, modules, run, stream, stop, DB, file ops |
| `runner.py` | Builds argv from form values, runs nxc with `shell=False`, streams output |
| `nxc_introspect.py` | Monkeypatches argparse to capture nxc's full option tree as JSON |
| `nxc_modules.py` | Imports each installed nxc module to extract metadata |
| `nxc_db.py` | Read-only SQLite access to nxc engagement databases |

The frontend is a single-page app (`index.html` + `app.js` + `style.css`) with no build step or dependencies.

## Security Notes

- Commands run with `shell=False` — no shell injection surface.
- Database access is read-only (`?mode=ro`).
- Uploaded files are stored in `~/.nxc/nxcui_files/` with sanitized names.

## Credits
- [https://github.com/Pennyw0rth/NetExec](https://github.com/Pennyw0rth/NetExec)

## License

MIT
