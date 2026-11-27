# LinkLock

Educational demo of revoking a session in an application you own. It does not log out WhatsApp or control third-party accounts.

## Run locally
Requires Python 3.10+.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python app.py
```

Open http://127.0.0.1:5000 and start a demo session.

## Deployment caution
SQLite must be stored on persistent storage. The default local `./data` directory is not durable on an ephemeral hosting filesystem. Before public deployment, configure persistent storage or migrate to managed PostgreSQL, plus backups, rate limiting, monitoring, and a security review. This prototype is for learning only.
