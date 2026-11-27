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


## Security checks completed / recommended

- Revocation token is stored as a SHA-256 digest, not plaintext, in SQLite.
- Revocation requires a POST confirmation with CSRF validation; the token is one-use and time-limited.
- Security headers include content-type sniffing protection, frame protection, a restrictive content security policy, referrer policy, and permissions policy.
- The revocation database update checks expiry and unused status in the update itself to reduce race conditions.
- Flask session cookies are HttpOnly and SameSite=Lax; set COOKIE_SECURE=1 when deployed behind HTTPS.

## Important limitations

This remains a learning prototype. The free Render filesystem is ephemeral unless persistent storage is configured, so database records may be lost after restarts or redeploys. It does not include production-grade rate limiting, account authentication, email notifications, monitoring, or a managed database. Do not use it to manage real accounts or sensitive sessions.

## Manual security test checklist

1. Start a demo session and verify the dashboard is shown.
2. Open the revocation link and verify a confirmation form is shown (GET does not revoke).
3. Confirm revocation and verify success.
4. Reuse the same token and expect rejection (HTTP 410).
5. Let a token expire (30 minutes) and expect rejection (HTTP 410).
6. Submit a form without a valid CSRF token and expect rejection (HTTP 400).
7. Check response headers for CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
8. Verify that ending the demo session returns to the start page.
