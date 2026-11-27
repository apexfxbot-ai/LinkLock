import hashlib, os, secrets, sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import Flask, abort, flash, redirect, render_template_string, request, session, url_for

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
)
DATA_DIR = Path(os.environ.get("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "linklock.sqlite3"
TTL_MINUTES = 30

PAGE = """
<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LinkLock — session security demo</title>
<style>
body{font:16px system-ui;max-width:720px;margin:8vh auto;padding:0 20px;background:#101827;color:#edf2f7}
main{background:#1d293b;padding:28px;border-radius:18px}p{line-height:1.55;color:#cbd5e1}
a,button{background:#38bdf8;color:#082f49;border:0;border-radius:9px;padding:11px 16px;
display:inline-block;font-weight:700;text-decoration:none;cursor:pointer}
button.danger{background:#fb7185;color:#4c0519}.link{overflow-wrap:anywhere}
.notice{padding:12px;background:#334155;border-radius:10px;margin:14px 0}
.muted{font-size:.9rem;color:#94a3b8}
</style></head><body><main><h1>🔐 LinkLock</h1>
<p>Learn how an app can revoke its own sessions using a secure, expiring link.</p>
{% with messages = get_flashed_messages() %}{% for m in messages %}<div class="notice">{{m}}</div>{% endfor %}{% endwith %}
{{content|safe}}
<p class="muted">Educational simulation only. This does not log out WhatsApp or control third-party accounts.</p>
</main></body></html>
"""

def connect():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def csrf():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]

def require_csrf():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("_csrf", "")):
        abort(400, "Invalid form token. Refresh and try again.")

def page(content):
    return render_template_string(PAGE, content=content)

@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response

with connect() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS links(
        token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL,
        expires_at TEXT NOT NULL, revoked_at TEXT)""")

@app.get("/")
def home():
    if session.get("active"):
        return redirect(url_for("dashboard"))
    return page(f"""<h2>Start a demo session</h2>
    <p>This creates a fictional session that belongs only to this demo app.</p>
    <form method="post" action="/start"><input type="hidden" name="csrf" value="{csrf()}">
    <button>Start demo session</button></form>""")

@app.post("/start")
def start():
    require_csrf()
    session.clear()
    session.permanent = True
    session["active"] = True
    session["sid"] = secrets.token_urlsafe(24)
    session["_csrf"] = secrets.token_urlsafe(24)
    flash("Demo session started.")
    return redirect(url_for("dashboard"))

@app.get("/dashboard")
def dashboard():
    if not session.get("active"):
        return redirect(url_for("home"))
    token = session.get("revoke_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["revoke_token"] = token
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=TTL_MINUTES)).isoformat()
        with connect() as c:
            c.execute("INSERT INTO links VALUES (?, ?, ?, NULL)",
                      (digest(token), session["sid"], expiry))
    link = url_for("revoke", token=token, _external=True)
    return page(f"""<h2>Your demo session is active</h2>
    <div class="notice">The private link expires in {TTL_MINUTES} minutes and can be used once.</div>
    <p>Revocation link:</p><p class="link"><a href="{link}">{link}</a></p>
    <p>Open it and confirm to revoke this demo session.</p>
    <form method="post" action="/end"><input type="hidden" name="csrf" value="{csrf()}">
    <button>End session here</button></form>""")

@app.route("/revoke/<token>", methods=["GET", "POST"])
def revoke(token):
    with connect() as c:
        row = c.execute("SELECT * FROM links WHERE token_hash=?", (digest(token),)).fetchone()
    if not row:
        abort(404, "Invalid link.")
    expiry = datetime.fromisoformat(row["expires_at"])
    if row["revoked_at"] or datetime.now(timezone.utc) >= expiry:
        abort(410, "This link expired or was already used.")
    if request.method == "GET":
        return page(f"""<h2>Confirm revocation</h2><p>This ends the fictional LinkLock session.</p>
        <form method="post"><input type="hidden" name="csrf" value="{csrf()}">
        <button class="danger">Confirm revoke session</button></form><a href="/">Cancel</a>""")
    require_csrf()
    now = datetime.now(timezone.utc).isoformat()
    with connect() as c:
        cur = c.execute("UPDATE links SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL AND expires_at>?",
                        (now, digest(token), now))
        if cur.rowcount != 1:
            abort(410, "This link was already used.")
    if session.get("sid") == row["session_id"]:
        session.clear()
    return page('<h2>Session revoked</h2><p>The demo session is now revoked.</p><a href="/">Start again</a>')

@app.post("/end")
def end():
    require_csrf()
    session.clear()
    flash("Demo session ended.")
    return redirect(url_for("home"))

@app.get("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
