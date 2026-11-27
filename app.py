import os, sqlite3, secrets, hashlib, time
from flask import Flask, request, session, redirect, url_for, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB_PATH = os.environ.get("DATABASE_PATH", "/tmp/linklock.sqlite3")
TOKEN_TTL = 900

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
    )""")
    return conn

def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()

@app.route("/")
def home():
    return render_template_string("""<h1>LinkLock</h1><p>Session revocation demo.</p>
    <a href="{{ url_for('login') }}">Start demo session</a>""")

@app.route("/login")
def login():
    session["demo_user"] = "demo"
    session["demo_session"] = secrets.token_hex(8)
    return redirect(url_for("dashboard"))

@app.route("/dashboard")
def dashboard():
    if not session.get("demo_user"):
        return redirect(url_for("login"))
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with db() as conn:
        conn.execute("INSERT INTO sessions(token_hash,created_at,expires_at) VALUES(?,?,?)",
                     (hash_token(token), now, now + TOKEN_TTL))
    link = url_for("revoke", token=token, _external=True)
    return render_template_string("""<h1>Demo dashboard</h1>
    <p>Logged in to a simulated session.</p>
    <p>Revocation link (valid 15 minutes, one use):</p>
    <input style="width:95%" value="{{ link }}" readonly>
    <p><a href="{{ link }}">Open revocation page</a></p>
    <p>This affects only this demo session, not WhatsApp or other services.</p>""", link=link)

@app.route("/revoke/<token>", methods=["GET","POST"])
def revoke(token):
    token_hash = hash_token(token)
    now = int(time.time())
    with db() as conn:
        row = conn.execute("SELECT expires_at,revoked FROM sessions WHERE token_hash=?",
                           (token_hash,)).fetchone()
        if not row or row[0] < now or row[1]:
            return "<h2>Link invalid, expired, or already used.</h2>", 410
        if request.method == "POST":
            conn.execute("UPDATE sessions SET revoked=1 WHERE token_hash=? AND revoked=0",
                         (token_hash,))
            return "<h2>Demo session revoked.</h2><p>Only this simulated session was affected.</p>"
    return render_template_string("""<h1>Confirm revocation</h1>
    <p>This one-use link will revoke a simulated LinkLock session.</p>
    <form method="post"><button type="submit">Revoke demo session</button></form>""")

@app.route("/health")
def health():
    return {"status":"ok"}

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
