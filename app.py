import os, sqlite3, secrets, hashlib, hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import Flask, request, redirect, url_for, render_template_string, session, abort, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-me"), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE","0")=="1", PERMANENT_SESSION_LIFETIME=timedelta(days=7))
DATA_DIR=Path(os.environ.get("DATA_DIR","./data")); DATA_DIR.mkdir(parents=True,exist_ok=True)
DB=DATA_DIR/"linklock.sqlite3"
BASE="""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LinkLock</title><style>
*{box-sizing:border-box}body{font:16px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:30px 16px}main{max-width:850px;margin:auto;background:#172235;padding:28px;border-radius:18px}h1{color:#38bdf8}input{display:block;width:100%;padding:12px;margin:10px 0;border-radius:8px;border:1px solid #334155;background:#0f172a;color:white}button,a.btn{padding:11px 16px;background:#38bdf8;color:#082f49;border:0;border-radius:9px;font-weight:bold;cursor:pointer;text-decoration:none}.danger{background:#fb7185!important;color:#4c0519!important}.card{background:#25334a;padding:16px;margin:12px 0;border-radius:12px;overflow-wrap:anywhere}.muted{color:#94a3b8}.msg{padding:12px;background:#334155;border-radius:8px;margin:10px 0}.inline{display:inline}a{color:#7dd3fc}form{margin:8px 0}</style></head><body><main><h1>🔐 LinkLock</h1><p>Manage and revoke sessions for your LinkLock account.</p>{% with msgs=get_flashed_messages() %}{% for m in msgs %}<div class="msg">{{m}}</div>{% endfor %}{% endwith %}{{content|safe}}</main></body></html>"""
def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL)")
 c.execute("CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,created_at TEXT NOT NULL,last_seen TEXT NOT NULL,expires_at TEXT NOT NULL, label TEXT NOT NULL DEFAULT 'Browser session', FOREIGN KEY(user_id) REFERENCES users(id))")
def csrf():
 if "_csrf" not in session: session["_csrf"]=secrets.token_urlsafe(32)
 return session["_csrf"]
def check_csrf():
 if not hmac.compare_digest(request.form.get("csrf",""),session.get("_csrf","")): abort(400,"Invalid form token")
def page(content): return render_template_string(BASE,content=content)
def now(): return datetime.now(timezone.utc)
def iso(x): return x.isoformat()
def current():
 sid=session.get("sid"); uid=session.get("uid")
 if not sid or not uid:return None
 with db() as c: row=c.execute("SELECT * FROM sessions WHERE id=? AND user_id=? AND expires_at>?",(sid,uid,iso(now()))).fetchone()
 return row
@app.after_request
def headers(r):
 r.headers.setdefault("X-Content-Type-Options","nosniff");r.headers.setdefault("X-Frame-Options","DENY");r.headers.setdefault("Referrer-Policy","no-referrer");r.headers.setdefault("Content-Security-Policy","default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'");r.headers.setdefault("Permissions-Policy","camera=(), microphone=(), geolocation=()");return r
@app.get("/")
def home():
 if current():return redirect(url_for("dashboard"))
 return page(f"""<h2>Welcome</h2><div class="card"><h3>Login</h3><form method="post" action="/login"><input type="hidden" name="csrf" value="{csrf()}"><input name="email" type="email" placeholder="Email" required><input name="password" type="password" placeholder="Password" required><button>Login</button></form></div><div class="card"><h3>Create account</h3><form method="post" action="/register"><input type="hidden" name="csrf" value="{csrf()}"><input name="email" type="email" placeholder="Email" required><input name="password" type="password" placeholder="Password (12+ characters)" minlength="12" required><button>Create account</button></form></div>""")
def new_session(uid):
 sid=secrets.token_urlsafe(32); t=now(); expiry=t+timedelta(days=7)
 with db() as c:c.execute("INSERT INTO sessions(id,user_id,created_at,last_seen,expires_at,label) VALUES(?,?,?,?,?,?)",(sid,uid,iso(t),iso(t),iso(expiry),"Web browser"))
 session.clear();session.permanent=True;session["uid"]=uid;session["sid"]=sid;session["_csrf"]=secrets.token_urlsafe(32)
@app.post("/register")
def register():
 check_csrf();email=request.form.get("email","").strip().lower();password=request.form.get("password","")
 if len(password)<12:flash("Use a password with at least 12 characters.");return redirect("/")
 if len(email)>254 or "@" not in email:flash("Please enter a valid email.");return redirect("/")
 try:
  with db() as c:cur=c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",(email,generate_password_hash(password),iso(now())));uid=cur.lastrowid
 except sqlite3.IntegrityError:flash("An account with that email already exists.");return redirect("/")
 new_session(uid);return redirect("/dashboard")
@app.post("/login")
def login():
 check_csrf();email=request.form.get("email","").strip().lower();password=request.form.get("password","")
 with db() as c: user=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
 if not user or not check_password_hash(user["password_hash"],password):flash("Email or password incorrect.");return redirect("/")
 new_session(user["id"]);return redirect("/dashboard")
@app.get("/dashboard")
def dashboard():
 row=current()
 if not row:return redirect("/")
 with db() as c:items=c.execute("SELECT id,created_at,last_seen,expires_at,label FROM sessions WHERE user_id=? AND expires_at>? ORDER BY created_at DESC",(session["uid"],iso(now()))).fetchall()
 csrf_token=csrf()
 html=f'<h2>Active sessions</h2><p>Account: <b>{email_for(session["uid"])}</b></p><div class="card"><b>This session</b><p class="muted">Started: {row["created_at"]} · Expires: {row["expires_at"]}</p></div>'
 for s in items:
  html+=f'<div class="card"><b>{s["label"]}</b><p>Started: {s["created_at"]}<br>Expires: {s["expires_at"]}</p>'
  if s["id"]!=session["sid"]:html+=f'<form method="post" action="/revoke/{s["id"]}"><input type="hidden" name="csrf" value="{csrf_token}"><button class="danger">Revoke session</button></form>'
  else:html+='<p class="muted">Current session</p>'
  html+='</div>'
 html+=f'<form method="post" action="/revoke-all"><input type="hidden" name="csrf" value="{csrf_token}"><button class="danger">Log out all sessions</button></form><form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf_token}"><button>Log out here</button></form>'
 return page(html)
def email_for(uid):
 with db() as c:r=c.execute("SELECT email FROM users WHERE id=?",(uid,)).fetchone()
 return r["email"] if r else ""
@app.post("/revoke/<sid>")
def revoke(sid):
 check_csrf()
 if not current():return redirect("/")
 with db() as c:c.execute("DELETE FROM sessions WHERE id=? AND user_id=?",(sid,session["uid"]))
 flash("Session revoked (if it belonged to your account).");return redirect("/dashboard")
@app.post("/revoke-all")
def revoke_all():
 check_csrf()
 if not current():return redirect("/")
 with db() as c:c.execute("DELETE FROM sessions WHERE user_id=?",(session["uid"],))
 session.clear();flash("All LinkLock sessions were logged out.");return redirect("/")
@app.post("/logout")
def logout():
 check_csrf()
 if session.get("sid"):
  with db() as c:c.execute("DELETE FROM sessions WHERE id=?",(session["sid"],))
 session.clear();return redirect("/")
@app.get("/health")
def health():return {"status":"ok"}
if __name__=="__main__":app.run(host="0.0.0.0",port=int(os.environ.get("PORT","5000")))
