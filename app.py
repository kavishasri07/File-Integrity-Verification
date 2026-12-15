import hashlib
import hmac
import re
import time
from datetime import datetime

from flask import Flask, Response, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash

from config import CHUNK_SIZE, IS_VERCEL, MAX_UPLOAD_BYTES, SECRET_KEY, SESSION_LIFETIME
from database import connect, init_db
from file_monitor import validate_target
from integrity_checker import create_baseline, verify
from report_generator import csv_report, text_report

PUBLIC_ENDPOINTS = {"welcome", "login", "setup", "signup", "static"}
OWNER_TABLES = ("baselines", "monitored_files", "baseline_files", "verification_sessions", "verification_results", "change_documentation")
LOGIN_WINDOW_SECONDS = 15 * 60
LOGIN_MAX_ATTEMPTS = 5
SIGNUP_WINDOW_SECONDS = 60 * 60
SIGNUP_MAX_ATTEMPTS = 3
DUMMY_PASSWORD_HASH = generate_password_hash("not-a-real-integrix-account-password")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=SESSION_LIFETIME,
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
    WTF_CSRF_TIME_LIMIT=3600,
)
CSRFProtect(app)
init_db()


def _rate_key(scope: str, identity: str = "") -> str:
    material = f"{scope}\0{request.remote_addr or 'unknown'}\0{identity}".encode("utf-8", "replace")
    return hmac.new(SECRET_KEY.encode("utf-8"), material, hashlib.sha256).hexdigest()


def _recent_attempts(source_key: str, window_seconds: int) -> int:
    cutoff = int(time.time()) - window_seconds
    with connect() as db:
        db.execute("DELETE FROM login_attempts WHERE attempted_at<?", (int(time.time()) - 86400,))
        return db.execute("SELECT COUNT(*) FROM login_attempts WHERE source_key=? AND attempted_at>=?", (source_key, cutoff)).fetchone()[0]


def _record_attempt(source_key: str) -> None:
    with connect() as db:
        db.execute("INSERT INTO login_attempts(source_key,attempted_at) VALUES(?,?)", (source_key, int(time.time())))


@app.before_request
def require_login():
    user_id = session.get("user_id")
    if user_id is not None and request.endpoint != "static":
        with connect() as db:
            exists = db.execute("SELECT id FROM users WHERE id=?", (user_id,)).fetchone()
        if not exists:
            session.clear()
            user_id = None
    g.logged_in = user_id is not None
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if user_id is None:
        with connect() as db:
            has_users = db.execute("SELECT EXISTS(SELECT 1 FROM users)").fetchone()[0]
        return redirect(url_for("login" if has_users else "welcome"))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
    if IS_VERCEL:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "private, no-store"
    return response


@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(_error):
    return "Request is too large. The maximum request size is 105 MB.", 413


@app.get("/welcome")
def welcome():
    with connect() as db:
        has_users = db.execute("SELECT EXISTS(SELECT 1 FROM users)").fetchone()[0]
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))
    return render_template("welcome.html", has_users=has_users)


@app.get("/setup")
def setup():
    return redirect(url_for("signup"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        key = _rate_key("signup")
        if _recent_attempts(key, SIGNUP_WINDOW_SECONDS) >= SIGNUP_MAX_ATTEMPTS:
            flash("Too many account attempts. Try again later.", "error")
            return render_template("signup.html"), 429
        _record_attempt(key)
        email = request.form.get("email", "").strip().lower()
        first_name = request.form.get("first_name", "").strip()
        second_name = request.form.get("second_name", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        valid_email = len(email) <= 254 and bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))
        if (not valid_email or not first_name or not second_name or len(first_name) > 100 or
                len(second_name) > 100 or not 12 <= len(password) <= 1024):
            flash("Enter a valid email, both names, and a password between 12 and 1,024 characters.", "error")
        elif password != confirm:
            flash("The passwords do not match.", "error")
        else:
            try:
                with connect() as db:
                    db.execute("INSERT INTO users(username,email,first_name,second_name,password_hash,created_at) VALUES(?,?,?,?,?,?)",
                               (email, email, first_name, second_name, generate_password_hash(password), datetime.now().astimezone().isoformat(timespec="seconds")))
                flash("Account created. You can now sign in with your email.", "success")
                return redirect(url_for("login"))
            except Exception as exc:
                message = str(exc).lower()
                if "unique constraint failed" in message or "duplicate key" in message:
                    flash("An account with that email already exists.", "error")
                else:
                    raise
    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        key = _rate_key("login", email[:254])
        if len(email) > 254 or len(password) > 1024:
            user = None
            limited = False
        else:
            limited = _recent_attempts(key, LOGIN_WINDOW_SECONDS) >= LOGIN_MAX_ATTEMPTS
            user = None
            if not limited:
                with connect() as db:
                    user = db.execute("SELECT id,username,email,password_hash FROM users WHERE email=? OR (email IS NULL AND username=?)", (email, email)).fetchone()
        valid_password = check_password_hash(user["password_hash"], password) if user and not limited else False
        if not user and not limited:
            check_password_hash(DUMMY_PASSWORD_HASH, password[:1024])
        if user and valid_password and not limited:
            with connect() as db:
                db.execute("DELETE FROM login_attempts WHERE source_key=?", (key,))
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["email"] or user["username"]
            return redirect(url_for("dashboard"))
        if not limited:
            _record_attempt(key)
        flash("Email or password is incorrect.", "error")
    return render_template("login.html")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    user_id = session["user_id"]
    if request.method == "POST":
        first_name = request.form.get("first_name", "").strip()
        second_name = request.form.get("second_name", "").strip()
        if not first_name or not second_name or len(first_name) > 100 or len(second_name) > 100:
            flash("Enter both names, up to 100 characters each.", "error")
        else:
            with connect() as db:
                db.execute("UPDATE users SET first_name=?,second_name=? WHERE id=?", (first_name, second_name, user_id))
            flash("Profile changes saved.", "success")
            return redirect(url_for("profile"))
    with connect() as db:
        user = db.execute("SELECT email,first_name,second_name FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        session.clear()
        return redirect(url_for("login"))
    return render_template("profile.html", user=user)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def latest_session(user_id):
    with connect() as db:
        return db.execute("SELECT * FROM verification_sessions WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()


@app.get("/")
def dashboard():
    user_id = session["user_id"]
    with connect() as db:
        baseline = db.execute("SELECT * FROM baselines WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        monitored_count = db.execute("SELECT COUNT(*) FROM monitored_files WHERE user_id=?", (user_id,)).fetchone()[0]
        latest = db.execute("SELECT * FROM verification_sessions WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        latest_counts = {"INTACT": 0, "MODIFIED": 0, "DELETED": 0, "NEW": 0}
        if latest:
            for row in db.execute("SELECT status,COUNT(*) AS n FROM verification_results WHERE session_id=? AND user_id=? GROUP BY status", (latest["id"], user_id)):
                latest_counts[row["status"]] = row["n"]
    return render_template("dashboard.html", baseline=baseline, monitored_count=monitored_count, session=latest, counts=latest_counts)


@app.get("/files")
def files():
    user_id = session["user_id"]
    with connect() as db:
        targets = db.execute("SELECT * FROM monitored_files WHERE user_id=? ORDER BY added_at DESC", (user_id,)).fetchall()
        baseline = db.execute("SELECT id FROM baselines WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        records = db.execute("SELECT * FROM baseline_files WHERE baseline_id=? AND user_id=?", (baseline["id"], user_id)).fetchall() if baseline else []
        latest = db.execute("SELECT id FROM verification_sessions WHERE user_id=? ORDER BY id DESC LIMIT 1", (user_id,)).fetchone()
        statuses = {}
        if latest:
            statuses = {r["file_path"]: r["status"] for r in db.execute("SELECT file_path,status FROM verification_results WHERE session_id=? AND user_id=?", (latest["id"], user_id))}
    return render_template("files.html", targets=targets, records=records, statuses=statuses)


@app.post("/files/add")
def add_file():
    user_id = session["user_id"]
    try:
        path, kind = validate_target(request.form.get("path", ""))
        with connect() as db:
            db.execute("INSERT OR IGNORE INTO monitored_files(user_id,target_path,target_kind,added_at) VALUES(?,?,?,?)",
                       (user_id, str(path), kind, datetime.now().astimezone().isoformat(timespec="seconds")))
        flash(f"Added {kind}: {path}", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("files"))


@app.post("/files/<int:target_id>/remove")
def remove_file(target_id):
    with connect() as db:
        db.execute("DELETE FROM monitored_files WHERE id=? AND user_id=?", (target_id, session["user_id"]))
    flash("Monitoring target removed. The file on disk was not changed.", "success")
    return redirect(url_for("files"))


@app.get("/baseline")
def baseline_page():
    with connect() as db:
        baselines = db.execute("SELECT * FROM baselines WHERE user_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    return render_template("baseline.html", baselines=baselines)


@app.post("/baseline/create")
def baseline_create():
    user_id = session["user_id"]
    with connect() as db:
        existing = db.execute("SELECT id FROM baselines WHERE user_id=? LIMIT 1", (user_id,)).fetchone()
    if existing and request.form.get("confirm_replace") != "yes":
        flash("A baseline already exists. Confirm replacement to create a new baseline; prior records remain in history.", "error")
        return redirect(url_for("baseline_page"))
    try:
        baseline_id, count = create_baseline(request.form.get("note", ""), user_id)
        flash(f"Baseline #{baseline_id} created with {count} file(s). Previous baseline history was preserved.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("baseline_page"))


@app.route("/verify", methods=["GET", "POST"])
def verify_page():
    user_id = session["user_id"]
    if request.method == "POST":
        try:
            sid = verify(user_id)
            flash(f"Verification session #{sid} completed using actual file hashes.", "success")
            return redirect(url_for("verify_page", session=sid))
        except (ValueError, OSError) as exc:
            flash(str(exc), "error")
    sid = request.args.get("session", type=int)
    if sid is None:
        current = latest_session(user_id)
        sid = current["id"] if current else None
    with connect() as db:
        record = db.execute("SELECT * FROM verification_sessions WHERE id=? AND user_id=?", (sid, user_id)).fetchone() if sid else None
        results = db.execute("""SELECT r.*,d.classification,d.reason,d.remarks FROM verification_results r
            LEFT JOIN change_documentation d ON d.result_id=r.id AND d.user_id=r.user_id
            WHERE r.session_id=? AND r.user_id=? ORDER BY r.status,r.file_path""", (sid, user_id)).fetchall() if record else []
    return render_template("verify.html", session=record, results=results)


@app.get("/changes")
def changes():
    with connect() as db:
        results = db.execute("""SELECT r.*,s.verified_at,d.classification,d.reason,d.remarks FROM verification_results r
            JOIN verification_sessions s ON s.id=r.session_id AND s.user_id=r.user_id
            LEFT JOIN change_documentation d ON d.result_id=r.id AND d.user_id=r.user_id
            WHERE r.user_id=? AND r.status!='INTACT' ORDER BY r.id DESC""", (session["user_id"],)).fetchall()
    return render_template("changes.html", results=results)


@app.post("/changes/<int:result_id>")
def save_change(result_id):
    user_id = session["user_id"]
    classification, reason = request.form.get("classification"), request.form.get("reason", "").strip()
    remarks = request.form.get("remarks", "").strip()
    if classification not in ("Expected", "Unexpected") or not reason or len(reason) > 1000 or len(remarks) > 2000:
        flash("Choose a classification and provide a reason (up to 1,000 characters).", "error")
    else:
        with connect() as db:
            exists = db.execute("SELECT id FROM verification_results WHERE id=? AND user_id=? AND status!='INTACT'", (result_id, user_id)).fetchone()
            if not exists:
                flash("Change result not found.", "error")
            else:
                db.execute("""INSERT INTO change_documentation(user_id,result_id,classification,reason,remarks,updated_at) VALUES(?,?,?,?,?,?)
                    ON CONFLICT(result_id) DO UPDATE SET user_id=excluded.user_id,classification=excluded.classification,reason=excluded.reason,remarks=excluded.remarks,updated_at=excluded.updated_at""",
                    (user_id, result_id, classification, reason, remarks, datetime.now().astimezone().isoformat(timespec="seconds")))
                flash("Change documentation saved.", "success")
    return redirect(url_for("changes"))


@app.get("/history")
def history():
    user_id = session["user_id"]
    with connect() as db:
        sessions = db.execute("SELECT * FROM verification_sessions WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()
        sid = request.args.get("session", type=int)
        selected_session = db.execute("SELECT id FROM verification_sessions WHERE id=? AND user_id=?", (sid, user_id)).fetchone() if sid else None
        details = db.execute("SELECT * FROM verification_results WHERE session_id=? AND user_id=? ORDER BY status,file_path", (sid, user_id)).fetchall() if selected_session else []
    return render_template("history.html", sessions=sessions, selected=sid if selected_session else None, details=details)


@app.get("/reports")
def reports():
    with connect() as db:
        sessions = db.execute("SELECT * FROM verification_sessions WHERE user_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    return render_template("reports.html", sessions=sessions)


@app.get("/reports/<int:session_id>.<fmt>")
def download_report(session_id, fmt):
    try:
        if fmt == "csv":
            body, mime = csv_report(session_id, session["user_id"]), "text/csv; charset=utf-8"
        elif fmt == "txt":
            body, mime = text_report(session_id, session["user_id"]), "text/plain; charset=utf-8"
        else:
            return "Unsupported report format", 404
    except ValueError:
        return "Verification session not found.", 404
    return Response(body, mimetype=mime, headers={"Content-Disposition": f"attachment; filename=integrix-session-{session_id}.{fmt}"})


@app.route("/quick-check", methods=["GET", "POST"])
def quick_check():
    result = None
    error = None
    disabled = IS_VERCEL
    if request.method == "POST":
        if disabled:
            error = "Uploads are disabled on the hosted server. The browser checks selected files locally without sending their contents."
        else:
            upload = request.files.get("file")
            expected = request.form.get("expected_hash", "").strip().lower()
            if not upload or not upload.filename:
                error = "Choose a file to check."
            elif expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
                error = "The expected SHA-256 must contain exactly 64 hexadecimal characters."
            else:
                digest = hashlib.sha256()
                size = 0
                while chunk := upload.stream.read(CHUNK_SIZE):
                    digest.update(chunk)
                    size += len(chunk)
                actual = digest.hexdigest()
                comparison = ("MATCH" if actual == expected else "MISMATCH") if expected else None
                result = {"filename": upload.filename, "size": size, "sha256": actual, "expected": expected, "comparison": comparison}
    return render_template("quick_check.html", result=result, error=error, disabled=disabled)


@app.get("/about")
def about():
    return render_template("about.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
