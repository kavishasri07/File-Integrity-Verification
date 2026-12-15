import csv
import io
from datetime import datetime
import re

from flask import Flask, Response, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import CHUNK_SIZE, IS_VERCEL, SECRET_KEY
from database import connect, init_db
from file_monitor import validate_target
from integrity_checker import create_baseline, verify
from report_generator import csv_report, text_report

app = Flask(__name__)
app.secret_key = SECRET_KEY
init_db()


@app.before_request
def require_login():
    g.logged_in = "user_id" in session
    if request.endpoint in ("welcome", "login", "setup", "signup", "static"):
        return None
    with connect() as db:
        has_users = db.execute("SELECT EXISTS(SELECT 1 FROM users)").fetchone()[0]
    if not has_users:
        return redirect(url_for("welcome"))
    if "user_id" not in session:
        return redirect(url_for("login"))


@app.get("/welcome")
def welcome():
    with connect() as db:
        has_users = db.execute("SELECT EXISTS(SELECT 1 FROM users)").fetchone()[0]
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("welcome.html", has_users=has_users)


@app.get("/setup")
def setup():
    # Compatibility URL for older first-run links.
    return redirect(url_for("signup"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        first_name = request.form.get("first_name", "").strip()
        second_name = request.form.get("second_name", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        valid_email = len(email) <= 254 and bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))
        if not valid_email or not first_name or not second_name or len(first_name) > 100 or len(second_name) > 100 or len(password) < 10:
            flash("Enter a valid email, both names, and a password with at least 10 characters.", "error")
        elif password != confirm:
            flash("The passwords do not match.", "error")
        else:
            try:
                with connect() as db:
                    db.execute("INSERT INTO users(username,email,first_name,second_name,password_hash,created_at) VALUES(?,?,?,?,?,?)", (email, email, first_name, second_name, generate_password_hash(password), datetime.now().astimezone().isoformat(timespec="seconds")))
                flash("Account created. You can now sign in with your email.", "success")
                return redirect(url_for("login"))
            except Exception as exc:
                if "UNIQUE constraint failed" in str(exc):
                    flash("An account with that email already exists.", "error")
                else:
                    raise
    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with connect() as db:
            # The username condition keeps accounts made by older versions usable.
            user = db.execute("SELECT id,username,email,password_hash FROM users WHERE email=? OR (email IS NULL AND username=?)", (email, email)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["email"] or user["username"]
            return redirect(url_for("dashboard"))
        flash("Email or password is incorrect.", "error")
    return render_template("login.html")


@app.route("/profile", methods=["GET", "POST"])
def profile():
    user_id = session.get("user_id")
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


def latest_session():
    with connect() as db:
        return db.execute("SELECT * FROM verification_sessions ORDER BY id DESC LIMIT 1").fetchone()


@app.get("/")
def dashboard():
    with connect() as db:
        baseline = db.execute("SELECT * FROM baselines ORDER BY id DESC LIMIT 1").fetchone()
        monitored_count = db.execute("SELECT COUNT(*) FROM monitored_files").fetchone()[0]
        session = db.execute("SELECT * FROM verification_sessions ORDER BY id DESC LIMIT 1").fetchone()
        latest_counts = {"INTACT":0,"MODIFIED":0,"DELETED":0,"NEW":0}
        if session:
            for row in db.execute("SELECT status,COUNT(*) AS n FROM verification_results WHERE session_id=? GROUP BY status",(session["id"],)):
                latest_counts[row["status"]] = row["n"]
    return render_template("dashboard.html", baseline=baseline, monitored_count=monitored_count, session=session, counts=latest_counts)


@app.get("/files")
def files():
    with connect() as db:
        targets = db.execute("SELECT * FROM monitored_files ORDER BY added_at DESC").fetchall()
        baseline = db.execute("SELECT id FROM baselines ORDER BY id DESC LIMIT 1").fetchone()
        records = db.execute("SELECT * FROM baseline_files WHERE baseline_id=?",(baseline["id"],)).fetchall() if baseline else []
        latest = db.execute("SELECT id FROM verification_sessions ORDER BY id DESC LIMIT 1").fetchone()
        statuses = {}
        if latest:
            statuses = {r["file_path"]:r["status"] for r in db.execute("SELECT file_path,status FROM verification_results WHERE session_id=?",(latest["id"],))}
    return render_template("files.html", targets=targets, records=records, statuses=statuses)


@app.post("/files/add")
def add_file():
    try:
        path, kind = validate_target(request.form.get("path", ""))
        with connect() as db:
            db.execute("INSERT OR IGNORE INTO monitored_files(target_path,target_kind,added_at) VALUES(?,?,?)",(str(path),kind,datetime.now().astimezone().isoformat(timespec="seconds")))
        flash(f"Added {kind}: {path}", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("files"))


@app.post("/files/<int:target_id>/remove")
def remove_file(target_id):
    with connect() as db:
        db.execute("DELETE FROM monitored_files WHERE id=?",(target_id,))
    flash("Monitoring target removed. The file on disk was not changed.", "success")
    return redirect(url_for("files"))


@app.get("/baseline")
def baseline_page():
    with connect() as db:
        baselines = db.execute("SELECT * FROM baselines ORDER BY id DESC").fetchall()
    return render_template("baseline.html", baselines=baselines)


@app.post("/baseline/create")
def baseline_create():
    # Replacement requires an explicit checkbox confirmation in the form.
    with connect() as db:
        existing = db.execute("SELECT id FROM baselines LIMIT 1").fetchone()
    if existing and request.form.get("confirm_replace") != "yes":
        flash("A baseline already exists. Confirm replacement to create a new baseline; prior records remain in history.", "error")
        return redirect(url_for("baseline_page"))
    try:
        baseline_id, count = create_baseline(request.form.get("note", ""))
        flash(f"Baseline #{baseline_id} created with {count} file(s). Previous baseline history was preserved.", "success")
    except (ValueError, OSError) as exc:
        flash(str(exc), "error")
    return redirect(url_for("baseline_page"))


@app.route("/verify", methods=["GET", "POST"])
def verify_page():
    selected = None
    if request.method == "POST":
        try:
            sid = verify()
            flash(f"Verification session #{sid} completed using actual file hashes.", "success")
            return redirect(url_for("verify_page", session=sid))
        except (ValueError, OSError) as exc:
            flash(str(exc), "error")
    sid = request.args.get("session", type=int)
    if sid is None:
        current = latest_session()
        sid = current["id"] if current else None
    with connect() as db:
        session = db.execute("SELECT * FROM verification_sessions WHERE id=?",(sid,)).fetchone() if sid else None
        results = db.execute("""SELECT r.*,d.classification,d.reason,d.remarks FROM verification_results r LEFT JOIN change_documentation d ON d.result_id=r.id WHERE r.session_id=? ORDER BY r.status,r.file_path""",(sid,)).fetchall() if sid else []
    return render_template("verify.html", session=session, results=results)


@app.get("/changes")
def changes():
    with connect() as db:
        results = db.execute("""SELECT r.*,s.verified_at,d.classification,d.reason,d.remarks FROM verification_results r JOIN verification_sessions s ON s.id=r.session_id LEFT JOIN change_documentation d ON d.result_id=r.id WHERE r.status!='INTACT' ORDER BY r.id DESC""").fetchall()
    return render_template("changes.html", results=results)


@app.post("/changes/<int:result_id>")
def save_change(result_id):
    classification, reason = request.form.get("classification"), request.form.get("reason", "").strip()
    if classification not in ("Expected", "Unexpected") or not reason:
        flash("Choose a classification and provide a reason.", "error")
    else:
        with connect() as db:
            exists = db.execute("SELECT id FROM verification_results WHERE id=? AND status!='INTACT'",(result_id,)).fetchone()
            if not exists:
                flash("Change result not found.", "error")
            else:
                db.execute("""INSERT INTO change_documentation(result_id,classification,reason,remarks,updated_at) VALUES(?,?,?,?,?)
                ON CONFLICT(result_id) DO UPDATE SET classification=excluded.classification,reason=excluded.reason,remarks=excluded.remarks,updated_at=excluded.updated_at""",
                (result_id,classification,reason,request.form.get("remarks", "").strip(),datetime.now().astimezone().isoformat(timespec="seconds")))
                flash("Change documentation saved.", "success")
    return redirect(url_for("changes"))


@app.get("/history")
def history():
    with connect() as db:
        sessions = db.execute("SELECT * FROM verification_sessions ORDER BY id DESC").fetchall()
        sid = request.args.get("session", type=int)
        details = db.execute("SELECT * FROM verification_results WHERE session_id=? ORDER BY status,file_path",(sid,)).fetchall() if sid else []
    return render_template("history.html", sessions=sessions, selected=sid, details=details)


@app.get("/reports")
def reports():
    with connect() as db:
        sessions = db.execute("SELECT * FROM verification_sessions ORDER BY id DESC").fetchall()
    return render_template("reports.html", sessions=sessions)


@app.get("/reports/<int:session_id>.<fmt>")
def download_report(session_id, fmt):
    try:
        if fmt == "csv":
            body, mime = csv_report(session_id), "text/csv; charset=utf-8"
        elif fmt == "txt":
            body, mime = text_report(session_id), "text/plain; charset=utf-8"
        else:
            return "Unsupported report format", 404
    except ValueError as exc:
        return str(exc), 404
    return Response(body, mimetype=mime, headers={"Content-Disposition":f"attachment; filename=integrity-session-{session_id}.{fmt}"})


@app.route("/quick-check", methods=["GET", "POST"])
def quick_check():
    result = None
    error = None
    disabled = IS_VERCEL
    if request.method == "POST":
        if disabled:
            error = "Uploads are disabled on the hosted site until file-content transfer to Vercel is explicitly approved. Run Integrix locally for this check."
        else:
            upload = request.files.get("file")
            expected = request.form.get("expected_hash", "").strip().lower()
            if not upload or not upload.filename:
                error = "Choose a file to check."
            elif expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
                error = "The expected SHA-256 must contain exactly 64 hexadecimal characters."
            else:
                digest = __import__("hashlib").sha256()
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
