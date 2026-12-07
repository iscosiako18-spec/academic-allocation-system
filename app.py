"""Academic Allocation System - assign sessional tutors to tutorial time slots.

Three screens: Login, Dashboard, Slot Details.
Three entities: users, slots, allocations (see schema.sql).
"""
import hmac
import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri"]
COURSE_RE = re.compile(r"^[A-Z]{2,4}[0-9]{3,4}$")
TIME_RE = re.compile(r"^([01][0-9]|2[0-3]):[0-5][0-9]$")

app = Flask(__name__)
# Set SECRET_KEY in the environment for real deployments so sessions survive restarts.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["DB_PATH"] = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "allocation.db"))
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DB_PATH"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables and seed demo data on first run."""
    db = sqlite3.connect(app.config["DB_PATH"])
    db.execute("PRAGMA foreign_keys = ON")
    with open(os.path.join(BASE_DIR, "schema.sql"), encoding="utf-8") as f:
        db.executescript(f.read())
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        admin_pw = os.environ.get("ADMIN_PASSWORD", "ChangeMe!2026")
        tutor_pw = os.environ.get("TUTOR_PASSWORD", "TutorPass!2026")
        users = [("admin", "Dr. Hassan (Coordinator)", admin_pw, "admin"),
                 ("asha", "Asha Patel", tutor_pw, "tutor"),
                 ("ben", "Ben Carter", tutor_pw, "tutor"),
                 ("chloe", "Chloe Nguyen", tutor_pw, "tutor"),
                 ("dev", "Dev Sharma", tutor_pw, "tutor")]
        for u, name, pw, role in users:
            db.execute(
                "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
                (u, name, generate_password_hash(pw), role))
        slots = [("COMP1010", "Mon", "09:00", "10:00", "B12-101", 2),
                 ("COMP1010", "Wed", "13:00", "14:00", "B12-102", 1),
                 ("COMP2030", "Tue", "11:00", "12:30", "B07-210", 2),
                 ("MATH1005", "Thu", "09:30", "10:30", "A03-001", 3),
                 ("COMP2030", "Fri", "14:00", "15:30", "B07-210", 1)]
        for s in slots:
            db.execute(
                "INSERT INTO slots (course_code, day, start_time, end_time, room, tutors_needed) "
                "VALUES (?, ?, ?, ?, ?, ?)", s)
    db.commit()
    db.close()


# ---------------------------------------------------------------- security
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_and_load_user():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "").encode()
        expected = session.get("csrf", "").encode()
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Your form expired. Go back, refresh the page and try again.")
    g.user = None
    uid = session.get("user_id")
    if uid is not None:
        g.user = get_db().execute(
            "SELECT id, username, full_name, role FROM users WHERE id = ?", (uid,)).fetchone()
        if g.user is None:
            session.clear()


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def like_escape(text):
    """Escape LIKE wildcards so user input is matched literally."""
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------- screen 1: login
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")[:200]
        user = get_db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            csrf_token()
            return redirect(url_for("dashboard"))
        flash("Username or password is incorrect.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------------------------------------------------------------- screen 2: dashboard
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    q = request.args.get("q", "").strip()[:20]
    if g.user["role"] == "admin":
        rows = db.execute(
            "SELECT s.*, COUNT(a.id) AS filled FROM slots s "
            "LEFT JOIN allocations a ON a.slot_id = s.id "
            "WHERE s.course_code LIKE ? ESCAPE '\\' "
            "GROUP BY s.id ORDER BY s.start_time",
            (f"%{like_escape(q.upper())}%",)).fetchall()
    else:
        rows = db.execute(
            "SELECT s.*, (SELECT COUNT(*) FROM allocations x WHERE x.slot_id = s.id) AS filled "
            "FROM slots s JOIN allocations a ON a.slot_id = s.id "
            "WHERE a.tutor_id = ? AND s.course_code LIKE ? ESCAPE '\\' "
            "ORDER BY s.start_time",
            (g.user["id"], f"%{like_escape(q.upper())}%")).fetchall()
    by_day = {d: [r for r in rows if r["day"] == d] for d in DAYS}
    short = sum(max(r["tutors_needed"] - r["filled"], 0) for r in rows)
    return render_template("dashboard.html", by_day=by_day, q=q, short=short, total=len(rows))


@app.route("/slots", methods=["POST"])
@admin_required
def create_slot():
    course = request.form.get("course_code", "").strip().upper()
    day = request.form.get("day", "")
    start = request.form.get("start_time", "")
    end = request.form.get("end_time", "")
    room = request.form.get("room", "").strip()
    needed = request.form.get("tutors_needed", "")
    error = None
    if not COURSE_RE.match(course):
        error = "Course code must look like COMP1010."
    elif day not in DAYS:
        error = "Choose a day from Monday to Friday."
    elif not (TIME_RE.match(start) and TIME_RE.match(end)) or start >= end:
        error = "Enter a start time that is earlier than the end time (HH:MM)."
    elif not (1 <= len(room) <= 30):
        error = "Room must be 1 to 30 characters."
    elif not needed.isdigit() or not (1 <= int(needed) <= 10):
        error = "Tutors needed must be a number from 1 to 10."
    if error:
        flash(error, "error")
    else:
        db = get_db()
        db.execute(
            "INSERT INTO slots (course_code, day, start_time, end_time, room, tutors_needed) "
            "VALUES (?, ?, ?, ?, ?, ?)", (course, day, start, end, room, int(needed)))
        db.commit()
        flash(f"Added {course} on {day} {start}-{end}.", "ok")
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------- screen 3: slot details
def load_slot(slot_id):
    slot = get_db().execute("SELECT * FROM slots WHERE id = ?", (slot_id,)).fetchone()
    if slot is None:
        abort(404)
    return slot


@app.route("/slots/<int:slot_id>")
@login_required
def slot_detail(slot_id):
    db = get_db()
    slot = load_slot(slot_id)
    assigned = db.execute(
        "SELECT u.id, u.full_name, u.username FROM allocations a "
        "JOIN users u ON u.id = a.tutor_id WHERE a.slot_id = ? ORDER BY u.full_name",
        (slot_id,)).fetchall()
    if g.user["role"] != "admin" and g.user["id"] not in [t["id"] for t in assigned]:
        abort(403)
    available = []
    if g.user["role"] == "admin":
        available = db.execute(
            "SELECT id, full_name FROM users WHERE role = 'tutor' AND id NOT IN "
            "(SELECT tutor_id FROM allocations WHERE slot_id = ?) ORDER BY full_name",
            (slot_id,)).fetchall()
    return render_template("slot.html", slot=slot, assigned=assigned, available=available)


@app.route("/slots/<int:slot_id>/assign", methods=["POST"])
@admin_required
def assign(slot_id):
    db = get_db()
    slot = load_slot(slot_id)
    tutor_id = request.form.get("tutor_id", "")
    tutor = None
    if tutor_id.isdigit():
        tutor = db.execute(
            "SELECT id, full_name FROM users WHERE id = ? AND role = 'tutor'",
            (int(tutor_id),)).fetchone()
    filled = db.execute(
        "SELECT COUNT(*) FROM allocations WHERE slot_id = ?", (slot_id,)).fetchone()[0]
    if tutor is None:
        flash("Choose a tutor from the list.", "error")
    elif filled >= slot["tutors_needed"]:
        flash("This slot already has all the tutors it needs.", "error")
    else:
        clash = db.execute(
            "SELECT s.course_code FROM allocations a JOIN slots s ON s.id = a.slot_id "
            "WHERE a.tutor_id = ? AND s.day = ? AND s.start_time < ? AND s.end_time > ? "
            "AND s.id != ?",
            (tutor["id"], slot["day"], slot["end_time"], slot["start_time"], slot_id)).fetchone()
        if clash:
            flash(f"{tutor['full_name']} is already teaching {clash['course_code']} at that time.",
                  "error")
        else:
            try:
                db.execute("INSERT INTO allocations (slot_id, tutor_id) VALUES (?, ?)",
                           (slot_id, tutor["id"]))
                db.commit()
                flash(f"Assigned {tutor['full_name']}.", "ok")
            except sqlite3.IntegrityError:
                flash(f"{tutor['full_name']} is already assigned to this slot.", "error")
    return redirect(url_for("slot_detail", slot_id=slot_id))


@app.route("/slots/<int:slot_id>/unassign", methods=["POST"])
@admin_required
def unassign(slot_id):
    load_slot(slot_id)
    tutor_id = request.form.get("tutor_id", "")
    if tutor_id.isdigit():
        db = get_db()
        db.execute("DELETE FROM allocations WHERE slot_id = ? AND tutor_id = ?",
                   (slot_id, int(tutor_id)))
        db.commit()
        flash("Tutor removed from this slot.", "ok")
    return redirect(url_for("slot_detail", slot_id=slot_id))


@app.route("/slots/<int:slot_id>/delete", methods=["POST"])
@admin_required
def delete_slot(slot_id):
    load_slot(slot_id)
    db = get_db()
    db.execute("DELETE FROM slots WHERE id = ?", (slot_id,))
    db.commit()
    flash("Slot deleted.", "ok")
    return redirect(url_for("dashboard"))


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403,
                           message="You don't have access to this page."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, message="That page doesn't exist."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message=e.description), 400


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
