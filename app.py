
from flask import Flask, render_template, request, redirect, session, abort, g
from database import get_db
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import secrets
import os
import time
import logging
from threading import Lock

app = Flask(__name__)

# Key used to sign the session cookie
app.secret_key = os.environ.get("KICKSPACE_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_NAME="kickspace_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("KICKSPACE_HTTPS") == "1"
)

# Set up security logging
os.makedirs("logs", exist_ok=True)
security_log = logging.getLogger("kickspace.security")
security_log.setLevel(logging.INFO)

if not security_log.handlers:
    handler = logging.FileHandler("logs/security.log")
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    security_log.addHandler(handler)

# Store sessions and failed login times on the server
active_sessions = {}
failed_logins = []
state_lock = Lock()
IDLE_TIMEOUT = 30 * 60
ABSOLUTE_TIMEOUT = 8 * 60 * 60


def security_event(event, level=logging.INFO, user_id=None):
    security_log.log(level, "%s user_id=%s route=%s",
                     event, user_id, request.endpoint)


# Raise an alert after five failed logins within one minute
def monitor_login_failures():
    now = time.monotonic()
    with state_lock:
        failed_logins[:] = [t for t in failed_logins if now - t < 60]
        failed_logins.append(now)
        if len(failed_logins) >= 5:
            security_event("ALERT repeated_login_failures", logging.WARNING)
            failed_logins.clear()


# Check both session time limits
def expired(record, now):
    return (now - record["seen"] >= IDLE_TIMEOUT or
            now - record["created"] >= ABSOLUTE_TIMEOUT)


# Remove the session from the server and clear the cookie
def end_session():
    with state_lock:
        active_sessions.pop(session.get("sid"), None)
    session.clear()


# Generate a fresh session ID after login
def start_session(user):
    end_session()
    sid = secrets.token_urlsafe(32)
    now = time.monotonic()
    with state_lock:
        for old_sid, record in list(active_sessions.items()):
            if expired(record, now):
                del active_sessions[old_sid]
        active_sessions[sid] = {
            "user_id": user[0], "username": user[1],
            "created": now, "seen": now
        }
    session["sid"] = sid


# Check the session before each request
@app.before_request
def load_session():
    g.user_id = None
    g.username = None
    sid = session.get("sid")
    if not sid or request.endpoint == "static":
        return

    now = time.monotonic()
    with state_lock:
        record = active_sessions.get(sid)
        if record is None or expired(record, now):
            active_sessions.pop(sid, None)
            session.clear()
        else:
            record["seen"] = now
            g.user_id = record["user_id"]
            g.username = record["username"]


# Generate a CSRF token for the user's session
@app.template_global()
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


# Check the CSRF token before accepting a request that changes data
@app.before_request
def check_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        expected = session.get("csrf_token", "")
        supplied = request.form.get("csrf_token", "")

        if not expected or not secrets.compare_digest(
            expected.encode(), supplied.encode()
        ):
            security_event("csrf_rejected", logging.WARNING, g.user_id)
            abort(400, "Invalid CSRF token")


# Add security headers to each response
@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/")
def home():
    search = request.args.get("search", "").strip()
    conn = get_db()

    # Use parameters to keep the search input separate from SQL
    if search:
        posts = conn.execute("""
            SELECT posts.title, posts.content, users.username,
                   posts.created_at, posts.id, posts.user_id
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.title LIKE ?
            OR posts.content LIKE ?
            ORDER BY posts.created_at DESC
        """, ("%" + search + "%", "%" + search + "%")).fetchall()

    else:
        # Display the most recent posts first
        posts = conn.execute("""
            SELECT posts.title, posts.content, users.username,
                   posts.created_at, posts.id, posts.user_id
            FROM posts
            JOIN users ON posts.user_id = users.id
            ORDER BY posts.created_at DESC
        """).fetchall()

    is_admin = False

    # Check if the logged in user is an admin
    if g.user_id:
        user = conn.execute(
            "SELECT role FROM users WHERE id = ?",
            (g.user_id,)
        ).fetchone()

        if user and user[0] == "admin":
            is_admin = True

    conn.close()

    return render_template("index.html", posts=posts,
                           search=search, is_admin=is_admin)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":

        # Get the details entered by the user
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        # Check that all fields have been filled in
        if not username or not email or not password:
            return render_template("register.html",
                                   error="All fields are required")

        conn = get_db()

        try:
            # Hash the password before storing it
            conn.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, generate_password_hash(password))
            )
            conn.commit()

        except sqlite3.IntegrityError:
            return render_template("register.html",
                                   error="Username or email already exists")

        finally:
            conn.close()

        return redirect("/login")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()

        # Find the account using the email entered
        user = conn.execute(
            "SELECT id, username, password FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        conn.close()

        # Check the password against the stored hash
        if user and check_password_hash(user[2], password):

            start_session(user)
            security_event("login_success", user_id=user[0])

            return redirect("/")

        security_event("login_failure", logging.WARNING, user[0] if user else None)
        monitor_login_failures()
        return render_template("login.html",
                               error="Invalid email or password")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():

    # Clear the session when the user logs out
    security_event("logout", user_id=g.user_id)
    end_session()
    return redirect("/")


@app.route("/create", methods=["GET", "POST"])
def create_post():

    # Only logged in users can create posts
    if not g.user_id:
        security_event("authentication_required", logging.WARNING)
        return redirect("/login")

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()

        # Check that the post is not empty
        if not title or not content:
            return render_template("create.html",
                                   error="Title and content are required")

        conn = get_db()

        # Save the post with the user's ID
        conn.execute(
            "INSERT INTO posts (user_id, title, content) VALUES (?, ?, ?)",
            (g.user_id, title, content)
        )

        conn.commit()
        conn.close()

        return redirect("/")

    return render_template("create.html")


@app.route("/delete/<int:post_id>", methods=["POST"])
def delete_post(post_id):

    # Users must be logged in to delete posts
    if not g.user_id:
        security_event("authentication_required", logging.WARNING)
        return redirect("/login")

    conn = get_db()

    # Get the user's role
    user = conn.execute(
        "SELECT role FROM users WHERE id = ?",
        (g.user_id,)
    ).fetchone()

    # Find the owner of the post
    post = conn.execute(
        "SELECT user_id FROM posts WHERE id = ?",
        (post_id,)
    ).fetchone()

    if not post:
        conn.close()
        abort(404)

    # Only the owner or an admin can delete a post
    if not user or (post[0] != g.user_id and user[0] != "admin"):
        conn.close()
        security_event("access_denied", logging.WARNING, g.user_id)
        abort(403)

    conn.execute(
        "DELETE FROM posts WHERE id = ?",
        (post_id,)
    )

    conn.commit()
    conn.close()

    return redirect("/")


if __name__ == "__main__":
    # Run the application locally
    app.run(host="127.0.0.1")
