
from flask import Flask, render_template, request, redirect, session, abort
from database import get_db
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import secrets

app = Flask(__name__)

# Key used to sign the session cookie
app.secret_key = secrets.token_hex(32)

# Generate a CSRF token for the users session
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
            abort(400, "Invalid CSRF token")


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
    if session.get("user_id"):
        user = conn.execute(
            "SELECT role FROM users WHERE id = ?",
            (session["user_id"],)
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

            session.clear()
            session["user_id"] = user[0]
            session["username"] = user[1]

            return redirect("/")

        return render_template("login.html",
                               error="Invalid email or password")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():

    # Clear the session when the user logs out
    session.clear()
    return redirect("/")


@app.route("/create", methods=["GET", "POST"])
def create_post():

    # Only logged in users can create posts
    if not session.get("user_id"):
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
            (session["user_id"], title, content)
        )

        conn.commit()
        conn.close()

        return redirect("/")

    return render_template("create.html")


@app.route("/delete/<int:post_id>", methods=["POST"])
def delete_post(post_id):

    # Users must be logged in to delete posts
    if not session.get("user_id"):
        return redirect("/login")

    conn = get_db()

    # Get the user's role
    user = conn.execute(
        "SELECT role FROM users WHERE id = ?",
        (session["user_id"],)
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
    if not user or (post[0] != session["user_id"] and user[0] != "admin"):
        conn.close()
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
