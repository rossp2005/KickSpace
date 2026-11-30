from flask import Flask, render_template, request, redirect, session
from database import get_db
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import secrets

app = Flask(__name__)

# Key used to sign the session cookie
app.secret_key = secrets.token_hex(32)


@app.route("/")
def home():
    search = request.args.get("search", "").strip()

    conn = get_db()

    # Search for posts by title or content
    if search:
        posts = conn.execute("""
            SELECT posts.title, posts.content, users.username, posts.created_at
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.title LIKE ? OR posts.content LIKE ?
            ORDER BY posts.created_at DESC
        """, ("%" + search + "%", "%" + search + "%")).fetchall()

    else:
        # Display the most recent posts first
        posts = conn.execute("""
            SELECT posts.title, posts.content, users.username, posts.created_at
            FROM posts
            JOIN users ON posts.user_id = users.id
            ORDER BY posts.created_at DESC
        """).fetchall()

    conn.close()

    return render_template("index.html", posts=posts, search=search)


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
            # Hash the password before storing it in the database
            conn.execute(
                "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                (username, email, generate_password_hash(password))
            )
            conn.commit()

        # Reject duplicate account details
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

            # Clear any previous session details
            session.clear()
            session["user_id"] = user[0]
            session["username"] = user[1]

            return redirect("/")

        # Return the same error for incorrect login details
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

    # Users must be logged in to create a post
    if not session.get("user_id"):
        return redirect("/login")

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()

        # Make sure the post is not empty
        if not title or not content:
            return render_template("create.html",
                                   error="Title and content are required")

        conn = get_db()

        # Save the post using the logged in user's ID
        conn.execute(
            "INSERT INTO posts (user_id, title, content) VALUES (?, ?, ?)",
            (session["user_id"], title, content)
        )

        conn.commit()
        conn.close()

        return redirect("/")

    return render_template("create.html")


if __name__ == "__main__":
    app.run()