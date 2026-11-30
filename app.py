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
    return render_template("index.html")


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


if __name__ == "__main__":
    app.run()