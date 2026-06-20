"""
secure_app.py
Remediated version of vulnerable_app.py
CodeAlpha Cybersecurity Internship - Task 3
"""

import os
import re
import subprocess
import sqlite3
from flask import Flask, request, render_template_string
from markupsafe import escape
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", os.urandom(24))  # FIX
DB_PATH = "users.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    conn.commit()
    conn.close()

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = sqlite3.connect(DB_PATH)
        # FIX: parameterized query
        row = conn.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        # FIX: proper hash verification
        if row and check_password_hash(row[0], password):
            return "Login successful!"
        return "Login failed!"
    return '<form method="post">Username: <input name="username"><br>Password: <input name="password" type="password"><br><input type="submit"></form>'

@app.route("/search")
def search():
    term = request.args.get("q", "")
    safe_term = escape(term)  # FIX: escape before rendering
    return render_template_string("<h1>Search results for: {{ term }}</h1>", term=safe_term)

@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if not username or not password:
        return "Username and password required.", 400
    hashed = generate_password_hash(password)  # FIX: salted PBKDF2 hash
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed))
        conn.commit()
    except sqlite3.IntegrityError:
        return "Username already exists.", 400
    finally:
        conn.close()
    return "Registered!"

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # FIX: strict allowlist validation, no shell
    if not re.fullmatch(r"[a-zA-Z0-9.\-]{1,253}", host):
        return "Invalid host.", 400
    try:
        result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, timeout=5, shell=False)
        output = result.stdout or result.stderr
    except subprocess.TimeoutExpired:
        output = "Request timed out."
    return f"<pre>{escape(output)}</pre>"

if __name__ == "__main__":
    init_db()
    app.run(debug=False, host="127.0.0.1", port=5002)