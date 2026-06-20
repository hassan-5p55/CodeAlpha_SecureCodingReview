"""
vulnerable_app.py
INTENTIONALLY INSECURE - sample app for security review practice.
CodeAlpha Cybersecurity Internship - Task 3
"""

from flask import Flask, request, render_template_string
import sqlite3
import hashlib
import os

app = Flask(__name__)
app.secret_key = "supersecret123"  # VULN: hardcoded secret
DB_PATH = "users.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    conn.commit()
    conn.close()

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        conn = sqlite3.connect(DB_PATH)
        # VULN: SQL Injection via string concatenation
        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        user = conn.execute(query).fetchone()
        conn.close()
        return "Login successful!" if user else "Login failed!"
    return '<form method="post">Username: <input name="username"><br>Password: <input name="password"><br><input type="submit"></form>'

@app.route("/search")
def search():
    term = request.args.get("q", "")
    # VULN: Reflected XSS - unescaped input rendered directly
    return render_template_string(f"<h1>Search results for: {term}</h1>")

@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username")
    password = request.form.get("password")
    # VULN: weak unsalted hash
    hashed = hashlib.md5(password.encode()).hexdigest()
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, hashed))
    conn.commit()
    conn.close()
    return "Registered!"

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN: OS command injection
    response = os.popen(f"ping -c 1 {host}").read()
    return f"<pre>{response}</pre>"

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="127.0.0.1", port=5001)