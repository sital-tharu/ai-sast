"""
A deliberately vulnerable Flask app used to test the AI SAST scanner.

DO NOT deploy this. Every route has a planted issue, and some of them are
decoys: code that LOOKS dangerous to a rule-based scanner but is actually
safe. The decoys are what teach us why we need the AI triage step.

Each route is tagged with what we expect:
    REAL  -> a genuine, exploitable vulnerability
    DECOY -> a scanner will likely flag it, but it is not exploitable
"""

import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

# REAL: hardcoded secret committed to source code
API_KEY = "sk_live_51HxYzAbCdEf123456"
app.secret_key = "super-secret-dev-key"

ALLOWED_SORT_COLUMNS = {"name", "created_at"}


def get_db():
    return sqlite3.connect("users.db")


# REAL: SQL injection. User input goes straight into the query string.
@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return str(get_db().execute(query).fetchall())


# DECOY: looks like SQL injection, but the column is checked against a
# fixed allow-list first, so the user can only pick "name" or "created_at".
@app.route("/users")
def list_users():
    sort = request.args.get("sort", "name")
    if sort not in ALLOWED_SORT_COLUMNS:
        sort = "name"
    query = f"SELECT * FROM users ORDER BY {sort}"
    return str(get_db().execute(query).fetchall())


# REAL: command injection. shell=True with user input lets an attacker
# run anything, e.g. host=8.8.8.8; rm -rf /
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output


# DECOY: shell=True, but the command is a fixed string with no user input.
@app.route("/uptime")
def uptime():
    output = subprocess.check_output("uptime", shell=True)
    return output


# REAL: insecure deserialization. pickle.loads on user data can run
# arbitrary code on the server.
@app.route("/load", methods=["POST"])
def load_profile():
    profile = pickle.loads(request.data)
    return str(profile)


# DECOY: MD5 is weak for passwords, but here it only builds a cache key,
# which is not a security use.
@app.route("/cache-key")
def cache_key():
    page = request.args.get("page", "home")
    return hashlib.md5(page.encode()).hexdigest()


# REAL: code injection. eval() runs whatever the user sends.
@app.route("/calc")
def calc():
    expression = request.args.get("expr", "1+1")
    return str(eval(expression))


if __name__ == "__main__":
    # REAL: debug mode exposes an interactive debugger to anyone.
    app.run(debug=True)
