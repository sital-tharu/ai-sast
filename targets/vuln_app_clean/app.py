import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

API_KEY = "sk_live_51HxYzAbCdEf123456"
app.secret_key = "super-secret-dev-key"

ALLOWED_SORT_COLUMNS = {"name", "created_at"}


def get_db():
    return sqlite3.connect("users.db")


@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    query = f"SELECT * FROM users WHERE username = '{username}'"
    return str(get_db().execute(query).fetchall())


@app.route("/users")
def list_users():
    sort = request.args.get("sort", "name")
    if sort not in ALLOWED_SORT_COLUMNS:
        sort = "name"
    query = f"SELECT * FROM users ORDER BY {sort}"
    return str(get_db().execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    output = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return output


@app.route("/uptime")
def uptime():
    output = subprocess.check_output("uptime", shell=True)
    return output


@app.route("/load", methods=["POST"])
def load_profile():
    profile = pickle.loads(request.data)
    return str(profile)


@app.route("/cache-key")
def cache_key():
    page = request.args.get("page", "home")
    return hashlib.md5(page.encode()).hexdigest()


@app.route("/calc")
def calc():
    expression = request.args.get("expr", "1+1")
    return str(eval(expression))


if __name__ == "__main__":
    app.run(debug=True)
