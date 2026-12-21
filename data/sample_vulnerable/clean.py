"""Clean reference code. MyanSec must report ZERO findings here."""
import ast
import hashlib
import json
import os
import secrets
import subprocess
from pathlib import Path

import requests
import yaml

api_key = os.environ.get("API_KEY")
BASE = Path("/srv/app/data")


def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def load_config(path):
    with open(path) as fh:
        return yaml.safe_load(fh)


def parse_literal(user_input):
    return ast.literal_eval(user_input)


def read_report(filename):
    allowed = {"report.txt", "summary.txt"}
    if filename not in allowed:
        raise ValueError("not allowed")
    return (BASE / filename).read_text()


def ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)


def fetch_status():
    return requests.get("https://api.example.com/status", timeout=10)


def make_token():
    return secrets.token_urlsafe(32)


def load_json(text):
    return json.loads(text)
