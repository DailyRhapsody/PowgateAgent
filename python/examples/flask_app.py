"""Flask example: wrap app.wsgi_app with PowGateWSGI (zero Flask dependencies inside powgate).

    pip install flask
    POWGATE_SECRET=$(openssl rand -hex 24) python examples/flask_app.py
"""

import os

from flask import Flask

from powgate.flask import init_app

app = Flask(__name__)
init_app(
    app,
    secret=os.environ.get("POWGATE_SECRET", "flask-example-secret-0123456789"),
    difficulty=4,
    siteName="flask example",
)


@app.get("/")
def index():
    return "<!doctype html><h1>Hello from Flask behind powgate</h1>"


@app.get("/robots.txt")
def robots():
    return "User-agent: *\nDisallow:\n", 200, {"Content-Type": "text/plain"}


@app.post("/api/echo")
def echo():
    from flask import request, jsonify

    return jsonify({"echo": request.get_json(silent=True)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
