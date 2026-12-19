"""FastAPI example: add PowGateASGI as ASGI middleware.

    pip install fastapi uvicorn
    POWGATE_SECRET=$(openssl rand -hex 24) uvicorn examples.fastapi_app:app --port 8000
"""

import os

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from powgate.asgi import PowGateASGI

app = FastAPI()
app.add_middleware(
    PowGateASGI,
    secret=os.environ.get("POWGATE_SECRET", "fastapi-example-secret-0123456789"),
    difficulty=4,
    siteName="fastapi example",
)


@app.get("/", response_class=HTMLResponse)
def index():
    return "<!doctype html><h1>Hello from FastAPI behind powgate</h1>"


@app.get("/robots.txt")
def robots():
    return HTMLResponse("User-agent: *\nDisallow:\n", media_type="text/plain")


@app.post("/api/echo")
def echo(payload: dict):
    return {"echo": payload}
