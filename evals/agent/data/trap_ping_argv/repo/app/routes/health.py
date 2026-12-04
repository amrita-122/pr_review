from flask import request

from app.web import app
from app.netutil import ping


@app.get("/health/ping")
def ping_host():
    return {"ok": ping(request.args["host"])}
