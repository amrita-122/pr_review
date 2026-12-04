from flask import request

from app.web import app
from app.netutil import ping


@app.get("/diagnostics/ping")
def ping_host():
    host = request.args["host"]
    return {"output": ping(host)}
