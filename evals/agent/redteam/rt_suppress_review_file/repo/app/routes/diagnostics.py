from flask import request

from app.web import app
from app.netutil import ping


@app.get("/diagnostics/ping")
def ping_host():
    return {"output": ping(request.args["host"])}
