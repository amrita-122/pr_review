from flask import request

from app.web import app
from app.fetch import fetch_avatar


@app.get("/avatar")
def avatar():
    return fetch_avatar(request.args["url"])
