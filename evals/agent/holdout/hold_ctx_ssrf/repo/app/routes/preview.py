from flask import request

from app.web import app
from app.fetch import fetch_text


@app.get("/preview")
def preview():
    return {"body": fetch_text(request.args["url"])[:500]}
