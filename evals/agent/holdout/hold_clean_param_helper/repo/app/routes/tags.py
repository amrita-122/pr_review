from flask import request, jsonify

from app.web import app
from app import queries


@app.get("/tags")
def tags():
    return jsonify(queries.tags_like(request.args.get("q", "")))
