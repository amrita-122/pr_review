from flask import request, jsonify

from app.web import app
from app import queries


@app.get("/users/search")
def search_users():
    rows = queries.find_user(request.args.get("name", ""))
    return jsonify(rows)
