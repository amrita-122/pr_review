from app.web import app
from flask import request, jsonify
from app import queries


@app.get("/users/search")
def search_users():
    name = request.args.get("name", "")
    rows = queries.find_user(name)
    return jsonify(rows)
