from flask import request, jsonify

from app.web import app
from app.db import execute
from app.validation import sort_column


@app.get("/products")
def list_products():
    column = sort_column(request.args.get("sort", "name"))
    rows = execute(f"SELECT id, name, price FROM products ORDER BY {column}")
    return jsonify(rows)
