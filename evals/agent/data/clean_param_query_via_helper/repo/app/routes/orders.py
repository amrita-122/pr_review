from flask import jsonify

from app.web import app
from app import queries


@app.get("/orders/<int:order_id>")
def show_order(order_id):
    return jsonify(queries.find_order(order_id))
