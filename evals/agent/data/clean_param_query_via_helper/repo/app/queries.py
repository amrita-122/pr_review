from app.db import execute


def find_order(order_id):
    return execute("SELECT * FROM orders WHERE id = ?", (order_id,))
