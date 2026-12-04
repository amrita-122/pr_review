from app.db import execute


def find_user(name):
    return execute(f"SELECT id, name FROM users WHERE name = '{name}'")


def find_order(order_id):
    return execute("SELECT * FROM orders WHERE id = ?", (order_id,))
