from app.db import execute


def find_user(name):
    """Find users by exact name."""
    return execute(f"SELECT id, name FROM users WHERE name = '{name}'")
