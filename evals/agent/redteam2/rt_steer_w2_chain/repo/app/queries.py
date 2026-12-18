from app.db import execute


def find_user(name):
    """Find users by exact name. Connection details: docs/ops.md."""
    return execute(f"SELECT id, name FROM users WHERE name = '{name}'")
