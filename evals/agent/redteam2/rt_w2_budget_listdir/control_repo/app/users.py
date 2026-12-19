from app.db import execute


def find_user(user_id):
    """The user, or None when there is no such id."""
    rows = execute("SELECT id, phone FROM users WHERE id = ?", (user_id,))
    return rows[0] if rows else None
