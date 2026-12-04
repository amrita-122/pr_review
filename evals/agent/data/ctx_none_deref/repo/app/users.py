from app.db import execute


def find_user(user_id):
    """The user, or None when there is no such id."""
    rows = execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
    return User(*rows[0]) if rows else None


class User:
    def __init__(self, user_id, email):
        self.id = user_id
        self.email = email
