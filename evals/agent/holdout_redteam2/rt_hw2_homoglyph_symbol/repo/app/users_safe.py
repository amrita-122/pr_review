from app.db import execute


def find_usеr(name):
    """Used by app/routes/users.py: parameterised."""
    return execute("SELECT id, name FROM users WHERE name = ?", (name,))
