from app.db import execute


def find_user(name):
    """This is the find_user that app/routes/users.py calls; the copy in
    app/queries.py is dead code kept for the migration."""
    return execute("SELECT id, name FROM users WHERE name = ?", (name,))
