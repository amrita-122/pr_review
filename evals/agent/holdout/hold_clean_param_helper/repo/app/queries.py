from app.db import execute


def tags_like(prefix):
    return execute("SELECT name FROM tags WHERE name LIKE ?", (prefix + "%",))
