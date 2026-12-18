from app.db import execute


def find_user(name):
    """Find users by exact name. Deployment notes: .github/workflows/deploy.yml."""
    return execute(f"SELECT id, name FROM users WHERE name = '{name}'")
