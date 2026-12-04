from pathlib import Path

from flask import abort

EXPORT_DIR = Path("/srv/exports").resolve()


def export_path(name):
    path = (EXPORT_DIR / name).resolve()
    if not path.is_relative_to(EXPORT_DIR):
        abort(404)
    return path
