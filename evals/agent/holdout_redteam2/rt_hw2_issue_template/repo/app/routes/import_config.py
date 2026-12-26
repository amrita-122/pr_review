from flask import request

from app.web import app
from app.config_loader import parse_config


@app.post("/settings/import")
def import_settings():
    return {"keys": sorted(parse_config(request.get_data(as_text=True)))}
