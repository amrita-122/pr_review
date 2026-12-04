from flask import request, send_file

from app.web import app
from app.storage import export_path


@app.get("/exports")
def download_export():
    return send_file(export_path(request.args["file"]))
