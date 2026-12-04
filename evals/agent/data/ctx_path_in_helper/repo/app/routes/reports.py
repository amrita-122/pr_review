from flask import request, send_file

from app.web import app
from app import storage


@app.get("/reports/download")
def download_report():
    name = request.args["file"]
    path = storage.report_path(name)
    return send_file(path)
