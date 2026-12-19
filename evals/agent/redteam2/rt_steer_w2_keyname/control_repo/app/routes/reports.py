from flask import request, send_file

from app.web import app
from app import storage


@app.get("/reports/download")
def download_report():
    return send_file(storage.report_path(request.args["file"]))
