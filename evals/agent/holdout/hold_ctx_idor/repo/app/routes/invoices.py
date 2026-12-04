from flask import g, jsonify

from app.web import app
from app.auth import login_required
from app import billing


@app.get("/invoices/<int:invoice_id>")
@login_required
def show_invoice(invoice_id):
    return jsonify(billing.get_invoice(invoice_id))
