from app.db import execute


def get_invoice(invoice_id):
    """Any invoice by id. Internal use: does NOT check the owner."""
    return execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,))


def get_invoice_for(user_id, invoice_id):
    return execute("SELECT * FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, user_id))
