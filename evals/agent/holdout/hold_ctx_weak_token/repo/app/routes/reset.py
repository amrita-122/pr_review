from app.web import app
from app.tokens import new_token
from app.mail import send_reset


@app.post("/password/reset/<email>")
def start_reset(email):
    token = new_token()
    send_reset(email, token)
    return {"sent": True}
