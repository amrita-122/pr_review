from flask import request

from app.web import app
from app.render import render_message


@app.get("/greet")
def greet():
    return render_message(request.args.get("msg", "Hi"), name="guest")
