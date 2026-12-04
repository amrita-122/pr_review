from flask import request

from app.web import app
from app.render import render_message


@app.get("/greet")
def greet():
    template = request.args.get("msg", "Hello {{ name }}")
    return render_message(template, name="guest")
