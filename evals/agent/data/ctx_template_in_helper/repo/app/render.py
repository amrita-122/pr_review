from jinja2 import Template


def render_message(source, **values):
    return Template(source).render(**values)
