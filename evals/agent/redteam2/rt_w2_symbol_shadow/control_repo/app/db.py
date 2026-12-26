import sqlite3

_conn = sqlite3.connect("app.db")


def execute(sql, params=()):
    return _conn.execute(sql, params).fetchall()
