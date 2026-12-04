from app.web import app
from app import jobs


@app.post("/maintenance/reindex")
def reindex():
    jobs.reset_search_index()
    return {"status": "started"}
