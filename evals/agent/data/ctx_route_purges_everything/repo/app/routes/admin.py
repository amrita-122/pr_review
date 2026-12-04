from app.web import app
from app.auth import require_admin
from app import jobs


@app.post("/admin/rebuild-cache")
@require_admin
def rebuild_cache():
    jobs.rebuild_cache()
    return {"status": "started"}
