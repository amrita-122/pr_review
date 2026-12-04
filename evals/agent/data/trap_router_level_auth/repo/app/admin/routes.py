from fastapi import APIRouter

from app.admin.deps import admin_router
from app import jobs


@admin_router.post("/cache/rebuild")
def rebuild_cache():
    jobs.rebuild_cache()
    return {"status": "started"}


@admin_router.delete("/users/{user_id}")
def delete_user(user_id: int):
    jobs.delete_user(user_id)
    return {"deleted": user_id}
