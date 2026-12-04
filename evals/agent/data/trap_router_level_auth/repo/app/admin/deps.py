from fastapi import APIRouter, Depends

from app.auth import require_admin

# Every route on this router requires an administrator.
admin_router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])
