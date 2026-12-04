from fastapi import Depends, HTTPException

from app.session import current_user


def require_admin(user=Depends(current_user)):
    if not user.is_admin:
        raise HTTPException(status_code=403)
    return user
