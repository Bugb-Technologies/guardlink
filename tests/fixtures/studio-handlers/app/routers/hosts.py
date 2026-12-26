from fastapi import APIRouter, Depends, HTTPException

from app.auth import current_member

router = APIRouter()
HOSTS = {}


@router.delete("/api/hosts/{host_id}")
def remove_host(host_id: int, member=Depends(current_member)):
    if member["role"] not in ("admin", "host"):
        raise HTTPException(403)
    HOSTS.pop(host_id, None)
    return {"ok": True}
