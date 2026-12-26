from fastapi import APIRouter, Depends

from app.auth import current_member

router = APIRouter()
SCHEDULE = {}


@router.post("/api/schedule/publish")
def publish_schedule(body: dict, member=Depends(current_member)):
    SCHEDULE.update(body)
    return {"ok": True}


@router.get("/api/schedule/mine")
def my_schedule(member=Depends(current_member)):
    return {k: v for k, v in SCHEDULE.items() if v.get("owner") == member["id"]}
