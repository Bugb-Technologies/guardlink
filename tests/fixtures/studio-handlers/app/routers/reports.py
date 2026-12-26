from fastapi import APIRouter, Depends

from app.auth import require_staff

router = APIRouter()


@router.get("/api/reports/rooms")
def room_report(staff=Depends(require_staff)):
    return {"rooms": []}
