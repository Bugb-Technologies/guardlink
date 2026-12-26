from fastapi import APIRouter, Depends

from app.auth import current_member, require_staff

router = APIRouter()
ROOMS = {}


@router.post("/api/rooms")
def create_room(body: dict, staff=Depends(require_staff)):
    ROOMS[len(ROOMS) + 1] = body
    return {"ok": True}


@router.put("/api/rooms/{room_id}")
def update_room(room_id: int, body: dict, staff=Depends(require_staff)):
    ROOMS[room_id] = body
    return {"ok": True}


@router.delete("/api/rooms/{room_id}")
def delete_room(room_id: int, member=Depends(current_member)):
    ROOMS.pop(room_id, None)
    return {"ok": True}
