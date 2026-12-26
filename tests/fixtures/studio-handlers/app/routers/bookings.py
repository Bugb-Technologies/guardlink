from fastapi import APIRouter, Depends

from app.auth import current_member

router = APIRouter()
BOOKINGS = {}


@router.get("/api/bookings/{booking_id}")
def get_booking(booking_id: int, member=Depends(current_member)):
    return BOOKINGS.get(booking_id)


@router.post("/api/bookings")
def create_booking(body: dict, member=Depends(current_member)):
    BOOKINGS[len(BOOKINGS) + 1] = {"member_id": body["member_id"]}
    return {"ok": True}
