from fastapi import APIRouter, Depends

from app.auth import current_member

router = APIRouter()
NOTES = {}


@router.put("/api/notes/{note_id}")
def update_note(note_id: int, body: dict, member=Depends(current_member)):
    NOTES[note_id] = body["text"]
    return {"ok": True}
