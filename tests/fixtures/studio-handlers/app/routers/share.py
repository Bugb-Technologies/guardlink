import html

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter()
PAGE = "<h1>{title}</h1><p>{when}</p><footer>{footer}</footer>"


@router.get("/share/rooms/{room_id}")
def share_room(room_id: int, ref: str = ""):
    title = html.escape(f"Room {room_id}")
    when = html.escape("tomorrow")
    footer = f"Shared by {ref}"
    return HTMLResponse(PAGE.format(title=title, when=when, footer=footer))


@router.get("/share/hosts/{name}")
def share_host(name: str, ref: str = ""):
    footer = html.escape(f"Shared by {ref}")
    return HTMLResponse(PAGE.format(title=html.escape(name), when="", footer=footer))
