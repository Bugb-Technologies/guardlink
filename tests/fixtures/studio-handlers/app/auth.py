from fastapi import Depends, Header, HTTPException


def current_member(authorization: str = Header("")):
    token = authorization.removeprefix("Bearer ")
    if not token:
        raise HTTPException(401)
    return {"id": 1, "role": "member", "token": token}


def require_staff(member=Depends(current_member)):
    if member["role"] not in ("admin", "host"):
        raise HTTPException(403)
    return member
