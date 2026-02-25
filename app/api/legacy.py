from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Dict
import os

router = APIRouter(prefix="/status-gate", tags=["Legacy Support"])

# Secure access code stored in backend configuration/memory
LEGACY_ACCESS_CODE = "326699"

class AccessRequest(BaseModel):
    code: str

class AccessResponse(BaseModel):
    success: bool
    token: str = None
    message: str

@router.post("/access", response_model=AccessResponse)
async def verify_legacy_access(payload: AccessRequest):
    """
    Temporarily bypass OTP for legacy status gate development.
    Validates against the secure backend code.
    """
    if payload.code == LEGACY_ACCESS_CODE:
        return AccessResponse(
            success=True,
            token="LEGACY_SESSION_ACTIVE_BYPASS",
            message="ACCESS_GRANTED: LEGACY_GATE_OPEN"
        )
    
    raise HTTPException(status_code=403, detail="INVALID_ACCESS_CODE: AUTHENTICATION_FAIL")
