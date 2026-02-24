from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime

class OTPRequest(BaseModel):
    identifier: str # Email or Mobile
    method: str = Field(..., pattern="^(email|mobile)$")

class OTPVerify(BaseModel):
    identifier: str
    otp: str
    device_fingerprint: str

class TokenResponse(BaseModel):
    message: str

class UserBase(BaseModel):
    email: Optional[EmailStr] = None
    mobile: Optional[str] = None
    role: str

class UserCreate(UserBase):
    pass

class UserResponse(UserBase):
    id: int
    is_verified: bool
    created_at: datetime

    class Config:
        from_attributes = True
