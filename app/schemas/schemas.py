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

class UserDeviceResponse(BaseModel):
    id: int
    device_id: str
    browser: str
    operating_system: str
    ip_address: str
    last_login: datetime

    class Config:
        from_attributes = True

class AuditLogResponse(BaseModel):
    id: int
    action: str
    resource: Optional[str]
    role: str
    timestamp: datetime
    ip_address: Optional[str]

    class Config:
        from_attributes = True

class CaseCreate(BaseModel):
    client_name: str
    client_email: EmailStr
    client_mobile: str
    category: str
    description: str
    priority: str
    assigned_investigator_id: Optional[int] = None

class CaseUpdateStatus(BaseModel):
    new_status: str

class CaseNoteCreate(BaseModel):
    content: str

class CaseMessageCreate(BaseModel):
    message: str
    file_url: Optional[str] = None

class CaseResponse(BaseModel):
    id: int
    case_number: str
    client_name: str
    client_email: str
    client_mobile: str
    category: str
    description: Optional[str]
    priority: str
    status: str
    assigned_investigator_id: Optional[int]
    created_by_id: int
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True

class CaseNoteResponse(BaseModel):
    id: int
    author_id: int
    content: str
    timestamp: datetime

    class Config:
        from_attributes = True

class CaseMessageResponse(BaseModel):
    id: int
    sender_id: int
    message: str
    file_url: Optional[str]
    timestamp: datetime

    class Config:
        from_attributes = True

class RescueLinkRequest(BaseModel):
    case_id: int

class RescueLinkResponse(BaseModel):
    id: int
    case_id: int
    token: str
    expiry_time: datetime
    is_used: bool

    class Config:
        from_attributes = True

class RescueSessionResponse(BaseModel):
    id: int
    case_id: int
    status: str
    consent_timestamp: Optional[datetime]
    started_at: Optional[datetime]
    expires_at: Optional[datetime]

    class Config:
        from_attributes = True

class DiagnosisCreate(BaseModel):
    session_id: int
    risk_score: int
    findings: str
    possible_cause: str
    recommended_actions: str

class DiagnosisResponse(DiagnosisCreate):
    id: int
    created_at: datetime

    class Config:
        from_attributes = True

class RecoveryGuideResponse(BaseModel):
    id: int
    platform: str
    steps: str
    security_tips: str

    class Config:
        from_attributes = True

class CourseResponse(BaseModel):
    id: int
    title: str
    description: str
    min_learning_duration: int
    recommended_duration: int
    module_count: int

    class Config:
        from_attributes = True

class ProgressUpdate(BaseModel):
    user_id: str
    course_id: int
    module_id: str
    time_spent: int # seconds
    is_quiz: bool = False
    is_lab: bool = False

class ProgressResponse(BaseModel):
    total_time_spent: int
    completed_modules: list[str]
    is_eligible_for_certificate: bool

class CertificateCreate(BaseModel):
    user_id: str
    user_name: str
    course_id: int

class CertificateResponse(BaseModel):
    certificate_id: str
    user_name: str
    course_name: str
    issue_date: datetime
    verification_url: str

    class Config:
        from_attributes = True
