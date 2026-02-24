from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import datetime, timedelta
import secrets
from typing import List

from ..db.database import get_db
from ..models.models import User, Case, RescueLink, RescueSession, AuditLog, DiagnosisResult, RecoveryGuide
from ..schemas.schemas import RescueLinkRequest, RescueLinkResponse, RescueSessionResponse, DiagnosisCreate, DiagnosisResponse, RecoveryGuideResponse
from ..core.security import get_current_user, require_roles

router = APIRouter(prefix="/rescue", tags=["Rescue System"])

@router.post("/create-link", response_model=RescueLinkResponse)
async def create_rescue_link(
    payload: RescueLinkRequest,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    # Verify case exists
    case_result = await db.execute(select(Case).where(Case.id == payload.case_id))
    case = case_result.scalar_one_or_none()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    # Generate Secure Token
    token = secrets.token_urlsafe(32)
    expiry = datetime.utcnow() + timedelta(minutes=10) # 10 min expiry

    new_link = RescueLink(
        case_id=payload.case_id,
        token=token,
        created_by_id=user.id,
        expiry_time=expiry
    )
    db.add(new_link)

    # Audit Log
    audit = AuditLog(
        user_id=user.id,
        action="RESCUE_LINK_GENERATED",
        resource=f"CASE: {case.case_number}",
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)

    await db.commit()
    await db.refresh(new_link)
    return new_link

@router.get("/verify-link/{token}")
async def verify_rescue_link(token: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(RescueLink).where(RescueLink.token == token, RescueLink.is_used == False))
    link = result.scalar_one_or_none()

    if not link or link.expiry_time < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Invalid or expired rescue link")

    return {"case_id": link.case_id, "status": "VALID"}

@router.post("/verify-otp-consent")
async def verify_otp_consent(
    case_id: int,
    token: str,
    user_identifier: str, # From OTP verify
    db: AsyncSession = Depends(get_db)
):
    # Mark link as used
    link_result = await db.execute(select(RescueLink).where(RescueLink.token == token))
    link = link_result.scalar_one_or_none()
    if link:
        link.is_used = True

    # Create Rescue Session in PENDING state
    # First check if session exists
    session_result = await db.execute(select(RescueSession).where(RescueSession.case_id == case_id))
    session = session_result.scalar_one_or_none()
    
    if not session:
        # Get client user id
        user_result = await db.execute(select(User).where((User.email == user_identifier) | (User.mobile == user_identifier)))
        client_user = user_result.scalar_one_or_none()

        session = RescueSession(
            case_id=case_id,
            user_id=client_user.id if client_user else None,
            status="PENDING_APPROVAL",
            consent_timestamp=datetime.utcnow()
        )
        db.add(session)

    # Audit
    audit = AuditLog(
        user_id=session.user_id or 0,
        action="RESCUE_CONSENT_GRANTED",
        resource=f"CASE_ID: {case_id}",
        role="user",
        timestamp=datetime.utcnow()
    )
    db.add(audit)
    
    await db.commit()
    return {"message": "Consent verified. Waiting for investigator approval."}

@router.post("/approve-request/{session_id}")
async def approve_rescue_request(
    session_id: int,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(RescueSession).where(RescueSession.id == session_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    session.status = "APPROVED"
    session.investigator_id = user.id

    # Audit
    audit = AuditLog(
        user_id=user.id,
        action="RESCUE_APPROVED",
        resource=f"SESSION: {session_id}",
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)

    await db.commit()
    return {"status": "APPROVED"}

@router.post("/start-session/{session_id}")
async def start_rescue_session(
    session_id: int,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(RescueSession).where(RescueSession.id == session_id))
    session = result.scalar_one_or_none()

    if not session or session.status != "APPROVED":
       raise HTTPException(status_code=400, detail="Cannot start session. Must be approved first.")

    session.status = "ACTIVE"
    session.started_at = datetime.utcnow()
    session.expires_at = datetime.utcnow() + timedelta(minutes=30) # 30 min session

    # Audit
    audit = AuditLog(
        user_id=user.id,
        action="RESCUE_SESSION_STARTED",
        resource=f"SESSION: {session_id}",
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)

    await db.commit()
    return {"status": "ACTIVE", "expires_at": session.expires_at}

@router.get("/active-sessions", response_model=List[RescueSessionResponse])
async def get_active_sessions(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    query = select(RescueSession)
    if user.role == "investigator":
       query = query.where(RescueSession.investigator_id == user.id)
    
    result = await db.execute(query)
    return result.scalars().all()

@router.post("/submit-diagnosis", response_model=DiagnosisResponse)
async def submit_diagnosis(
    payload: DiagnosisCreate,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    new_diagnosis = DiagnosisResult(**payload.dict())
    db.add(new_diagnosis)
    
    # Update Session status to COMPLETED if it was ACTIVE
    session_result = await db.execute(select(RescueSession).where(RescueSession.id == payload.session_id))
    session = session_result.scalar_one_or_none()
    if session:
        session.status = "DIAGNOSIS_COMPLETE"

    # Audit
    audit = AuditLog(
        user_id=user.id,
        action="DIAGNOSIS_SUBMITTED",
        resource=f"SESSION: {payload.session_id}",
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)

    await db.commit()
    await db.refresh(new_diagnosis)
    return new_diagnosis

@router.get("/diagnosis/{session_id}", response_model=DiagnosisResponse)
async def get_diagnosis(session_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DiagnosisResult).where(DiagnosisResult.session_id == session_id))
    diagnosis = result.scalar_one_or_none()
    if not diagnosis:
        raise HTTPException(status_code=404, detail="Diagnosis not found")
    return diagnosis

@router.get("/recovery-guide/{platform}", response_model=RecoveryGuideResponse)
async def get_recovery_guide(platform: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(RecoveryGuide).where(RecoveryGuide.platform.ilike(platform)))
    guide = result.scalar_one_or_none()
    if not guide:
        # Return a generic guide if not found
        return RecoveryGuideResponse(
            id=0,
            platform=platform,
            steps="1. Revoke active sessions. 2. Change passwords. 3. Enable 2FA.",
            security_tips="Never share OTPs. Use strong passwords."
        )
    return guide
