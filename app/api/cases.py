from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import update, func
from typing import List, Optional
from datetime import datetime

from ..db.database import get_db
from ..models.models import User, Case, CaseNote, CaseMessage, CaseStatusChange, AuditLog
from ..schemas.schemas import (
    CaseCreate, CaseResponse, CaseUpdateStatus, 
    CaseNoteCreate, CaseNoteResponse, 
    CaseMessageCreate, CaseMessageResponse
)
from ..core.security import get_current_user, require_roles

router = APIRouter(prefix="/cases", tags=["Case Management"])

async def generate_case_number(db: AsyncSession):
    # Format: CYB-0001
    result = await db.execute(select(func.count(Case.id)))
    count = result.scalar()
    return f"CYB-{(count + 1):04d}"

@router.post("/create", response_model=CaseResponse)
async def create_case(
    payload: CaseCreate,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    case_number = await generate_case_number(db)
    
    new_case = Case(
        case_number=case_number,
        client_name=payload.client_name,
        client_email=payload.client_email,
        client_mobile=payload.client_mobile,
        category=payload.category,
        description=payload.description,
        priority=payload.priority,
        assigned_investigator_id=payload.assigned_investigator_id,
        created_by_id=user.id
    )
    
    db.add(new_case)
    
    # Audit Log
    audit = AuditLog(
        user_id=user.id,
        action="CASE_CREATED",
        resource=case_number,
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)
    
    await db.commit()
    await db.refresh(new_case)
    return new_case

@router.get("/", response_model=List[CaseResponse])
async def list_cases(
    status_filter: Optional[str] = None,
    priority_filter: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    query = select(Case)
    
    # RBAC filtering
    if user.role == "investigator":
        query = query.where(Case.assigned_investigator_id == user.id)
    # Super Admin and Support Agent can see all (Support is read-only in UI)
    
    if status_filter:
        query = query.where(Case.status == status_filter)
    if priority_filter:
        query = query.where(Case.priority == priority_filter)
        
    result = await db.execute(query.order_by(Case.created_at.desc()))
    return result.scalars().all()

@router.get("/{case_id}", response_model=CaseResponse)
async def get_case(
    case_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    # RBAC: Investigator only sees their own
    if user.role == "investigator" and case.assigned_investigator_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied to this case")
        
    return case

@router.patch("/{case_id}/update-status")
async def update_case_status(
    case_id: int,
    payload: CaseUpdateStatus,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    if user.role == "investigator" and case.assigned_investigator_id != user.id:
        raise HTTPException(status_code=403, detail="Not authorized to update this case")
        
    old_status = case.status
    case.status = payload.new_status
    
    # Log status change
    status_change = CaseStatusChange(
        case_id=case.id,
        previous_status=old_status,
        new_status=payload.new_status,
        updated_by_id=user.id
    )
    db.add(status_change)
    
    # Audit Log
    audit = AuditLog(
        user_id=user.id,
        action="CASE_STATUS_UPDATED",
        resource=f"{case.case_number}: {old_status} -> {payload.new_status}",
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)
    
    await db.commit()
    return {"message": "Status updated", "case_number": case.case_number, "new_status": case.status}

@router.post("/{case_id}/note", response_model=CaseNoteResponse)
async def add_case_note(
    case_id: int,
    payload: CaseNoteCreate,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    new_note = CaseNote(
        case_id=case_id,
        author_id=user.id,
        content=payload.content
    )
    db.add(new_note)
    
    # Audit Log
    audit = AuditLog(
        user_id=user.id,
        action="CASE_NOTE_ADDED",
        resource=case.case_number,
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(audit)
    
    await db.commit()
    await db.refresh(new_note)
    return new_note

@router.get("/{case_id}/notes", response_model=List[CaseNoteResponse])
async def get_case_notes(
    case_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(CaseNote)
        .where(CaseNote.case_id == case_id)
        .order_by(CaseNote.timestamp.desc())
    )
    return result.scalars().all()

@router.post("/{case_id}/chat", response_model=CaseMessageResponse)
async def send_case_message(
    case_id: int,
    payload: CaseMessageCreate,
    user: User = Depends(require_roles(["super_admin", "investigator"])),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    new_message = CaseMessage(
        case_id=case_id,
        sender_id=user.id,
        message=payload.message,
        file_url=payload.file_url
    )
    db.add(new_message)
    await db.commit()
    await db.refresh(new_message)
    return new_message

@router.get("/{case_id}/messages", response_model=List[CaseMessageResponse])
async def get_case_messages(
    case_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(CaseMessage)
        .where(CaseMessage.case_id == case_id)
        .order_by(CaseMessage.timestamp.asc())
    )
    return result.scalars().all()

@router.get("/{case_id}/client")
async def get_case_client(
    case_id: int,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Secure client details panel"""
    result = await db.execute(select(Case).where(Case.id == case_id))
    case = result.scalar_one_or_none()
    
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    return {
        "name": case.client_name,
        "email": case.client_email,
        "mobile": case.client_mobile,
        "case_number": case.case_number,
        "category": case.category
    }
