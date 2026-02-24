from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List
from ..db.database import get_db
from ..models.models import User, AuditLog
from ..core.security import Roles, check_role_permission
from ..schemas.schemas import UserResponse
from jose import jwt
from datetime import datetime
from ..core.security import settings

router = APIRouter(prefix="/rbac", tags=["RBAC"])

# Helper to get current user from token in cookies
async def get_current_user(request: Request, db: AsyncSession = Depends(get_db)):
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(status_code=401, detail="NOT AUTHENTICATED")
    
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="INVALID TOKEN")
        
        result = await db.execute(select(User).where(User.id == int(user_id)))
        user = result.scalars().first()
        if not user:
            raise HTTPException(status_code=401, detail="USER NOT FOUND")
        return user
    except Exception:
        raise HTTPException(status_code=401, detail="SESSION EXPIRED")

# Dependency for role validation
def require_roles(allowed_roles: List[str]):
    async def role_checker(user: User = Depends(get_current_user)):
        if not check_role_permission(user.role, allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, 
                detail=f"ACCESS DENIED. ROLE '{user.role.upper()}' UNAUTHORIZED."
            )
        return user
    return role_checker

@router.get("/users", response_model=List[UserResponse])
async def get_all_users(
    db: AsyncSession = Depends(get_db), 
    admin: User = Depends(require_roles([Roles.SUPER_ADMIN]))
):
    """SUPER ADMIN ONLY: List all system users"""
    result = await db.execute(select(User))
    users = result.scalars().all()
    return users

@router.get("/health")
async def health_check():
    """COMPLIANCE: Service health monitoring endpoint"""
    return {"status": "ONLINE", "timestamp": datetime.utcnow()}

@router.get("/devices", response_model=List[UserDeviceResponse])
async def get_my_devices(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """SECURITY: View all trusted/bound devices for the current user"""
    result = await db.execute(select(UserDevice).where(UserDevice.user_id == user.id))
    return result.scalars().all()

@router.delete("/devices/{device_id}")
async def remove_device(
    device_id: str,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """SECURITY: Revoke trust for a specific device"""
    from sqlalchemy import delete
    await db.execute(
        delete(UserDevice).where(
            UserDevice.user_id == user.id, 
            UserDevice.device_id == device_id
        )
    )
    await db.commit()
    return {"status": "REVOKED", "device_id": device_id}

@router.get("/activity-logs", response_model=List[AuditLogResponse])
async def get_activity_logs(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """COMPLIANCE: Fetch audit logs for the authenticated user"""
    # Investigators and Admins can see more, but for now, users see their own
    result = await db.execute(
        select(AuditLog)
        .where(AuditLog.user_id == user.id)
        .order_by(AuditLog.timestamp.desc())
        .limit(50)
    )
    return result.scalars().all()

@router.post("/audit-log")
async def create_audit_entry(
    action: str, 
    resource: str, 
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user)
):
    """COMPLIANCE: Log role sensitive actions with manual interaction signature"""
    log = AuditLog(
        user_id=user.id,
        action=action,
        resource=resource,
        role=user.role,
        timestamp=datetime.utcnow()
    )
    db.add(log)
    await db.commit()
    return {"status": "LOGGED", "action": action}

@router.get("/cases")
async def get_assigned_cases(user: User = Depends(get_current_user)):
    """RBAC Dynamic Case Filtering"""
    if user.role == Roles.SUPER_ADMIN:
        return {"scope": "GLOBAL", "cases": ["CASE_A", "CASE_B", "CASE_C"]}
    elif user.role == Roles.INVESTIGATOR:
        return {"scope": "ASSIGNED", "cases": ["CASE_B"]} # Mock logic
    elif user.role == Roles.SUPPORT_AGENT:
        return {"scope": "READ_ONLY", "cases": ["CASE_A"]} # Mock logic
    return {"scope": "NONE", "cases": []}
