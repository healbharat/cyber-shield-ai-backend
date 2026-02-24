from fastapi import APIRouter, Depends, HTTPException, Response, Request, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import datetime, timedelta
from ..db.database import get_db
from ..models.models import User, OTP, LoginLog, UserDevice
from ..schemas.schemas import OTPRequest, OTPVerify
from ..core.security import (
    settings, hash_otp, verify_otp, create_access_token, 
    create_refresh_token, verify_token
)
from ..services.notification_service import NotificationService, generate_otp
from user_agents import parse

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/request-otp")
async def request_otp(
    payload: OTPRequest, 
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    # 0. Bot Detection / reCAPTCHA Verification
    # captcha_token = request.headers.get("X-Captcha-Token")
    # if not await verify_captcha(captcha_token):
    #     raise HTTPException(status_code=403, detail="Bot protection triggered")

    # 1. Rate Limiting Check (5 requests per hour per user)
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)
    
    # 2. Find or Create User
    if payload.method == "email":
        query = select(User).where(User.email == payload.identifier)
    else:
        query = select(User).where(User.mobile == payload.identifier)
    
    result = await db.execute(query)
    user = result.scalars().first()
    
    if not user:
        if payload.method == "email":
            user = User(email=payload.identifier, role="user")
        else:
            user = User(mobile=payload.identifier, role="user")
        db.add(user)
        await db.commit()
        await db.refresh(user)
    else:
        # Check rate limit for existing user
        otp_count_query = select(OTP).where(
            OTP.user_id == user.id,
            OTP.expiry_time > one_hour_ago
        )
        count_result = await db.execute(otp_count_query)
        recent_otps = count_result.scalars().all()
        if len(recent_otps) >= 5:
            raise HTTPException(
                status_code=429,
                detail="Too many OTP requests. Maximum 5 requests per hour allowed."
            )

    # 3. Check Lockout
    if user.is_locked and user.locked_until > datetime.utcnow():
        raise HTTPException(
            status_code=403, 
            detail=f"Account locked. Try again after {user.locked_until}"
        )

    # 4. Generate & Store OTP
    otp_code = generate_otp()
    hashed = hash_otp(otp_code)
    expiry = datetime.utcnow() + timedelta(minutes=settings.OTP_EXPIRE_MINUTES)
    
    # Deactivate old OTPs for this user
    # await db.execute(update(OTP).where(OTP.user_id == user.id).values(is_active=False))
    
    new_otp = OTP(
        otp_hash=hashed,
        expiry_time=expiry,
        user_id=user.id,
        ip_address=request.client.host
    )
    db.add(new_otp)
    await db.commit()

    # 5. Send OTP
    if payload.method == "email":
        await NotificationService.send_email_otp(user.email, otp_code)
    else:
        await NotificationService.send_sms_otp(user.mobile, otp_code)

    return {"message": "OTP sent successfully"}

@router.post("/verify-otp")
async def verify_login_otp(
    payload: OTPVerify,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db)
):
    # 1. Find User
    query = select(User).where(
        (User.email == payload.identifier) | (User.mobile == payload.identifier)
    )
    result = await db.execute(query)
    user = result.scalars().first()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    # 2. Check Lockout
    if user.is_locked:
        if user.locked_until > datetime.utcnow():
            raise HTTPException(status_code=403, detail="Account locked due to multiple failed attempts")
        else:
            user.is_locked = False
            user.locked_until = None
            await db.commit()

    # 3. Find latest active OTP
    otp_query = select(OTP).where(
        OTP.user_id == user.id, 
        OTP.is_active == True,
        OTP.expiry_time > datetime.utcnow()
    ).order_by(OTP.id.desc())
    
    otp_result = await db.execute(otp_query)
    db_otp = otp_result.scalars().first()

    if not db_otp:
        raise HTTPException(status_code=400, detail="OTP expired or not found")

    # 4. Verify OTP
    if not verify_otp(payload.otp, db_otp.otp_hash):
        db_otp.attempts += 1
        if db_otp.attempts >= settings.MAX_OTP_ATTEMPTS:
            user.is_locked = True
            user.locked_until = datetime.utcnow() + timedelta(minutes=settings.LOCKOUT_MINUTES)
            db_otp.is_active = False
            await db.commit()
            raise HTTPException(status_code=403, detail="Too many attempts. Account locked for 10 minutes.")
        
        await db.commit()
        raise HTTPException(status_code=401, detail=f"Invalid OTP. {settings.MAX_OTP_ATTEMPTS - db_otp.attempts} attempts remaining.")

    # Valid OTP
    db_otp.is_active = False
    user.is_verified = True
    await db.commit()

    # 5. Token Generation
    access_token = create_access_token(data={"sub": str(user.id), "role": user.role})
    refresh_token = create_refresh_token(data={"sub": str(user.id)})

    # 6. HTTP-Only Cookies
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=15 * 60
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=7 * 24 * 3600
    )

    # 7. Device Binding & Logging
    ua_string = request.headers.get("user-agent", "")
    ua = parse(ua_string)
    
    # Check if device is bound
    device_query = select(UserDevice).where(
        UserDevice.user_id == user.id,
        UserDevice.device_id == payload.device_fingerprint
    )
    device_result = await db.execute(device_query)
    device = device_result.scalars().first()

    is_new_device = False
    if not device:
        # New Device Detection
        is_new_device = True
        device = UserDevice(
            user_id=user.id,
            device_id=payload.device_fingerprint,
            browser=ua.browser.family,
            operating_system=ua.os.family,
            ip_address=request.client.host
        )
        db.add(device)
        # Notify user (Simulated)
        await NotificationService.send_email_otp(user.email, "NEW DEVICE DETECTED. IF THIS WASN'T YOU, REVOKE ACCESS IMMEDIATELY.")
    else:
        device.last_login = datetime.utcnow()
        device.ip_address = request.client.host

    # 8. AUDIT LOGGING (COMPLIANCE)
    audit_log = AuditLog(
        user_id=user.id,
        action="LOGIN_SUCCESS",
        resource=f"DEVICE: {ua.os.family}/{ua.browser.family}",
        role=user.role,
        ip_address=request.client.host,
        timestamp=datetime.utcnow()
    )
    if is_new_device:
        audit_log.action = "NEW_DEVICE_BONDED"

    db.add(audit_log)
    await db.commit()

    return {"message": "Login successful", "is_new_device": is_new_device}

@router.post("/refresh-token")
async def refresh_token(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    refresh_token = request.cookies.get("refresh_token")
    if not refresh_token:
        raise HTTPException(status_code=401, detail="Refresh token missing")
    
    payload = verify_token(refresh_token)
    if not payload or payload.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    
    user_id = payload.get("sub")
    
    # Generate new access token
    new_access_token = create_access_token(data={"sub": user_id})
    
    response.set_cookie(
        key="access_token",
        value=new_access_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=15 * 60
    )
    return {"message": "Token refreshed"}

@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    return {"message": "Logged out successfully"}
