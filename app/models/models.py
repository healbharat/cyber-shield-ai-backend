from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=True)
    mobile = Column(String, unique=True, index=True, nullable=True)
    role = Column(String, default="user")
    is_verified = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # For lockout
    is_locked = Column(Boolean, default=False)
    locked_until = Column(DateTime, nullable=True)

    otps = relationship("OTP", back_populates="user")
    login_logs = relationship("LoginLog", back_populates="user")
    devices = relationship("UserDevice", back_populates="user")

class OTP(Base):
    __tablename__ = "otps"

    id = Column(Integer, primary_key=True, index=True)
    otp_hash = Column(String, nullable=False)
    expiry_time = Column(DateTime, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"))
    ip_address = Column(String)
    attempts = Column(Integer, default=0)
    is_active = Column(Boolean, default=True)

    user = relationship("User", back_populates="otps")

class LoginLog(Base):
    __tablename__ = "login_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    device_id = Column(String)
    ip = Column(String)
    browser = Column(String)
    os = Column(String)
    login_time = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="login_logs")

class UserDevice(Base):
    __tablename__ = "user_devices"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    device_id = Column(String, unique=True)
    browser = Column(String)
    operating_system = Column(String)
    ip_address = Column(String)
    last_login = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="devices")

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String, nullable=False) # e.g., "user_creation", "role_change"
    resource = Column(String, nullable=True) # e.g., "case_402", "user_admin"
    role = Column(String, nullable=False)
    ip_address = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")
