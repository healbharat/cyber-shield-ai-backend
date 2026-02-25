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

class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String, unique=True, index=True) # CYB-0001
    client_name = Column(String, nullable=False)
    client_email = Column(String, nullable=False)
    client_mobile = Column(String, nullable=False)
    category = Column(String, nullable=False) # Account Compromise, etc.
    description = Column(Text)
    priority = Column(String, default="Medium") # Low, Medium, High
    status = Column(String, default="New") # New, Investigation Started, etc.
    
    assigned_investigator_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    assigned_investigator = relationship("User", foreign_keys=[assigned_investigator_id])
    creator = relationship("User", foreign_keys=[created_by_id])
    notes = relationship("CaseNote", back_populates="case")
    messages = relationship("CaseMessage", back_populates="case")
    status_history = relationship("CaseStatusChange", back_populates="case")

class CaseStatusChange(Base):
    __tablename__ = "case_status_changes"
    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"))
    previous_status = Column(String)
    new_status = Column(String)
    updated_by_id = Column(Integer, ForeignKey("users.id"))
    timestamp = Column(DateTime, default=datetime.utcnow)

    case = relationship("Case", back_populates="status_history")
    updated_by = relationship("User")

class CaseNote(Base):
    __tablename__ = "case_notes"
    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"))
    author_id = Column(Integer, ForeignKey("users.id"))
    content = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)

    case = relationship("Case", back_populates="notes")
    author = relationship("User")

class CaseMessage(Base):
    __tablename__ = "case_messages"
    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"))
    sender_id = Column(Integer, ForeignKey("users.id"))
    message = Column(Text, nullable=False)
    file_url = Column(String, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

    case = relationship("Case", back_populates="messages")
    sender = relationship("User")

class RescueLink(Base):
    __tablename__ = "rescue_links"
    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"))
    token = Column(String, unique=True, index=True)
    created_by_id = Column(Integer, ForeignKey("users.id"))
    expiry_time = Column(DateTime)
    is_used = Column(Boolean, default=False)
    timestamp = Column(DateTime, default=datetime.utcnow)

    case = relationship("Case")
    creator = relationship("User")

class RescueSession(Base):
    __tablename__ = "rescue_sessions"
    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), unique=True)
    user_id = Column(Integer, ForeignKey("users.id")) # Client who authorized
    investigator_id = Column(Integer, ForeignKey("users.id"))
    status = Column(String, default="PENDING") # PENDING_APPROVAL, APPROVED, ACTIVE, EXPIRED
    consent_timestamp = Column(DateTime)
    started_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)

    case = relationship("Case")
    user = relationship("User", foreign_keys=[user_id])
    investigator = relationship("User", foreign_keys=[investigator_id])

class DiagnosisResult(Base):
    __tablename__ = "diagnosis_results"
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("rescue_sessions.id"))
    risk_score = Column(Integer) # 0-100
    findings = Column(Text) # JSON string of threats found
    possible_cause = Column(String)
    recommended_actions = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)

    session = relationship("RescueSession")

class RecoveryGuide(Base):
    __tablename__ = "recovery_guides"
    id = Column(Integer, primary_key=True, index=True)
    platform = Column(String) # WhatsApp, Instagram, etc.
    steps = Column(Text)
    security_tips = Column(Text)

class Course(Base):
    __tablename__ = "courses"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(Text)
    min_learning_duration = Column(Integer) # In hours
    recommended_duration = Column(Integer) # In days
    module_count = Column(Integer, default=5)
    is_public = Column(Boolean, default=True)
    modules_data = Column(Text) # JSON string of modules
    created_at = Column(DateTime, default=datetime.utcnow)

class Certificate(Base):
    __tablename__ = "certificates"
    id = Column(Integer, primary_key=True, index=True)
    certificate_id = Column(String, unique=True, index=True)
    user_id = Column(String, index=True)
    user_name = Column(String)
    course_id = Column(Integer, ForeignKey("courses.id"))
    course_name = Column(String)
    issue_date = Column(DateTime, default=datetime.utcnow)
    verification_url = Column(String)

    course = relationship("Course")
