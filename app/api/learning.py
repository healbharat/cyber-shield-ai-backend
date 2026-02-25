from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from datetime import datetime
from typing import List

from ..db.database import get_db
from ..models.models import User, Course, Certificate
from ..schemas.schemas import CourseResponse, ProgressUpdate, ProgressResponse, CertificateCreate, CertificateResponse
from ..core.security import get_current_user
import uuid

router = APIRouter(prefix="/learning", tags=["Learning Platform"])

# Mock Firestore-like storage for learner_progress
# In a real app, this would use google-cloud-firestore
learner_progress_db = {} 

@router.get("/courses", response_model=List[CourseResponse])
async def get_courses(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Course))
    return result.scalars().all()

@router.get("/courses/public", response_model=List[CourseResponse])
async def get_public_courses(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Course).where(Course.is_public == True))
    courses = result.scalars().all()
    
    # If no courses exist, seed requested demo courses
    if not courses:
        seed_courses = [
            Course(id=1, title="Ethical Hacking Basics", description="Learn the fundamentals of ethical hacking and cybersecurity.", min_learning_duration=3, recommended_duration=15, module_count=5, is_public=True),
            Course(id=2, title="Malware Awareness", description="Understand different types of malware and how to stay protected.", min_learning_duration=4, recommended_duration=20, module_count=6, is_public=True),
            Course(id=3, title="Phishing Awareness", description="Identify and prevent phishing attacks in a professional environment.", min_learning_duration=2, recommended_duration=10, module_count=4, is_public=True)
        ]
        for c in seed_courses:
            db.add(c)
        await db.commit()
        result = await db.execute(select(Course).where(Course.is_public == True))
        courses = result.scalars().all()
        
    return courses

@router.post("/update-progress", response_model=ProgressResponse)
async def update_progress(payload: ProgressUpdate):
    # This acts as the Firestore 'learner_progress' collection
    key = f"{payload.user_id}_{payload.course_id}"
    
    if key not in learner_progress_db:
        learner_progress_db[key] = {
            "total_time_spent": 0,
            "completed_modules": set(),
            "quiz_attempts": 0,
            "labs_completed": 0
        }
    
    progress = learner_progress_db[key]
    progress["total_time_spent"] += payload.time_spent
    progress["completed_modules"].add(payload.module_id)
    
    if payload.is_quiz:
        progress["quiz_attempts"] += 1
    if payload.is_lab:
        progress["labs_completed"] += 1
        
    return await calculate_eligibility(payload.course_id, progress)

@router.get("/progress/{user_id}/{course_id}", response_model=ProgressResponse)
async def get_progress(user_id: str, course_id: int, db: AsyncSession = Depends(get_db)):
    key = f"{user_id}_{course_id}"
    progress = learner_progress_db.get(key, {
        "total_time_spent": 0,
        "completed_modules": set(),
        "quiz_attempts": 0,
        "labs_completed": 0
    })
    
    return await calculate_eligibility(course_id, progress)

async def calculate_eligibility(course_id: int, progress: dict):
    # Fetch course to get min_duration
    # In a real app, inject DB session or cache this
    # For now, assume min_duration is 3-5 hours as per requirement
    min_hours = 3 # Default
    if course_id == 2: min_hours = 5
    
    total_seconds_required = min_hours * 3600
    time_met = progress["total_time_spent"] >= total_seconds_required
    
    # Meaningful completion: must have some interactions (modules, quizzes)
    is_eligible = time_met and len(progress["completed_modules"]) >= 2
    
    return ProgressResponse(
        total_time_spent=progress["total_time_spent"],
        completed_modules=list(progress["completed_modules"]),
        is_eligible_for_certificate=is_eligible
    )

@router.post("/generate-certificate", response_model=CertificateResponse)
async def generate_certificate(payload: CertificateCreate, db: AsyncSession = Depends(get_db)):
    # 1. Check eligibility
    key = f"{payload.user_id}_{payload.course_id}"
    progress = learner_progress_db.get(key)
    if not progress:
        raise HTTPException(status_code=400, detail="No progress found for this course.")
    
    eligibility = await calculate_eligibility(payload.course_id, progress)
    if not eligibility.is_eligible_for_certificate:
        raise HTTPException(status_code=400, detail="Minimum learning requirements not met.")

    # 2. Check if already exists
    existing_q = await db.execute(select(Certificate).where(Certificate.user_id == payload.user_id, Certificate.course_id == payload.course_id))
    existing = existing_q.scalar_one_or_none()
    if existing:
        return existing

    # 3. Create Certificate
    course_q = await db.execute(select(Course).where(Course.id == payload.course_id))
    course = course_q.scalar_one_or_none()
    
    cert_id = str(uuid.uuid4()).split('-')[0].upper() + "-" + str(uuid.uuid4()).split('-')[1].upper()
    verification_url = f"https://cybershields.web.app/verify/{cert_id}"
    
    new_cert = Certificate(
        certificate_id=cert_id,
        user_id=payload.user_id,
        user_name=payload.user_name,
        course_id=payload.course_id,
        course_name=course.title if course else "Advanced Cyber Security",
        issue_date=datetime.utcnow(),
        verification_url=verification_url
    )
    
    db.add(new_cert)
    await db.commit()
    await db.refresh(new_cert)
    
    # Store in mock firestore as well if needed, but DB is better
    return new_cert

@router.get("/verify-certificate/{cert_id}", response_model=CertificateResponse)
async def verify_certificate(cert_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Certificate).where(Certificate.certificate_id == cert_id))
    cert = result.scalar_one_or_none()
    if not cert:
        raise HTTPException(status_code=404, detail="Invalid certificate ID. Verification failed.")
    return cert

@router.get("/user-certificates/{user_id}", response_model=List[CertificateResponse])
async def get_user_certificates(user_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Certificate).where(Certificate.user_id == user_id))
    return result.scalars().all()
