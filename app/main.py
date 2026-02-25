from fastapi import FastAPI, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from app.api import auth, rbac, cases, rescue, learning, legacy
from .db.database import init_db

limiter = Limiter(key_func=get_remote_address)
from fastapi.responses import JSONResponse
import traceback

app = FastAPI(title="Cyber Shield AI - Auth API", version="1.0.0")

# 1. CORS Configuration (Outer Layer)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def log_requests(request: Request, call_next):
    print(f"Log: {request.method} {request.url}")
    return await call_next(request)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    print(f"ERROR: {exc}")
    traceback.print_exc()
    return JSONResponse(
        status_code=500,
        content={"detail": str(exc)},
    )

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.on_event("startup")
async def on_startup():
    await init_db()

# Application Routes
app.include_router(auth.router)
app.include_router(rbac.router)
app.include_router(cases.router)
app.include_router(rescue.router)
app.include_router(learning.router)
app.include_router(legacy.router)

@app.get("/")
async def root():
    return {"status": "Cyber Shield AI Backend Online", "version": "1.0.0"}

# Example of a protected route
@app.get("/me")
async def read_users_me(request: Request):
    # This would normally use a dependency to verify the access token from cookies
    return {"message": "Authenticated user data"}
